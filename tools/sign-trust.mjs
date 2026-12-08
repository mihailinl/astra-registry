#!/usr/bin/env node
// Sign `registry/v1/trust.json` with a production root key.
//
//   node tools/sign-trust.mjs --root-key ~/astra-root-ceremony-…/astra-root-2026a.private.pem \
//     --index-key-file ~/astra-index-key-…/astra-index-2026a.pub.json \
//     --workflow-sha 1111111111111111111111111111111111111111 \
//     [--not-after astra-index-2026a=2027-10-18T00:00:00Z] \
//     --out registry/v1/trust.json
//
// `--not-after` is repeatable and optional, and REQUIRED for a key whose
// not_after the document at --out already carries: restate it to keep it.
//
// `--kind-key-file <kind-key.json>` (repeatable) authorises a content-catalogue
// kind key in `kind_keys` — see "kind keys" below. Each one the document at
// --out already carries must be passed again, or removed by name with
// `--drop-kind-key <key_id>`.
//
//   node tools/sign-trust.mjs --verify registry/v1/trust.json
//
// ── what this document is for ──────────────────────────────────────────────
//
// A root key does not sign a catalogue. It signs THIS, and this names the index
// key that signs the catalogue. That indirection is the whole trust model: the
// root private key can stay on a machine that has never been online, while the
// key doing daily work lives in CI and can be replaced by re-signing one small
// file. Without a signed `trust.json` nothing is delegated, and there is no key
// to check a catalogue or withdrawal-list signature against. This repository
// has committed a signed one since `50c40c3` (2026-08-11). `--verify` above
// prints the one committed now, with its root, index keys, workflow commits,
// serial and expiry, so this comment does not restate them.
//
//     sig = Ed25519(root_priv, SHA-256( "astra.registry.trust/1" ‖ 0x00 ‖ JCS(signed) ))
//
// The domain is this document's own schema. A signature over a `trust.json` can
// therefore never be replayed as a signature over an `index.json`, and the
// verifier supplies the domain from its own constant rather than from the
// `schema` member of the file it is reading.
//
// ── the root key is a CLI argument here, and only here ─────────────────────
//
// Every other signer in this repository takes its key from the environment,
// because a key on a command line is a key in the shell history and in `ps`. The
// argument here is a PATH, not a key: the bytes are read from a file that never
// leaves the machine you run this on. That machine should be the offline one
// from the ceremony — this script does no network I/O, so you can run it there
// and carry the resulting JSON out.
//
// ── the guard that matters ─────────────────────────────────────────────────
//
// Signing with the wrong key produces a document that looks perfect and that
// every daemon silently refuses, and you would find out from a user. So the
// public half of whatever key you passed is derived and checked against
// `registry/v1/root.json` before anything is written. A key that is not a
// published root is refused, by name.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { stableStringify } from "./lib/canonical.mjs";
import {
  TRUST_SCHEMA,
  publicKeyBase64,
  publicKeyFromBase64,
  signEnvelope,
  verifyEnvelope,
} from "../bot/lib/sign.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const ROOT_JSON = path.join(REPO, "registry", "v1", "root.json");
const DEFAULT_OUT = path.join(REPO, "registry", "v1", "trust.json");

/**
 * How long the document claims to be current.
 *
 * A year, and deliberately not the catalogue's thirty days. Re-signing this
 * means getting the offline machine out, so a short window would turn the whole
 * catalogue off on a date nobody had written down. A year is long enough to be
 * an appointment and short enough that a delegation cannot outlive the operator
 * who made it.
 */
const DEFAULT_EXPIRY_DAYS = 365;

function die(message) {
  console.error(`sign-trust: ${message}`);
  process.exit(1);
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

/** Every occurrence of a repeatable flag. */
function args(name) {
  const out = [];
  for (let i = 0; i < process.argv.length; i++) {
    if (process.argv[i] === name && process.argv[i + 1] !== undefined) out.push(process.argv[i + 1]);
  }
  return out;
}

/** The published roots, as `verifyEnvelope` wants them. */
function publishedRoots() {
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(ROOT_JSON, "utf8"));
  } catch (e) {
    die(`cannot read ${ROOT_JSON}: ${e.message}`);
  }
  if (doc.status !== "provisioned") {
    die(
      `${ROOT_JSON} says status ${JSON.stringify(doc.status)} — run tools/keygen-root.sh first, ` +
        "and publish its public keys here and in astra-daemon's PRODUCTION_ROOT_KEYS.",
    );
  }
  const roots = Array.isArray(doc.roots) ? doc.roots : [];
  if (!roots.length) die(`${ROOT_JSON} lists no roots`);
  return roots;
}

/**
 * Load the root private key and prove it is one of the published roots.
 *
 * This is the check that turns "the signature is valid" into "the signature is
 * valid AND made by a key every shipped daemon trusts". Without it the happy
 * path of a mistake — the reserve key, last year's key, a key from a test
 * directory — writes a file that verifies against itself and against nothing
 * else.
 */
function loadRootSigner(pemPath) {
  let pem;
  try {
    pem = fs.readFileSync(pemPath);
  } catch (e) {
    die(`cannot read the root key at ${pemPath}: ${e.message}`);
  }
  let privateKey;
  try {
    privateKey = crypto.createPrivateKey(pem);
  } catch (e) {
    die(`${pemPath} is not a private key OpenSSL wrote: ${e.message}`);
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    die(`${pemPath} is a ${privateKey.asymmetricKeyType} key; the roots are ed25519`);
  }

  const pub = publicKeyBase64(privateKey);
  const match = publishedRoots().find((r) => r.public_key === pub);
  if (!match) {
    die(
      `the key at ${pemPath} is not one of the roots published in ${path.relative(REPO, ROOT_JSON)}.\n` +
        `  its public half:  ${pub}\n` +
        `  published roots:  ${publishedRoots().map((r) => `${r.key_id} (${r.public_key})`).join("\n                    ")}\n` +
        "Signing with it would produce a document every daemon refuses.",
    );
  }
  if (match.role !== "active") {
    console.error(
      `sign-trust: WARNING — signing with the ${match.role} root ${match.key_id}. ` +
        "That is correct only if you are rotating away from the active one.",
    );
  }
  return { key_id: match.key_id, privateKey, role: match.role };
}

/** One `index_keys` entry, from a `--index-key-file` written by keygen-index.sh. */
function indexKeyFromFile(file) {
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    die(`cannot read the index key at ${file}: ${e.message}`);
  }
  if (!doc.key_id || !doc.public_key) {
    die(`${file} has no key_id/public_key — is it the .pub.json keygen-index.sh wrote?`);
  }
  if (/^TEST-ONLY/i.test(doc.key_id)) {
    die(
      `${file} is a TEST key (${doc.key_id}). Its private half is published in this repository; ` +
        "delegating to it would hand the catalogue to anyone who can read git.",
    );
  }
  return { key_id: String(doc.key_id), public_key: String(doc.public_key) };
}

function assertUsableEd25519PublicKey(entry) {
  try {
    publicKeyFromBase64(entry.public_key);
  } catch (e) {
    die(`index key ${entry.key_id} is unusable: ${e.message}`);
  }
}

function isFortyHex(s) {
  return /^[0-9a-f]{40}$/.test(s);
}

/**
 * The `not_after` each index key carries in the document at `outPath`, by key
 * id. Read so that re-signing cannot DROP one by omission: this tool rebuilds
 * `signed` from flags, and before `--not-after` existed a re-sign through it
 * (a rotation, `tools/ceremony-allowlist-workflow.sh`) wrote every key with no
 * `not_after` at all — so the end of life a renewal ceremony gave
 * `astra-index-2026a` (ops `runbooks/root-ceremony.sh`, contract 5.8.0) would
 * have been erased by the next ceremony without anyone deciding it.
 */
function previousNotAfter(outPath) {
  try {
    const doc = JSON.parse(fs.readFileSync(outPath, "utf8"));
    const out = new Map();
    for (const k of doc?.signed?.index_keys ?? []) {
      if (k && typeof k.key_id === "string" && k.not_after !== undefined) out.set(k.key_id, k.not_after);
    }
    return out;
  } catch {
    return new Map();
  }
}

const TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** `YYYY-MM-DDTHH:MM:SSZ` and a real instant (no 30 February), or undefined. */
function strictTime(s) {
  if (!TIME_RE.test(s)) return undefined;
  const t = new Date(s);
  if (Number.isNaN(t.getTime()) || t.toISOString().replace(/\.\d{3}Z$/, "Z") !== s) return undefined;
  return t;
}

/**
 * `--not-after KEY_ID=YYYY-MM-DDTHH:MM:SSZ`, repeatable: the last instant the
 * named delegated key may sign. Every reader judges it the same way — the
 * daemon (`astra-daemon/src/plugins/trust/anchor.rs`, `now > not_after` puts
 * the key out), the plugins service and the site — so a value here is a date
 * on which every catalogue that key signed stops verifying. Refused rather
 * than guessed at: a malformed time, a key this document does not delegate, a
 * key named twice, and a time not after now (a key dead on arrival).
 */
function notAfterFlags(indexKeys, now) {
  const delegated = new Set(indexKeys.map((k) => k.key_id));
  const out = new Map();
  for (const raw of args("--not-after")) {
    const eq = raw.indexOf("=");
    const keyId = eq > 0 ? raw.slice(0, eq) : "";
    const value = eq > 0 ? raw.slice(eq + 1) : "";
    if (!keyId || !value) die(`--not-after ${JSON.stringify(raw)} is not KEY_ID=YYYY-MM-DDTHH:MM:SSZ`);
    if (!delegated.has(keyId)) {
      die(`--not-after names ${keyId}, which this document does not delegate (it delegates ${[...delegated].join(", ")})`);
    }
    if (out.has(keyId)) die(`--not-after names ${keyId} twice`);
    const t = strictTime(value);
    if (!t) die(`--not-after ${keyId}=${JSON.stringify(value)} is not a real YYYY-MM-DDTHH:MM:SSZ instant`);
    if (!(t > now)) {
      die(`--not-after ${keyId}=${value} is not after now; the key would be refused by every reader on arrival`);
    }
    out.set(keyId, value);
  }
  return out;
}

// ── kind keys (minice docs/architecture/2026-11-01-content-catalogue.md §5) ──
//
// `kind_keys` authorises the keys that sign the content catalogues — commands,
// characters, models, animsets, packs, games — and the AI provider rules
// (`providers`, signed by minice's signing job, read by the Astra client) —
// each kind its own pair, signed
// by the same roots as `index_keys` and NEVER in `index_keys`: a client that
// predates `kind_keys` reads only `index_keys`, so the separation is what stops
// it accepting a kind key for the plugin index. The shape, one per entry:
//
//   { kind, role: "current"|"next", key_id: "astra-<kind>-2026a",
//     alg: "ed25519", public_key: <base64 of 32 bytes>, not_before: <RFC 3339> }
//
// EXACTLY two per kind, one `current` and one `next`, both pre-authorised, so a
// routine rotation is the signer switching to `next` with no ceremony. A key is
// valid from its `not_before`, and `next`'s must be LATER than `current`'s;
// readers take a kind whose pair breaks any rule as having no keys at all (fail
// closed), so this tool refuses to write such a pair and `--verify` refuses to
// pass one. The one reader today is astra-games-catalogue `lib/trust.mjs`.
//
// A key file is the `.pub.json` keygen-index.sh writes plus `kind` and `role`,
// and optionally `not_before`. Without one, a NEW key gets the signing instant
// (`current`) or the signing instant + NEXT_AFTER_SECONDS (`next`): the next
// key is authorised at once, for an emergency rotation without a ceremony,
// while its private half stays offline. A key the document at --out already
// carries keeps its own `not_before`: a re-sign never moves when a key became
// valid (a document it signed would stop verifying on a strict reader).

/** The kinds a kind key can sign for. Closed: a new kind is an edit here. */
export const KINDS = Object.freeze(["animsets", "characters", "commands", "games", "models", "packs", "providers"]);
const ROLES = Object.freeze(["current", "next"]);
const KIND_KEY_MEMBERS = "alg,key_id,kind,not_before,public_key,role";
/** A new `next` key's not_before is a new `current`'s plus this. */
export const NEXT_AFTER_SECONDS = 60;

const iso = (t) => t.toISOString().replace(/\.\d{3}Z$/, "Z");

function isRawEd25519(b64) {
  if (typeof b64 !== "string") return false;
  const raw = Buffer.from(b64, "base64");
  if (raw.length !== 32 || raw.toString("base64") !== b64) return false;
  try {
    publicKeyFromBase64(b64);
    return true;
  } catch {
    return false;
  }
}

/**
 * Every way `signed.kind_keys` breaks §5, as sentences; empty when it holds.
 * The writer and `--verify` both judge with this one function, so a document
 * this tool writes is one its verifier passes and nothing else is.
 */
export function kindKeyProblems(signed) {
  const all = signed?.kind_keys;
  if (all === undefined) return [];
  if (!Array.isArray(all)) return ["kind_keys is not an array"];
  const problems = [];
  const indexKeys = Array.isArray(signed.index_keys) ? signed.index_keys : [];
  const byKind = new Map();
  const ids = new Map();
  const pubs = new Map();
  for (const k of all) {
    const name = k?.key_id ?? JSON.stringify(k);
    if (!k || typeof k !== "object" || Object.keys(k).sort().join(",") !== KIND_KEY_MEMBERS) {
      problems.push(`${name}: a kind key has exactly the members ${KIND_KEY_MEMBERS}`);
      continue;
    }
    if (!KINDS.includes(k.kind)) problems.push(`${name}: kind ${JSON.stringify(k.kind)} is not one of ${KINDS.join(", ")}`);
    if (!ROLES.includes(k.role)) problems.push(`${name}: role ${JSON.stringify(k.role)} is not current or next`);
    if (k.alg !== "ed25519") problems.push(`${name}: alg ${JSON.stringify(k.alg)} is not ed25519`);
    if (typeof k.key_id !== "string" || !new RegExp(`^astra-${k.kind}-\\d{4}[a-z]$`).test(k.key_id)) {
      problems.push(`${name}: key_id is not astra-${k.kind}-<year><letter>, the index key's naming`);
    }
    if (!isRawEd25519(k.public_key)) problems.push(`${name}: public_key is not the base64 of a 32-byte Ed25519 key`);
    if (!strictTime(k.not_before)) problems.push(`${name}: not_before ${JSON.stringify(k.not_before)} is not a YYYY-MM-DDTHH:MM:SSZ instant`);
    if (ids.has(k.key_id)) problems.push(`${name}: key_id appears twice in kind_keys`);
    ids.set(k.key_id, k);
    if (pubs.has(k.public_key)) {
      problems.push(`${name}: the same public key as ${pubs.get(k.public_key).key_id}; one key is authorised for one kind and one role`);
    }
    pubs.set(k.public_key, k);
    if (indexKeys.some((i) => i?.key_id === k.key_id || i?.public_key === k.public_key)) {
      problems.push(`${name}: also in index_keys; a kind key never goes in index_keys`);
    }
    if (!byKind.has(k.kind)) byKind.set(k.kind, []);
    byKind.get(k.kind).push(k);
  }
  for (const [kind, keys] of byKind) {
    const roles = keys.map((k) => k.role).sort();
    if (roles.length !== 2 || roles[0] !== "current" || roles[1] !== "next") {
      problems.push(`${kind}: kind_keys must hold exactly one current and one next key; it holds ${JSON.stringify(roles)}`);
      continue;
    }
    const cur = keys.find((k) => k.role === "current");
    const nxt = keys.find((k) => k.role === "next");
    if (!(Date.parse(nxt.not_before) > Date.parse(cur.not_before))) {
      problems.push(
        `${kind}: next ${nxt.key_id} is valid from ${nxt.not_before}, not later than current ${cur.key_id} ` +
          `(${cur.not_before}); readers take the kind as having no keys`,
      );
    }
  }
  const order = all.map((k) => `${k?.kind}\u0000${k?.role}`);
  if (order.some((o, i) => i > 0 && order[i - 1] > o)) problems.push("kind_keys is not sorted by kind, then role");
  return problems;
}

/** One kind key from a `--kind-key-file`: keygen-index.sh's .pub.json plus kind, role and an optional not_before. */
function kindKeyFromFile(file) {
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    die(`cannot read the kind key at ${file}: ${e.message}`);
  }
  if (!doc.key_id || !doc.public_key || !doc.kind || !doc.role) {
    die(`${file} has no key_id/public_key/kind/role — a kind key file is keygen-index.sh's .pub.json plus kind and role`);
  }
  if (/^TEST-ONLY/i.test(doc.key_id)) {
    die(`${file} is a TEST key (${doc.key_id}). Its private half is published in this repository.`);
  }
  const alg = doc.alg ?? doc.algorithm ?? "ed25519";
  if (alg !== "ed25519") die(`${file}: ${doc.key_id} is ${alg}; a kind key is ed25519`);
  if (doc.not_before !== undefined && !strictTime(doc.not_before)) {
    die(`${file}: not_before ${JSON.stringify(doc.not_before)} is not a real YYYY-MM-DDTHH:MM:SSZ instant`);
  }
  return {
    kind: String(doc.kind),
    role: String(doc.role),
    key_id: String(doc.key_id),
    public_key: String(doc.public_key),
    not_before: doc.not_before,
    file,
  };
}

/** The kind keys the document at `outPath` carries, by key id. */
function previousKindKeys(outPath) {
  try {
    const doc = JSON.parse(fs.readFileSync(outPath, "utf8"));
    const out = new Map();
    for (const k of doc?.signed?.kind_keys ?? []) if (k && typeof k.key_id === "string") out.set(k.key_id, k);
    return out;
  } catch {
    return new Map();
  }
}

/**
 * The `kind_keys` member to write. A key the document at --out carries must be
 * RESTATED (its --kind-key-file passed again) or named by --drop-kind-key: this
 * tool rebuilds `signed` from flags, so without the rule a re-sign that forgot
 * the flags would silently take a whole content kind off every client — the
 * same failure `--not-after` guards for an index key's end of life.
 */
function kindKeysToWrite(outPath, now) {
  const given = args("--kind-key-file").map(kindKeyFromFile);
  const drops = args("--drop-kind-key");
  const carried = previousKindKeys(outPath);
  const out = path.relative(REPO, outPath);
  const givenIds = new Set(given.map((k) => k.key_id));
  for (const id of drops) {
    if (!carried.has(id)) die(`--drop-kind-key ${id}: ${out} authorises no kind key ${id}`);
    if (givenIds.has(id)) die(`--drop-kind-key ${id} and a --kind-key-file restating it; pick one`);
  }
  for (const [id, k] of carried) {
    if (!givenIds.has(id) && !drops.includes(id)) {
      die(
        `${out} authorises the ${k.kind} ${k.role} key ${id}, and no --kind-key-file restates it, so this document ` +
          `would drop it — a kind taken off every client by omission. Pass its file again (--kind-key-file) to keep ` +
          `it, or --drop-kind-key ${id} to remove it on purpose (a compromise).`,
      );
    }
  }
  const nowS = iso(now);
  const nextS = iso(new Date(now.getTime() + NEXT_AFTER_SECONDS * 1000));
  const keys = given.map((k) => {
    const was = carried.get(k.key_id);
    let notBefore = k.not_before;
    if (was) {
      if (was.kind !== k.kind || was.public_key !== k.public_key) {
        die(`${k.file}: ${k.key_id} is authorised in ${out} as a different ${was.kind !== k.kind ? "kind" : "public key"}; a key id names one key for good`);
      }
      if (was.role !== k.role && !(was.role === "next" && k.role === "current")) {
        die(`${k.file}: ${k.key_id} is ${was.role} in ${out}; a key only ever moves from next to current`);
      }
      if (notBefore !== undefined && notBefore !== was.not_before) {
        die(`${k.file}: ${k.key_id} has been valid from ${was.not_before}; a re-sign never moves a key's not_before`);
      }
      notBefore = was.not_before;
    }
    if (notBefore === undefined) notBefore = k.role === "next" ? nextS : nowS;
    return { alg: "ed25519", key_id: k.key_id, kind: k.kind, not_before: notBefore, public_key: k.public_key, role: k.role };
  });
  keys.sort((a, b) => (a.kind === b.kind ? (a.role < b.role ? -1 : a.role > b.role ? 1 : 0) : a.kind < b.kind ? -1 : 1));
  return { keys, dropped: drops.map((id) => carried.get(id)) };
}

/** The serial already published, so the default is "one more than that". */
function previousSerial(outPath) {
  try {
    const doc = JSON.parse(fs.readFileSync(outPath, "utf8"));
    const n = Number(doc?.signed?.serial);
    return Number.isFinite(n) ? n : 0;
  } catch {
    return 0;
  }
}

function verify(file) {
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    die(`cannot read ${file}: ${e.message}`);
  }
  const keys = publishedRoots().map((r) => ({
    key_id: r.key_id,
    publicKey: publicKeyFromBase64(r.public_key),
  }));
  const verdict = verifyEnvelope(doc, TRUST_SCHEMA, keys);
  if (!verdict.ok) {
    die(
      `${file} is NOT signed by a published root: ${verdict.reason}. ` +
        `It offers signatures from: ${verdict.offered.join(", ") || "nothing"}.`,
    );
  }

  const signed = doc.signed ?? {};
  const kindProblems = kindKeyProblems(signed);
  if (kindProblems.length) {
    die(`${file} verifies, but its kind_keys break the content catalogue's rules:\n  - ${kindProblems.join("\n  - ")}`);
  }
  const kindRows = (signed.kind_keys ?? []).map(
    (k) => `    ${k.kind.padEnd(10)} ${k.role.padEnd(7)} ${k.key_id}  ${k.public_key}  (from ${k.not_before})`,
  );
  const keyRows = (signed.index_keys ?? []).map(
    (k) => `    ${k.key_id}  ${k.public_key}${k.not_after ? `  (until ${k.not_after})` : ""}`,
  );
  console.log(
    [
      `ok  ${path.relative(REPO, path.resolve(file))} verifies under root ${verdict.key_id}`,
      `    schema  ${signed.schema}`,
      `    serial  ${signed.serial}`,
      `    issued  ${signed.issued_at ?? "—"}`,
      `    expires ${signed.expires_at ?? "never"}`,
      `  index keys it delegates to:`,
      ...(keyRows.length ? keyRows : ["    (none — nothing can sign a catalogue)"]),
      `  kind keys it authorises:`,
      ...(kindRows.length ? kindRows : ["    (none — nothing can sign a content catalogue)"]),
      `  reusable-workflow SHAs it allows:`,
      ...((signed.reusable_workflow_shas ?? []).map((s) => `    ${s}`) || []),
    ].join("\n"),
  );
  if (!(signed.reusable_workflow_shas ?? []).length) {
    console.log("    (none — every ingest will stop at E_WORKFLOW_NOT_ALLOWED)");
  }
}

function main() {
  const toVerify = arg("--verify");
  if (toVerify) {
    verify(toVerify);
    return;
  }

  const rootKeyPath = arg("--root-key");
  if (!rootKeyPath) {
    console.error(
      [
        "usage:",
        "  sign-trust.mjs --root-key <root.private.pem>",
        "                 --index-key-file <index.pub.json>   (repeatable)",
        "                 --workflow-sha <40-hex>              (repeatable)",
        "                 [--not-after <key_id>=<YYYY-MM-DDTHH:MM:SSZ>]  (repeatable)",
        "                 [--kind-key-file <kind-key.json>]   (repeatable)",
        "                 [--drop-kind-key <key_id>]          (repeatable)",
        "                 [--serial N] [--expires-days N] [--out <file>]",
        "  sign-trust.mjs --verify <file>",
      ].join("\n"),
    );
    process.exit(2);
  }

  const outPath = path.resolve(arg("--out") ?? DEFAULT_OUT);
  const signer = loadRootSigner(rootKeyPath);

  const indexKeys = args("--index-key-file").map(indexKeyFromFile);
  const inlineId = arg("--index-key-id");
  const inlineKey = arg("--index-key");
  if (inlineKey || inlineId) {
    if (!inlineKey || !inlineId) die("--index-key and --index-key-id go together");
    indexKeys.push({ key_id: inlineId, public_key: inlineKey });
  }
  if (!indexKeys.length) {
    die(
      "no index key given. A trust.json that delegates to nothing is a document that " +
        "verifies and grants nothing: every catalogue would still read UNSIGNED. " +
        "Run tools/keygen-index.sh first.",
    );
  }
  indexKeys.forEach(assertUsableEd25519PublicKey);

  const seen = new Set();
  for (const k of indexKeys) {
    if (seen.has(k.key_id)) die(`index key id ${k.key_id} appears twice`);
    seen.add(k.key_id);
  }

  const workflowShas = args("--workflow-sha").map((s) => s.trim().toLowerCase());
  for (const sha of workflowShas) {
    if (!isFortyHex(sha)) {
      die(
        `--workflow-sha ${JSON.stringify(sha)} is not a 40-character commit SHA. ` +
          "A tag will not do: a tag can be repointed, and the allowlist exists precisely " +
          "because the reusable workflow runs inside every plugin author's repository.",
      );
    }
  }
  if (!workflowShas.length) {
    console.error(
      "sign-trust: WARNING — no --workflow-sha given, so the build-attestation allowlist " +
        "is empty and every release ingest will stop at E_WORKFLOW_NOT_ALLOWED. That is " +
        "the safe direction, but it means no plugin can be listed from a release.",
    );
  }

  const now = new Date();
  const expiresDays = Number(arg("--expires-days") ?? DEFAULT_EXPIRY_DAYS);
  if (!Number.isFinite(expiresDays) || expiresDays <= 0) die("--expires-days must be a positive number");
  const expires = new Date(now.getTime() + expiresDays * 86400_000);

  const serialArg = arg("--serial");
  const serial = serialArg !== undefined ? Number(serialArg) : previousSerial(outPath) + 1;
  if (!Number.isInteger(serial) || serial < 1) die("--serial must be an integer of at least 1");

  const notAfter = notAfterFlags(indexKeys, now);
  const carried = previousNotAfter(outPath);
  for (const k of indexKeys) {
    if (carried.has(k.key_id) && !notAfter.has(k.key_id)) {
      die(
        `${path.relative(REPO, outPath)} gives ${k.key_id} not_after ${carried.get(k.key_id)}, and no ` +
          `--not-after ${k.key_id}=… was passed, so this document would drop it — an end of life ` +
          `removed by omission. Pass --not-after ${k.key_id}=${carried.get(k.key_id)} to keep it, ` +
          "or another value to change it.",
      );
    }
  }
  for (const [keyId, value] of notAfter) {
    if (Date.parse(value) < expires.getTime()) {
      console.error(
        `sign-trust: WARNING — ${keyId} stops at ${value}, before this document expires ` +
          `(${expires.toISOString().replace(/\.\d{3}Z$/, "Z")}). Right for the outgoing key of a ` +
          "rotation; for any other key it is a second date on which the catalogue stops verifying.",
      );
    }
  }

  const kind = kindKeysToWrite(outPath, now);

  const signed = {
    schema: TRUST_SCHEMA,
    serial,
    issued_at: now.toISOString().replace(/\.\d{3}Z$/, "Z"),
    expires_at: expires.toISOString().replace(/\.\d{3}Z$/, "Z"),
    index_keys: indexKeys.map((k) => ({
      key_id: k.key_id,
      public_key: k.public_key,
      not_before: now.toISOString().replace(/\.\d{3}Z$/, "Z"),
      // A `not_after` only when one is asked for (--not-after), never by
      // default. The document's own `expires_at` is the outer bound, and a
      // deadline nobody chose is another date on which the catalogue can stop
      // working for a reason nobody remembers. Two cases choose one: a
      // rotation, on the key being retired, so the two windows overlap while
      // daemons refresh; and a renewal giving a key an end of life (ROLL-45).
      // A not_after the published document already carries is refused above
      // unless restated, so it is never dropped by omission either.
      ...(notAfter.has(k.key_id) ? { not_after: notAfter.get(k.key_id) } : {}),
    })),
    reusable_workflow_shas: workflowShas,
    // Only when there is one: a document without kind keys keeps the bytes it
    // had before the member existed.
    ...(kind.keys.length ? { kind_keys: kind.keys } : {}),
  };
  const kindProblems = kindKeyProblems(signed);
  if (kindProblems.length) die(`refusing to write kind_keys that break the content catalogue's rules:\n  - ${kindProblems.join("\n  - ")}`);

  const doc = {
    $comment:
      "The Astra registry's delegation document. Signed by a ROOT key; names the index key " +
      "that signs index.json and revocations.json, and the reusable-workflow commits the bot " +
      "will accept in a build attestation. Only the `signed` member is covered by the " +
      "signatures. Produced by tools/sign-trust.mjs; verify with --verify.",
    ...signEnvelope({ domain: TRUST_SCHEMA, signed, signers: [signer] }),
  };

  // Verify what we are about to write, with the same code the bot verifies it
  // with. Signing and then shipping without reading it back is how a signer
  // that quietly produced garbage stays undiscovered until a user finds it.
  const roots = publishedRoots().map((r) => ({
    key_id: r.key_id,
    publicKey: publicKeyFromBase64(r.public_key),
  }));
  const check = verifyEnvelope(doc, TRUST_SCHEMA, roots);
  if (!check.ok) die(`the document this just signed does not verify (${check.reason}) — refusing to write it`);

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${stableStringify(doc)}\n`);

  console.error(
    [
      `wrote ${path.relative(REPO, outPath)}`,
      `  signed by   ${signer.key_id} (${signer.role} root)`,
      `  serial      ${serial}`,
      `  expires     ${signed.expires_at}  — re-sign before this or the catalogue stops verifying`,
      `  delegates   ${indexKeys.map((k) => `${k.key_id}${notAfter.has(k.key_id) ? ` (until ${notAfter.get(k.key_id)})` : ""}`).join(", ")}`,
      `  allows      ${workflowShas.length} reusable-workflow commit(s)`,
      `  kind keys   ${kind.keys.length ? kind.keys.map((k) => `${k.key_id} (${k.kind} ${k.role}, from ${k.not_before})`).join(", ") : "none"}`,
      ...(kind.dropped.length ? [`  DROPPED     ${kind.dropped.map((k) => `${k.key_id} (${k.kind} ${k.role})`).join(", ")}`] : []),
      "",
      "  Commit it, then make sure ASTRA_INDEX_SIGNING_KEY in the `publish`",
      "  environment holds the private half of the key named above.",
      ...(kind.keys.length
        ? ["  Each kind key's private half is its own environment's secret: ops", "  runbooks/sign-trust-json.md \"Kind keys\"."]
        : []),
    ].join("\n"),
  );
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main();
}
