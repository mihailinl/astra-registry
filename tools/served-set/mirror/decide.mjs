// May this set go onto branch `signed`? (contract ROLL-65 (c) to (e))
//
// The witness that named the set is unsigned, and so is everything a host says
// about itself. What decides here is what a client decides by: the root keys
// compiled into this repository, the trust.json they signed, the index keys it
// delegates now, each document's own signature, shape and expiry. And because
// the reader is not one client but the branch every client reads, nothing that
// is committed may go backwards.
//
// What nothing may go back from is the FLOOR: `signed`'s head when it verifies,
// and otherwise its newest ancestor that does. A head somebody spoiled would
// have no serial to stay above, and an old set could follow it.
//
// trust.json and root.json come from `main`, as sign.yml copies them, and the
// host's copies are never committed or compared with it. After a root ceremony
// `main` has the new trust.json first, and a host serves the old one until
// `signed` holds the new: a mirror that asked the two to agree would refuse
// every run from that day on.
//
// Which commit of `main` is decided by the list the commit will hold. The
// `Source-Commit` trailer says "everything withdrawn up to here is in this
// list", so it is the newest commit that is true of, and not `main`'s head: a
// withdrawal merged a minute ago is not in a list signed before it, and a
// commit that claimed it was would switch off the alarm that waits for it.
//
// It reads no file, asks no git and has no clock: `main` is answered by the
// functions it is handed, so every refusal below can be watched in
// tools/selftest/mirror.mjs.

import { fingerprintOf, rootFileProblems } from "../../../bot/lib/roots.mjs";
import { CATALOG_TTL_DAYS, REVOCATIONS_SCHEMA, REVOCATION_TTL_DAYS, TRUST_SCHEMA, verifyEnvelope } from "../../../bot/lib/sign.mjs";
import { revocationsShapeProblem } from "../../lib/signed-shape.mjs";
import { isTime } from "../../lib/time.mjs";
import { WITNESS_FORWARD_SKEW_MS, hasDuplicateMembers, keysValidAt } from "../catalogue-host.mjs";
import { DOCUMENT_DOMAINS, refusesDroppedKey } from "../../signer/key-window.mjs";
import { indexSchemaProblem } from "../../signer/plan.mjs";
import { trustProblem } from "../../signer/run.mjs";
import {
  SIGNED_FILES, contentOf, indexSizeVerdict, inertLine, recordStringProblems, rootCatalogueGate, supersetProblem,
} from "../../signer/signed.mjs";

/**
 * The one index key the oldest clients verify a withdrawal list with
 * (SERVE-30): they hold a trust.json from before the service had a key, and a
 * list it did not sign reads to them as no list.
 */
export const OLDEST_CLIENTS_KEY_ID = "astra-index-2026a";

/** Why a complete set was refused, or could not be landed (run.mjs). */
export const DECIDE_CODES = Object.freeze({
  noHead: "MIRROR_NO_SIGNED_HEAD",
  noFloor: "MIRROR_NO_VERIFIED_SET_ON_SIGNED",
  main: "MIRROR_MAIN_HAS_NO_TRUST",
  source: "MIRROR_SOURCE_COMMIT_REFUSED",
  malformed: "MIRROR_DOCUMENT_MALFORMED",
  unverified: "MIRROR_NOT_VERIFIED",
  expired: "MIRROR_EXPIRED",
  backwards: "MIRROR_WOULD_GO_BACKWARDS",
  catalogue: "MIRROR_CATALOGUE_REFUSED",
  moved: "MIRROR_SIGNED_KEPT_MOVING",
  repeated: "MIRROR_RUN_ALREADY_COMMITTED",
  git: "MIRROR_GIT_FAILED",
});

const ROOT_SCHEMA = "astra.registry.root/1";

class Refusal extends Error {
  constructor(code, why) {
    super(inertLine(why));
    this.code = code;
  }
}
const refuse = (code, why) => { throw new Refusal(code, why); };

/** Why a signed document's times are not ones to publish now, as a thrown refusal. */
function holdTimes({ file, signed, ttlDays, now }) {
  const { issued_at: issued, expires_at: expires } = signed;
  if (!isTime(issued) || !isTime(expires)) refuse(DECIDE_CODES.malformed, `${file} carries a time that is not a §0.7 time`);
  if (Date.parse(expires) <= Date.parse(now)) refuse(DECIDE_CODES.expired, `${file} expired at ${expires}`);
  // A document from the future would outrank every honest one at its serial
  // until its date came, and nothing here could be mirrored over it.
  if (Date.parse(issued) - Date.parse(now) > WITNESS_FORWARD_SKEW_MS) {
    refuse(DECIDE_CODES.malformed, `${file} was issued in the future, at ${issued}`);
  }
  if (Date.parse(expires) - Date.parse(issued) > ttlDays * 86_400_000) {
    refuse(DECIDE_CODES.malformed, `${file} is good for more than its ${ttlDays} days, so an old copy would outlive the ones after it`);
  }
}

/**
 * ROLL-65 (f) and SERVE-89: may this document replace the floor's? `true` when
 * it goes forward, a refusal when it goes back.
 *
 * `false` is the third answer, the floor's own serial issued no later: the two
 * signers build the same content from the same commit, each at its own minute,
 * so the one already on the branch is as good and is left there. A run that
 * was red about it would be red every time the signer had been the quicker.
 */
function goesForward({ name, signed, floor }) {
  const at = floor.documents[name].signed;
  const file = SIGNED_FILES[name];
  const later = Date.parse(signed.issued_at) > Date.parse(at.issued_at);
  if (signed.serial === at.serial) return later;
  if (signed.serial < at.serial) refuse(DECIDE_CODES.backwards, `${file} is at serial ${signed.serial}, and \`signed\` holds ${at.serial}`);
  if (!later) {
    refuse(DECIDE_CODES.backwards,
      `${file} (serial ${signed.serial}) was issued at ${signed.issued_at}, not after the serial ${at.serial} \`signed\` holds, of ${at.issued_at} (SERVE-89)`);
  }
  return true;
}

/**
 * A number a client does not read as this document's signer wrote it, or null.
 *
 * The signature is over the canonical form and the mirror commits the bytes. So
 * a host that holds no key can write `2.0` or `0.2e1` for a signed `2`: the
 * signature verifies here, and Astra, which reads whole numbers, refuses the
 * file. A number past 2^53 is read as another one before it is canonicalised.
 */
function numberProblem(text) {
  const outsideStrings = text.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  for (const [token] of outsideStrings.matchAll(/-?\d[\d.eE+-]*/g)) {
    if (!/^(?:0|[1-9]\d*)$/.test(token) || !Number.isSafeInteger(Number(token))) return token;
  }
  return null;
}

/** The document a client would parse, or a refusal. */
function parsed(name, bytes) {
  const file = SIGNED_FILES[name];
  const [bad] = recordStringProblems(bytes);
  if (bad) refuse(DECIDE_CODES.malformed, `${file}: ${bad.path} carries ${bad.problem} (contract §0.7)`);
  const text = bytes.toString("utf8");
  const doc = JSON.parse(text);
  if (hasDuplicateMembers(text, doc)) refuse(DECIDE_CODES.malformed, `${file} names a member twice, which a client refuses`);
  const number = numberProblem(text);
  if (number) refuse(DECIDE_CODES.malformed, `${file} writes a number as ${number.slice(0, 40)}, and a client reads plain whole numbers alone`);
  return doc;
}

/**
 * Why `main`'s root.json is not one to publish, or null. Nothing signs it and
 * it does not expire, so what holds it is its schema and the roots compiled
 * into this repository, as the service holds it to its own (SERVE-16). A root
 * the file does not have yet is a step of a rotation and passes, as it does in
 * bot/check-roots.mjs; one that nobody compiled in does not.
 */
function rootProblem(doc, rootKeys) {
  if (doc?.schema !== ROOT_SCHEMA) return `its schema is not ${ROOT_SCHEMA}`;
  if (Array.isArray(doc.roots) && !doc.roots.length) return "it names no root key";
  const compiled = rootKeys.map(({ key_id, publicKey }) => {
    const public_key = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64");
    return { key_id, public_key, fingerprint_sha256: fingerprintOf(public_key) };
  });
  return rootFileProblems(doc, compiled).problems[0] ?? null;
}

/** Signed by a key trust.json delegates for now, in this document's own domain. */
function holdSignature(name, doc, keys) {
  const r = verifyEnvelope(doc, DOCUMENT_DOMAINS[name], keys);
  if (!r.ok) {
    refuse(DECIDE_CODES.unverified,
      `${SIGNED_FILES[name]} is signed by no key main's trust.json delegates for now (${r.reason}; it offers ${r.offered.join(", ") || "no signature"})`);
  }
}

function judge({ set, head, floor, main, now, rootKeys, maxIndexBytes }) {
  const { documents, assets, witness } = set;
  if (!head?.present) {
    refuse(DECIDE_CODES.noHead, `\`signed\` could not be read (${head?.reason ?? "no reason given"}), so there is nothing to go forward from`);
  }
  const notes = [];
  if (!head.verified) {
    const why = `\`signed\`'s head ${head.sha.slice(0, 12)} does not verify (${head.verify_problems.map(inertLine).join("; ")})`;
    if (!floor) refuse(DECIDE_CODES.noFloor, `${why}, and no commit under it does, so there is nothing to go forward from`);
    notes.push(`${why}; nothing may go back from ${floor.sha.slice(0, 12)}, the newest commit under it that does`);
  }
  const floorBytes = (name) => Buffer.from(floor.bytes[name], "utf8");

  // ── which of the two documents move ───────────────────────────────────────
  // The list is asked with the trust.json of main's tip. A document that moves
  // is verified again below, under the trust.json it is committed beside.
  const index = parsed("index", documents.index);
  const indexMoves = goesForward({ name: "index", signed: index.signed ?? {}, floor });

  const list = JSON.parse(documents.revocations.toString("utf8"));
  const oldest = keysValidAt(main.tip.trust?.toString("utf8") ?? "{}", now).filter((k) => k.key_id === OLDEST_CLIENTS_KEY_ID);
  const carriable = verifyEnvelope(list, REVOCATIONS_SCHEMA, oldest).ok;
  const listMoves = carriable && goesForward({ name: "revocations", signed: list.signed, floor });
  if (!carriable && !head.verified) {
    // The floor's list would verify, and it can be older than a withdrawal the
    // signer has published since. sign.yml is what signs a list here.
    refuse(DECIDE_CODES.unverified,
      `the host's list carries no signature by ${OLDEST_CLIENTS_KEY_ID}, and \`signed\`'s head does not verify, so there is no list to keep`);
  }
  if (!carriable) {
    notes.push(
      `the host's withdrawal list (serial ${list.signed.serial}) carries no signature by ${OLDEST_CLIENTS_KEY_ID}, so ` +
      `\`signed\` keeps the one it has (serial ${floor.documents.revocations.signed.serial}); the catalogue is mirrored without it (SERVE-30)`,
    );
  }
  const indexBytes = indexMoves ? documents.index : floorBytes("index");
  const listBytes = listMoves ? documents.revocations : floorBytes("revocations");
  const listSerial = (listMoves ? list : floor.documents.revocations).signed.serial;

  // ── the commits the trailers name (ROLL-65 (d), TRUST-43a) ────────────────
  let source = main.newestWithListSerial(listSerial);
  if (!source) {
    refuse(DECIDE_CODES.source, `no commit of main@${main.tip.sha.slice(0, 12)} gives the withdrawal list serial ${listSerial} (DEC-9), so there is none to name as Source-Commit`);
  }
  if (main.floorSource && !main.contains(main.floorSource, source.sha)) {
    // The signer carried an old list past a failed build, under that run's own
    // commit. Naming the commit the list really covers would take `signed`
    // back; with nothing to move there is nothing to name.
    if (indexMoves || listMoves) {
      refuse(DECIDE_CODES.source,
        `the withdrawal list (serial ${listSerial}) covers main up to ${source.sha.slice(0, 12)}, which is older than the ` +
        `Source-Commit ${main.floorSource.slice(0, 12)} on \`signed\`; nothing is mirrored until the list is signed again`);
    }
    source = { sha: main.floorSource, trust: floorBytes("trust"), root: floorBytes("root") };
  }
  for (const name of ["trust", "root"]) {
    if (!source[name]) refuse(DECIDE_CODES.main, `main@${source.sha.slice(0, 12)} has no ${SIGNED_FILES[name]} to commit beside the catalogue`);
  }
  // A catalogue that stays keeps the commit it was published with (D4).
  const indexSource = indexMoves ? witness.index_source_commit : main.floorIndexSource;
  if (indexMoves) {
    if (!main.contains(indexSource, main.tip.sha)) refuse(DECIDE_CODES.source, `the witness's index_source_commit ${indexSource} is not a commit on main`);
    if (!main.contains(indexSource, source.sha)) {
      refuse(DECIDE_CODES.source,
        `the witness's index_source_commit ${indexSource.slice(0, 12)} is newer than ${source.sha.slice(0, 12)}, the last commit the withdrawal list ` +
        `(serial ${listSerial}) covers; the catalogue follows once the list does`);
    }
    // The service refuses a commit that names an older line of main than the
    // catalogue it replaces (TRUST-43a).
    if (main.floorIndexSource && !main.contains(main.floorIndexSource, indexSource)) {
      refuse(DECIDE_CODES.source,
        `the witness's index_source_commit ${indexSource} neither equals nor descends from ${main.floorIndexSource}, which \`signed\`'s catalogue was made from (TRUST-43a)`);
    }
  } else if (!indexSource) {
    refuse(DECIDE_CODES.source, "the commit on `signed` names no Index-Source-Commit, so a commit that keeps its catalogue could name none either");
  }

  // ── the chain, as a client follows it ─────────────────────────────────────
  const trust = parsed("trust", source.trust);
  const rootWhy = rootProblem(parsed("root", source.root), rootKeys);
  if (rootWhy) refuse(DECIDE_CODES.main, `main's ${SIGNED_FILES.root}: ${rootWhy}`);
  if (trust.signed?.schema !== TRUST_SCHEMA) refuse(DECIDE_CODES.main, `main's ${SIGNED_FILES.trust}: its schema is not ${TRUST_SCHEMA}`);
  const why = trustProblem(trust, { rootKeys, headTrust: floor.documents.trust, now });
  if (why) {
    const expired = Date.parse(trust.signed?.expires_at) <= Date.parse(now);
    refuse(expired ? DECIDE_CODES.expired : DECIDE_CODES.unverified, `main's ${SIGNED_FILES.trust}: ${why}`);
  }
  const keys = keysValidAt(source.trust.toString("utf8"), now);

  // The catalogue the host serves, whether it moves or not: a run is green
  // only about a host whose clients can read what it serves.
  holdSignature("index", index, keys);
  const shape = indexSchemaProblem({ doc: index });
  if (shape) refuse(DECIDE_CODES.malformed, shape);
  holdTimes({ file: SIGNED_FILES.index, signed: index.signed, ttlDays: CATALOG_TTL_DAYS, now });
  const size = indexSizeVerdict(documents.index.length, maxIndexBytes, "signed");
  if (!size.ok) refuse(DECIDE_CODES.catalogue, size.message);
  if (indexMoves) {
    // The signer's own gate over a catalogue somebody else built: its values,
    // its assets, DEC-9's count at the commit it names, TRUST-28 and TRUST-51.
    const gate = rootCatalogueGate({
      prepared: { ok: true, failures: [], notes: [], candidate: index, assets, serial: index.signed.serial },
      serial: main.indexSerialAt(indexSource), head: floor,
    });
    if (!gate.ok) refuse(DECIDE_CODES.catalogue, gate.failures.join("; "));
  }

  if (listMoves) {
    parsed("revocations", documents.revocations);
    holdSignature("revocations", list, keys);
    const listShape = revocationsShapeProblem({ ...list, signatures: [], signed: contentOf(list) });
    if (listShape) refuse(DECIDE_CODES.malformed, listShape);
    holdTimes({ file: SIGNED_FILES.revocations, signed: list.signed, ttlDays: REVOCATION_TTL_DAYS, now });
    // At an equal serial a client only ever adds entries, so one that is gone
    // from the new list would be gone for some clients and not for others.
    const lost = listSerial === floor.documents.revocations.signed.serial ? supersetProblem(list, floor) : null;
    if (lost) refuse(DECIDE_CODES.backwards, lost);
  }
  // SERVE-95: a document that stays is a real signature by a key that was
  // trusted when it was made, and it has to verify beside THIS trust.json.
  const stays = [["index", indexMoves], ["revocations", listMoves]].filter(([, moves]) => !moves).map(([name]) => name);
  const [dropped] = refusesDroppedKey({
    trust, documents: stays.map((name) => ({ name: SIGNED_FILES[name], domain: DOCUMENT_DOMAINS[name], doc: floor.documents[name] })),
  });
  if (dropped) refuse(DECIDE_CODES.unverified, dropped);

  const files = {
    [SIGNED_FILES.index]: indexBytes,
    [SIGNED_FILES.revocations]: listBytes,
    [SIGNED_FILES.trust]: source.trust,
    [SIGNED_FILES.root]: source.root,
  };
  const moved = Object.entries(SIGNED_FILES)
    .filter(([name, rel]) => typeof head.bytes[name] !== "string" || !files[rel].equals(Buffer.from(head.bytes[name], "utf8")))
    .map(([name]) => name);
  const said = (name, bytes) => (moved.includes(name) ? "mirrored" : bytes.equals(files[SIGNED_FILES[name]]) ? "unchanged" : "kept");
  return {
    action: moved.length ? "commit" : "unchanged",
    sourceCommit: source.sha,
    indexSourceCommit: indexSource,
    moved,
    files: { ...files, ...(indexMoves ? Object.fromEntries(assets) : main.floorAssets()) },
    documents: {
      index: { decision: said("index", documents.index), serial: (indexMoves ? index : floor.documents.index).signed.serial },
      revocations: { decision: said("revocations", documents.revocations), serial: listSerial },
    },
    notes,
  };
}

/**
 * What to do with one complete set.
 *
 * @param {object} o
 * @param {object} o.set   `completeSet`'s answer (fetch.mjs)
 * @param {object} o.head  `fetchSignedHead`'s answer, read with the root keys
 * @param {object|null} o.floor  the newest commit of `signed` that verifies, in the same shape: the head itself, or
 *   an ancestor when it does not; null when none does (run.mjs, `floorOf`)
 * @param {object} o.main  what `main` says (run.mjs, `mainFacts`): its `tip`; `newestWithListSerial(serial)`,
 *   the newest commit DEC-9 gives that list serial at, or null, both as `{sha, trust: Buffer|null, root: Buffer|null}`;
 *   `contains(ancestor, descendant)`; `indexSerialAt(sha)`; `floorSource` and `floorIndexSource`, the
 *   floor's trailers or null; and `floorAssets()`, the asset files beside the floor's catalogue
 * @param {string} o.now   RFC 3339
 * @param {object[]} o.rootKeys  the compiled roots, or a suite's TEST roots
 * @param {number} o.maxIndexBytes  policy/limits.json's ceiling (SERVE-49)
 * @returns {{action: "commit"|"unchanged", sourceCommit: string, indexSourceCommit: string, moved: string[], files: Record<string, Buffer>, documents: object, notes: string[]}
 *   | {action: "refuse", code: string, why: string}}
 */
export function decideMirror(o) {
  try {
    return judge(o);
  } catch (e) {
    if (e instanceof Refusal) return { action: "refuse", code: e.code, why: e.message };
    // Bytes from outside that make a check throw are bytes that did not pass it.
    return { action: "refuse", code: DECIDE_CODES.malformed, why: `the set could not be judged (${inertLine(e?.message ?? e)})` };
  }
}
