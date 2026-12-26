// The build-and-check half of a signer run: `sign.yml`'s `prepare` job,
// which holds no key (contract 6.48.0; the narrowing plan's step 3). It
// validates the sources, builds the catalogue and runs every check on it —
// the schema, the size, the asset files, the index budget (`catalogueGate`) —
// and builds the withdrawal list from the advisories (`listGate`).
// tools/signer/prepare.mjs uploads both unsigned, with each one's verdict,
// for the `publish` job, whose root code (tools/signer/signed.mjs) reads them
// as data and decides what is signed. Not a trust-root file: this is the code
// that left the job holding the key. `planRun` is both halves in one process,
// for the suites.
//
// What the signer is going to do this run, decided before anything is signed.
//
// One run, two documents, and D4's rule that **each document stands alone**:
// every run regenerates both from main's head, each passes or fails its own
// gates, and a document that fails is carried forward byte for byte from
// `signed`'s head while the other one still commits. A signer that refused the
// whole run on one bad listing would hold a withdrawal back behind a catalogue
// problem, which is the one direction the estate cannot afford.
//
// Everything here is a decision, not an act. Nothing in this file signs, holds
// a key, pushes, or writes a file; it reads git and the working tree and
// returns what the workflow should do. That is deliberate: the plan is the part
// with rules in it, and a rule inside a workflow step is a rule with no test.
//
// ── the serials are D3's, at the Source-Commit ──────────────────────────────
//
//   catalogue: git rev-list --count <sha> -- CATALOGUE_PATHSPEC
//   list:      git rev-list --count --full-history <sha> -- SERIAL_PATHSPEC  + 1
//
// `SERIAL_PATHSPEC` and `SERIAL_FLAGS` are `tools/lib/revocations.mjs`'s, and
// SERVE-85's clock reads the same exports; the reason each is one export, why
// the pathspec is the whole `tools/revocations` directory, and why the list
// counts `--full-history` while the catalogue counts by git's default (a
// default count can go down at a merge; contract DEC-9 from 0.35.0) are
// written there.
//
// The signer is the only thing that assigns them. The two regenerations count
// at HEAD, and both add one when `git status` shows anything under their
// pathspec, because a regeneration runs before the commit it is written for:
// `tools/build-index.mjs` since `a85c198`, and `tools/lib/revocations.mjs`'s
// `resolveSerial` since ops register entry 69 (until then it wrote HEAD's
// serial with an advisory staged, one short of what this file assigns at the
// commit that lands it; the measurement is in its comment). The list's
// `resolveSerial` also adds the reserved zero, the `+ 1` above. The signer
// counts at a commit that already exists, so it adds nothing for a pending
// change. `serialsAt` is where the signer's half lives, once, and
// `tools/selftest/revocations.mjs` holds a regeneration before a commit to it
// at the commit that lands it.
//
// ── what a "change" is ──────────────────────────────────────────────────────
//
// A document is unchanged when its CONTENT matches the head's — everything in
// `signed` except `issued_at` and `expires_at`, which are properties of the
// publication rather than of the catalogue. An unchanged document is re-signed
// only once the head's is 20 hours old (D4's cadence, inside the list's 7-day
// TTL with room for a missed run); a changed one publishes at once.
//
// ── trust.json and root.json are changes too (2026-10-12) ──────────────────
//
// A `signed` commit holds FOUR documents (D2), and two of them are not this
// file's to generate: trust.json and root.json are byte copies of the
// Source-Commit's tree (TRUST-3), made by the root ceremony. Until 2026-10-12
// `planRun` decided whether to commit from the catalogue and the list alone,
// so a Source-Commit that changed only trust.json committed nothing. Measured
// on the root ceremony: registry #426 merged trust.json serial 3 as `beedffa`,
// and sign.yml's push run 38197920341 logged `catalogue 57 (unchanged), list
// 16 (unchanged); commit=false` and then `nothing changed at this
// Source-Commit, so there is nothing to commit (D4)`. `signed` held serial 2
// until a hand dispatch at 03:48Z (run 38201228997) happened to find the list
// past its 20-hour re-sign. A trust.json that adds a rotated index key or
// drops a compromised one waits the same way.
//
// So `decideCopy` compares the Source-Commit's bytes of each with `signed`'s
// head, and a difference is a reason to commit on its own. The catalogue and
// the list keep their own decisions — an unchanged one is re-committed byte
// for byte, a re-sign still waits for its cadence — and every check
// `tools/signer/run.mjs` makes over the whole commit (§0.7, SERVE-95,
// TRUST-43a, the fast-forward push) is made over this one too. The one that
// refuses is SERVE-95: a trust.json that drops the key the unchanged
// documents are signed by commits nothing, because they would not verify
// beside it. That is D10's compromise with nothing else in the Source-Commit,
// and D10 step 4 wants both documents re-signed in that run instead; this
// plan does not do that yet, so that run is refused rather than published,
// exactly as `tools/selftest/rehearsal-r2.mjs`'s "D10's own inputs alone
// commit nothing" records.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { signIndex } from "../../bot/sign-index.mjs";
import { buildCatalogue } from "../build-index.mjs";
import { assetFilesFor } from "../lib/catalogue-assets.mjs";
import { catalogueStringify, stableStringify } from "../lib/canonical.mjs";
import { indexBudget, largestLine } from "../lib/index-budget.mjs";
import { validate as validateSchema } from "../lib/jsonschema.mjs";
import { buildRevocations } from "../lib/revocations.mjs";
import { revocationsShapeProblem } from "../lib/signed-shape.mjs";
import { runValidation } from "../validate.mjs";
import {
  indexSizeVerdict, maxIndexBytes, planSigning, pluginsWithoutPublisher, serialsAt,
} from "./signed.mjs";
import { blobRawAt } from "./git.mjs";
import { readSignedHistory } from "../lib/signed-versions.mjs";
import { restoreServedBytes, restoredAssets } from "../lib/served-restore.mjs";

/** This checkout: the schema the catalogue is checked against is read from here, never from the tree under test. */
const REPO_ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));

// The decisions root code makes (the signed head, the serials, the list's
// gate, each document's decision, the byte copies and the signing plan) moved
// to tools/signer/signed.mjs with the split; re-exported here for the readers
// that knew them in this file (tools/served-set/, the selftest).
export {
  BACKSTOP_RESIGN_AFTER_HOURS, CATALOGUE_PATHSPEC, COPIED_DOCUMENTS, RESIGN_AFTER_HOURS, RESIGN_HOURS_BY_EVENT,
  SIGNED_BRANCH, SIGNED_FILES, carryAlert, contentOf, copiesAt, decideCopy, decideDocument, fetchSignedHead,
  indexSizeVerdict, maxIndexBytes, planSigning, pluginsWithoutPublisher, resignAfterHoursFor, serialsAt,
} from "./signed.mjs";

/**
 * The listing members a commit outside plugins/ may teach the generator, and
 * which the signer therefore withholds at an equal serial when an entry GAINS
 * them (`withholdGainedMembers`).
 *
 *   - `owner_id` (ID-77, contract 6.34.0/6.35.2);
 *   - `icon` and `readme_file` (contract 6.28.0): the content-addressed pair
 *     beside the unchanged inline `icon_url` and `readme`.
 */
export const WITHHELD_ON_GAIN = Object.freeze(["owner_id", "icon", "readme_file", "starts_with", "languages"]);

/**
 * A member's introduction at an equal serial: `candidate` with each of
 * `members` taken off every entry that gained it where `headDoc`'s entry has
 * none.
 *
 * The generator learned these members after listings existed, so the commit
 * that taught it renders them differently at an unchanged serial, and nothing
 * under plugins/ can honestly move with it (BOT-54's door). Signing that
 * content at the same serial would break TRUST-28; carrying the served
 * catalogue instead pages on every run and lets it age towards expiry. So the
 * gain is withheld: the signer signs what is served (re-signing it on
 * schedule, as for any unchanged catalogue), and the next commit under
 * plugins/ raises the serial and publishes every gained member at once. An
 * absent `owner_id` is today's behaviour in the client (the name pin), and an
 * absent pair is the inline `icon_url` and `readme` every client reads, so
 * nothing is lost meanwhile.
 *
 * Only a GAIN is withheld. An entry whose member changed or was lost, a new
 * entry, or any other difference is left in place, so TRUST-28 still refuses
 * it.
 *
 * @returns {{doc: object, ids: string[], members: string[]}} a copy of
 *   `candidate`, the ids of the entries something was withheld from, and the
 *   members withheld
 */
export function withholdGainedMembers(candidate, headDoc, members = WITHHELD_ON_GAIN) {
  const doc = structuredClone(candidate);
  const plugins = (doc?.signed ?? doc)?.plugins ?? [];
  const headEntries = new Map(((headDoc?.signed ?? headDoc)?.plugins ?? []).map((e) => [e?.id, e ?? {}]));
  const ids = new Set();
  const withheld = new Set();
  for (const entry of plugins) {
    const before = headEntries.get(entry?.id);
    if (!before) continue;
    for (const member of members) {
      if (Object.hasOwn(entry ?? {}, member) && !Object.hasOwn(before, member)) {
        delete entry[member];
        ids.add(entry.id);
        withheld.add(member);
      }
    }
  }
  return { doc, ids: [...ids], members: members.filter((m) => withheld.has(m)) };
}

/** The note a withheld gain leaves, one spelling for the signer and the selftest that predicts it. */
export function withheldNote(held, serial) {
  const n = held.ids.length;
  return `${n} entr${n === 1 ? "y gains" : "ies gain"} ${held.members.map((m) => `\`${m}\``).join(", ")} at serial ` +
    `${serial}; withheld until a commit under plugins/ raises the serial (TRUST-28): ${held.ids.join(", ")}`;
}

/**
 * Contract 6.38.0: the inline `readme` the generator now omits (BOT-109) can
 * leave every listing at an UNCHANGED serial, because what moves it is a
 * commit outside plugins/ (a publisher, a decision, a policy file, the
 * generator, or the `FLOOR_READS_README_FILE` flip) that pushes the inline
 * build over the 90% line. Signed as it is, that is a TRUST-28 difference at
 * one serial, and the run would carry and page until the next plugins/ commit.
 * So the loss is withheld like a gain: for each entry whose head entry has a
 * `readme` and whose candidate has none but has a `readme_file`, the head's
 * `readme` is put back (plugins/ is unchanged at equal serial, so it is the
 * same text). The next commit under plugins/ raises the serial and the
 * omission publishes at once.
 *
 * ONLY that case. An entry losing `readme` without a `readme_file`, or
 * changing it, is left alone, so TRUST-28 still refuses it.
 *
 * @returns {{doc: object, ids: string[]}}
 */
export function withholdReadmeLoss(candidate, headDoc) {
  const doc = structuredClone(candidate);
  const plugins = (doc?.signed ?? doc)?.plugins ?? [];
  const headEntries = new Map(((headDoc?.signed ?? headDoc)?.plugins ?? []).map((e) => [e?.id, e ?? {}]));
  const ids = [];
  for (const entry of plugins) {
    const before = headEntries.get(entry?.id);
    if (!before || !Object.hasOwn(before, "readme")) continue;
    if (Object.hasOwn(entry ?? {}, "readme") || !Object.hasOwn(entry ?? {}, "readme_file")) continue;
    entry.readme = before.readme;
    ids.push(entry.id);
  }
  return { doc, ids };
}

/** The note a withheld README omission leaves, one spelling for the signer and the selftest that predicts it. */
export function readmeLossNote(held, serial) {
  const n = held.ids.length;
  return `${n} entr${n === 1 ? "y loses" : "ies lose"} the inline \`readme\` at serial ${serial} (contract 6.38.0); ` +
    `withheld until a commit under plugins/ raises the serial (TRUST-28): ${held.ids.join(", ")}`;
}

/**
 * Run the validator the way the signer must: `--allow-staging`, no
 * `ASTRA_PLUGINS_DIR`, nothing downloaded.
 *
 * The environment variable is process-global, so this sets and restores it
 * around the call — which is safe here only because the one suite that calls it
 * runs its modules one at a time and says so in `tools/selftest.mjs`'s header.
 */
export async function validateForSigning({ root }) {
  const prev = process.env.ASTRA_PLUGINS_DIR;
  delete process.env.ASTRA_PLUGINS_DIR;
  try {
    return await runValidation({
      root,
      allowStaging: true,
      allowDirect: false,
      online: false,
      artifactsDir: null,
      index: false,
    });
  } finally {
    if (prev === undefined) delete process.env.ASTRA_PLUGINS_DIR;
    else process.env.ASTRA_PLUGINS_DIR = prev;
  }
}

/**
 * Seam 4, as one function so that it has one place to be wrong in.
 *
 * **A `NOT verified` note never decides anything here.** `tools/validate.mjs`
 * emits one per cross-repository check it could not run — the icon formats, the
 * mirrored limits, the locale vocabulary, the listing caps, the shared locale
 * corpus — and the `publish` job has no AstraPlugins checkout on purpose, so
 * every run emits all of them. `build-index.yml` turns a `NOT verified` line
 * into exit 1, and it is right to: it HAS the checkout, so a note there means a
 * check that should have run did not. The signer does not have one and must
 * never grow one, because signing that waits on another repository is signing
 * that stops when that repository is unavailable — which is the state a
 * withdrawal is most likely to be needed in.
 *
 * So the notes are recorded, printed and carried into the run's record, and the
 * verdict reads `report.errors` and nothing else.
 */
export function gateVerdict(report) {
  return {
    ok: report.errors.length === 0,
    failures: report.errors.map((e) => `${e.where}: ${e.message}`),
    notes: report.notes.map((n) => `${n.where}: ${n.message}`),
  };
}

/**
 * The catalogue's gates (D4), all of them, collected rather than short-circuited.
 *
 * @param {{root: string, serial: number, head: object, limit: number}} opts
 */
export async function catalogueGate({ root, serial, head, limit }) {
  const failures = [];
  const notes = [];
  // Pages that are not carries: the run publishes, and somebody has to look.
  const alerts = [];

  const { report } = await validateForSigning({ root });
  const verdict = gateVerdict(report);
  notes.push(...verdict.notes);
  failures.push(...verdict.failures);

  let candidate = null;
  let bytes = null;
  // The files the candidate's `icon` and `readme_file` members name (contract
  // 6.28.0), from the same read of the sources; the run writes them beside it
  // (BOT-109, tools/signer/run.mjs).
  let assets = new Map();
  try {
    ({ doc: candidate, assets } = buildCatalogue({ root, serial }));
    bytes = catalogueStringify(candidate);
    // Generate twice and diff. Not a formality: the generator walks a
    // directory, reads icons and READMEs off disk and sorts what it finds, and
    // the day one of those orderings stops being total is the day two runs an
    // hour apart publish two different catalogues at one serial, each verifying
    // perfectly.
    const again = catalogueStringify(buildCatalogue({ root, serial }).doc);
    if (again !== bytes) {
      failures.push("two generations of the catalogue at one serial produced different bytes");
    }
  } catch (e) {
    failures.push(`the catalogue does not generate: ${e.message}`);
    return { ok: false, failures, notes, alerts, candidate: null, bytes: null, assets: new Map(), serial };
  }

  // A version `signed` ever listed keeps its bytes (`servedBytesProblems`):
  // restored from the head where the head lists it, a failure only where it
  // does not. Before every comparison with the head below, so TRUST-28's
  // equal-serial check sees the catalogue that would be signed.
  const served = servedBytesProblems({ root, candidate, head });
  failures.push(...served.failures);
  notes.push(...served.notes);
  alerts.push(...served.alerts);
  if (served.candidate !== candidate) {
    candidate = served.candidate;
    bytes = catalogueStringify(candidate);
    // Exactly the files the restored candidate names (BOT-109).
    const restored = restoredAssets({
      candidate, known: assets, fromHead: (rel) => (head.sha ? blobRawAt({ root, ref: head.sha, path: rel }) : null),
    });
    assets = restored.assets;
    failures.push(...restored.problems);
  }

  // The generator's output, before signing. A necessary condition only:
  // signing adds `issued_at`, `expires_at` and the signatures, so SERVE-49
  // holds on the signed bytes in `tools/signer/run.mjs` (ops couplings 155).
  // This stays because it refuses before a key is touched and names the size
  // an author's listing moved.
  const size = indexSizeVerdict(Buffer.byteLength(bytes, "utf8"), limit);
  if (!size.ok) failures.push(size.message);

  // A head is compared against only once it is verified (signed.mjs,
  // `withHeadVerdict`): a forged one would raise the floor, or, at an equal
  // serial, hand its own members to the withholding below.
  const headDoc = head?.present && head.verified === true ? head.documents.index : null;
  if (headDoc) {
    const headSerial = headDoc?.signed?.serial;
    if (Number.isSafeInteger(headSerial)) {
      if (serial < headSerial) {
        // SERVE-36. D3 says the counts only rise, because ROLL-5 forbids
        // rewriting `main` — so a lower one is not a smaller catalogue, it is
        // evidence that something the serial rests on is no longer true.
        failures.push(
          `the catalogue's serial at the Source-Commit is ${serial} and \`signed\`'s head is ` +
          `${headSerial} (SERVE-36). A serial only falls if main's history was rewritten or the ` +
          `count was taken somewhere other than the Source-Commit.`,
        );
      } else if (serial === headSerial) {
        // TRUST-28. Equal serial must mean equal `plugins/**`, and the
        // publisher block is excluded because `publishers/**` is outside the
        // path the serial counts and may legitimately change under it.
        const now = stableStringify(pluginsWithoutPublisher(candidate));
        const then = stableStringify(pluginsWithoutPublisher(headDoc));
        const lost = now === then ? null : withholdReadmeLoss(candidate, headDoc);
        const held = now === then ? null : withholdGainedMembers(lost.doc, headDoc);
        if ((lost?.ids.length || held?.ids.length) && stableStringify(pluginsWithoutPublisher(held.doc)) === then) {
          // The known equal-serial differences: a member the generator learned
          // gained, or the inline README it now omits (see
          // `withholdGainedMembers`, `withholdReadmeLoss`). Notes, not a carry.
          candidate = held.doc;
          bytes = catalogueStringify(candidate);
          // The restore grew the catalogue past the size the early gate measured.
          const after = indexSizeVerdict(Buffer.byteLength(bytes, "utf8"), limit);
          if (size.ok && !after.ok) failures.push(after.message);
          if (lost.ids.length) notes.push(readmeLossNote(lost, serial));
          if (held.ids.length) notes.push(withheldNote(held, serial));
        } else if (now !== then) {
          failures.push(
            `the catalogue differs from \`signed\`'s head at the same serial ${serial} (TRUST-28). ` +
            `An equal serial has to mean equal listings; the served catalogue is carried until a ` +
            `commit under plugins/ raises the serial.`,
          );
        }
      }
    }
  }

  // The checks the key job no longer runs (contract 6.48.0's TRUST-31): it
  // signs this catalogue only on this gate's pass, and holds the signed bytes
  // to `max_index_bytes` (and root's 16 MiB bound) itself.
  //
  // BOT-109: the files the candidate's members name, from the generator's own
  // read of plugins/**, each within its cap, the total within 6.29.0's, and
  // each holding its member's bytes. Only those go into the artifact.
  const made = assetFilesFor(candidate, (a) => assets?.get(a.rel) ?? null);
  for (const p of made.problems.slice(0, 3)) failures.push(`the catalogue names asset files that cannot be written as its members state (BOT-109): ${p}`);
  if (!made.problems.length) assets = new Map(Object.entries(made.files));

  // The schema, on the catalogue as the key job will sign it: stamped and
  // signed here with a throwaway key, so `issued_at`, `expires_at` and a
  // signature are checked in their places too.
  let signedForm = null;
  try { signedForm = throwawaySigned(candidate); } catch (e) { failures.push(`the catalogue cannot be signed as built (${e.message})`); }
  const schemaProblem = signedForm ? indexSchemaProblem({ doc: signedForm }) : null;
  if (schemaProblem) failures.push(schemaProblem);

  // The index budget's breakdown, which the key job quotes when it pages for
  // this catalogue (tools/lib/index-budget.mjs); the number it pages on is its
  // own, over the bytes it signs.
  const budget = indexBudget({ bytes: Buffer.byteLength(signedForm ? catalogueStringify(signedForm) : bytes, "utf8"), cap: limit, doc: candidate });
  const largest = largestLine(budget);

  return { ok: failures.length === 0, failures, notes, alerts, candidate, bytes, assets, serial, largest };
}

/**
 * A version `signed` ever listed keeps its bytes for ever (owner, 2026-12-17;
 * TRUST-51): `restoreServedBytes` (tools/lib/served-restore.mjs), the one
 * function TRUST-4's regeneration applies too, against the head's catalogue and
 * the whole signed history read from the head's own ref
 * (`refs/astra-signer/signed`, which `fetchSignedHead` fetches whole). Where the
 * head lists a raced version its signed release record is put back and the run
 * pages `RESTORED`; where only an older catalogue did, the catalogue carries.
 *
 * @returns {{failures: string[], notes: string[], alerts: string[], candidate: object}}
 */
export function servedBytesProblems({ root, candidate, head, readHistory = readSignedHistory }) {
  if (!head?.present || !candidate) return { failures: [], notes: [], alerts: [], candidate };
  const history = head.ref ? readHistory(root, { refs: [head.ref] }) : { ok: false, why: "the head names no ref to read history from" };
  // A record is put back only from a verified head (signed.mjs,
  // `withHeadVerdict`): any writer can fast-forward `signed`, and a forged
  // head would have its own record signed under a served version. A head that
  // does not verify still has the history beneath it, which fails any version
  // it lists with another record, and nothing is restored. This is the one
  // refusal past such a head: root compares only against a verified one
  // (`servedRecordProblem`), so that a bad push to `signed` never stops
  // publication.
  if (head.verified !== true) {
    const r = restoreServedBytes({ candidate, headDoc: null, history });
    return {
      ...r,
      notes: ["`signed`'s head is not verified, so TRUST-51 restores nothing from it; its history only refuses", ...r.notes],
    };
  }
  return restoreServedBytes({ candidate, headDoc: head.documents?.index ?? null, history });
}

/** The catalogue's schema, which the signed form is checked against (`indexSchemaProblem`). */
export const INDEX_SCHEMA_PATH = "schema/index-v1.json";

/**
 * Why a signed catalogue does not validate against `schema/index-v1.json`
 * (tools/lib/jsonschema.mjs), or null.
 *
 * The schema is read from beside this module, by literal path, never from the
 * tree under test, as every schema a gate holds a record to is (`loadSchemas`,
 * tools/lib/sources.mjs): the tree a catalogue comes from does not get to
 * supply the rule it is judged by. In the `prepare` job that file IS the
 * Source-Commit's: the job checks out `github.sha`.
 */
export function indexSchemaProblem({ doc, schemaFile = path.join(REPO_ROOT, INDEX_SCHEMA_PATH) }) {
  let schema;
  try { schema = JSON.parse(fs.readFileSync(schemaFile, "utf8")); } catch { schema = null; }
  if (!schema || typeof schema !== "object") {
    return `${INDEX_SCHEMA_PATH} is not readable JSON, so the catalogue cannot be checked against it`;
  }
  const errors = validateSchema(schema, doc);
  if (!errors.length) return null;
  return `the signed catalogue does not validate against ${INDEX_SCHEMA_PATH} (${errors.length} problem(s); first: ` +
    `${errors.slice(0, 3).map((e) => `${e.path} ${e.message}`).join("; ")})`;
}

/** The catalogue signed as the key job signs it, with a key made for this check and thrown away. */
function throwawaySigned(candidate) {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  return signIndex(candidate, { signers: [{ key_id: "prepare-schema-check", privateKey }], issuedAt: new Date() });
}

/**
 * The list's gates (D4), in the prepare job: built from `tools/revocations/**`
 * alone at D3's serial for the Source-Commit, twice, and held to the shape the
 * key job holds it to (tools/lib/signed-shape.mjs) and to SERVE-36's floor.
 * Nothing here reads `registry/v1/revocations.json` on `main`: that file is an
 * unsigned regeneration compared by content at its own serial (ROLL-12), and a
 * stale one — which is what it is between an advisory commit and the next
 * `build-index` run — must not be able to hold a withdrawal back.
 *
 * Built apart from the catalogue, so a catalogue that fails never takes the
 * list with it (D4). This gate's verdict is what the key job takes from it:
 * the bytes it signs are its own build from the same files (`rootListAt`,
 * tools/signer/signed.mjs), which a suite holds byte-equal to this one.
 *
 * @param {{root: string, serial: number, head: object}} opts
 */
export function listGate({ root, serial, head }) {
  const failures = [];
  const notes = [];

  let candidate = null;
  let bytes = null;
  try {
    // Advisory validation, ROLL-50's host refusal and MOD-41's reason rules
    // included, happens inside buildRevocations: it refuses to build from
    // invalid sources.
    candidate = buildRevocations({ root, serial });
    bytes = stableStringify(candidate);
    const again = stableStringify(buildRevocations({ root, serial }));
    if (again !== bytes) {
      failures.push("two generations of the withdrawal list at one serial produced different bytes");
    }
  } catch (e) {
    failures.push(`the withdrawal list does not generate: ${e.message}`);
    return { ok: false, failures, notes, candidate: null, bytes: null, serial };
  }
  const shape = revocationsShapeProblem(candidate);
  if (shape) failures.push(shape);

  const headDoc = head?.present && head.verified === true ? head.documents.revocations : null;
  const headSerial = headDoc?.signed?.serial;
  if (Number.isSafeInteger(headSerial) && serial < headSerial) {
    failures.push(
      `the list's serial at the Source-Commit is ${serial} and \`signed\`'s head is ${headSerial} ` +
      `(SERVE-36). The daemon replaces its set on a strictly greater serial and may only add on an ` +
      `equal one, so a list that goes backwards is a list every armed client refuses.`,
    );
  }

  const ok = failures.length === 0;
  return { ok, failures, notes, candidate: ok ? candidate : null, bytes: ok ? bytes : null, serial };
}

/**
 * The whole run's plan in one process: the prepare job's catalogue gate and
 * root's signing plan over it. What the selftest asks; a signer run splits it
 * across two jobs (tools/signer/prepare.mjs, then tools/signer/run.mjs).
 *
 * @param {object} opts  as `planSigning` (signed.mjs) takes them, less `catalogue`, plus
 * @param {number} [opts.limit]  SERVE-49's cap for the early gate; defaults to policy/limits.json
 */
export async function planRun({ root, sourceCommit, head, limit, ...rest }) {
  const serials = serialsAt({ root, sha: sourceCommit });
  const catalogue = await catalogueGate({ root, serial: serials.index, head, limit: limit ?? maxIndexBytes() });
  const list = listGate({ root, serial: serials.revocations, head });
  return planSigning({ root, sourceCommit, head, catalogue, list, ...rest });
}
