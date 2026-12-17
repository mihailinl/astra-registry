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

import fs from "node:fs";
import path from "node:path";

import { CATALOGUE_PATHSPEC, buildCatalogue } from "../build-index.mjs";
import { SERIAL_FLAGS, SERIAL_PATHSPEC, buildRevocations } from "../lib/revocations.mjs";
import { catalogueStringify, stableStringify } from "../lib/canonical.mjs";
import { REPO_ROOT } from "../lib/sources.mjs";
import { runValidation } from "../validate.mjs";
import { blobAt, blobRawAt, gitMaybe, revCount } from "./git.mjs";
import { assetFilesFor } from "../lib/catalogue-assets.mjs";
import { digestKey, readSignedHistory } from "../lib/signed-versions.mjs";
import { artifactDigests } from "../../bot/lib/policy/release.mjs";

export const SIGNED_BRANCH = "signed";

/**
 * D2: each `signed` commit holds these four documents, and since contract
 * 6.28.0 beside them exactly the asset files the catalogue's `icon` and
 * `readme_file` members name, under `registry/v1/assets/` (BOT-109,
 * tools/lib/catalogue-assets.mjs; written in tools/signer/run.mjs).
 */
export const SIGNED_FILES = {
  index: "registry/v1/index.json",
  revocations: "registry/v1/revocations.json",
  trust: "registry/v1/trust.json",
  root: "registry/v1/root.json",
};

/** D2's two byte copies: never generated or signed here, compared with `signed`'s head. */
export const COPIED_DOCUMENTS = Object.freeze(["trust", "root"]);

/** D4's cadence: an unchanged document is re-signed once the head's is this old. */
export const RESIGN_AFTER_HOURS = 20;

// ── who refreshes an unchanged document (2026-09-24) ────────────────────────
//
// ROLL-14 arms every shipped client only after THREE CONSECUTIVE UNATTENDED
// re-signs, and SERVE-41's re-sign is "attempted, unattended and at least
// hourly" — the schedule. The decision below used to be blind to what started
// the run, so any `push` or `workflow_run` that landed after the 20-hour mark
// re-signed first. Measured on `signed` on 2026-09-24: four of its five
// re-signs were fired by a `push` (de0d294, f2afd04, 5966ccf, 430efba), each
// a merge minutes past the mark, and one by the schedule (5b46b89). With
// several lanes merging a day that resets the unattended count every time,
// and the claim ROLL-14 exists to test — the documents stay fresh with nobody
// watching — is never the one that gets tested.
//
// So an UNCHANGED document is refreshed at 20 h only by the schedule, or by a
// hand dispatch (RUNBOOK §7, the recovery drill). A `push` or `workflow_run`
// run still publishes every CHANGED document at once, exactly as before, and
// refreshes an unchanged one only as a backstop, at 34 h.
//
// Why 34, and why this weakens no bound. The longest gap between two runs of
// any hourly schedule in this repository is 13.34 h (build-index.yml, 472
// scheduled runs from 2026-08-12, the gap ending 2026-08-28T18:47Z); sign.yml's
// own, over its 21 scheduled runs from 2026-09-20T11:36Z to 09-23T23:47Z, is
// 6.26 h, with a mean of 4.21 h. So the schedule's refresh lands by
// 20 + 13.34 = 33.34 h after the last one, before the backstop can pre-empt it,
// and the backstop is under Table 5-C's 36 h operator alarm on the served list,
// its 72 h page, and CLIENT-81's 7-day staleness. The catalogue's 30 days are
// further still. A quiet day with no pushes was already schedule-only.
export const BACKSTOP_RESIGN_AFTER_HOURS = 34;

/**
 * Every event `sign.yml` starts on, and the age at which that run re-signs an
 * unchanged document. `tools/selftest/signer.mjs` holds these keys equal to
 * the workflow's `on:` block, so a trigger added there must choose here.
 */
export const RESIGN_HOURS_BY_EVENT = Object.freeze({
  schedule: RESIGN_AFTER_HOURS,
  workflow_dispatch: RESIGN_AFTER_HOURS,
  push: BACKSTOP_RESIGN_AFTER_HOURS,
  workflow_run: BACKSTOP_RESIGN_AFTER_HOURS,
});

/**
 * The re-sign age for the event that started this run (`GITHUB_EVENT_NAME`).
 * No event is a run from an operator's shell, which gets D4's 20 h. An event
 * `sign.yml` does not list is refused rather than guessed: either answer would
 * be a decision nobody took.
 */
export function resignAfterHoursFor(event) {
  if (event === undefined || event === null || event === "") return RESIGN_AFTER_HOURS;
  if (!Object.hasOwn(RESIGN_HOURS_BY_EVENT, event)) {
    throw new Error(
      `the signer was started by \`${event}\`, and RESIGN_HOURS_BY_EVENT in tools/signer/plan.mjs names no ` +
      `re-sign age for it (it names ${Object.keys(RESIGN_HOURS_BY_EVENT).join(", ")}). A trigger added to sign.yml ` +
      "decides whether its runs may refresh an unchanged document, in the same commit",
    );
  }
  return RESIGN_HOURS_BY_EVENT[event];
}

const HOUR_MS = 3600 * 1000;

const hoursBetween = (from, to) => (Date.parse(to) - Date.parse(from)) / HOUR_MS;

/**
 * The part of a document a fresh generation reproduces: `signed`, minus the two
 * members signing stamps.
 *
 * A DENYLIST and not an allowlist, and the difference decides what happens when
 * a member is added to either document. An allowlist — `{schema, serial,
 * revocations}` — silently stops comparing anything new, so a member added to
 * the generator would make every run report "unchanged" and the new member
 * would never reach `signed` at all, with nothing red. Naming the two members
 * that are NOT content fails the other way: a third publication-time member
 * added without a thought here shows up as a document that changes every run,
 * which is loud.
 *
 * `tools/build-index.mjs`'s `indexContent` is the same projection for the
 * catalogue and the suite asserts the two agree, so this is not a second
 * opinion about the catalogue — it is the same opinion, extended to the list.
 */
export function contentOf(doc) {
  const signed = doc?.signed ?? doc ?? {};
  const { issued_at, expires_at, ...content } = signed;
  return content;
}

/** TRUST-28's comparand: the listings, with the publisher block taken off each. */
export function pluginsWithoutPublisher(doc) {
  const signed = doc?.signed ?? doc ?? {};
  return (signed.plugins ?? []).map(({ publisher, ...rest }) => rest);
}

/**
 * The listing members a commit outside plugins/ may teach the generator, and
 * which the signer therefore withholds at an equal serial when an entry GAINS
 * them (`withholdGainedMembers`).
 *
 *   - `owner_id` (ID-77, contract 6.34.0/6.35.2);
 *   - `icon` and `readme_file` (contract 6.28.0): the content-addressed pair
 *     beside the unchanged inline `icon_url` and `readme`.
 */
export const WITHHELD_ON_GAIN = Object.freeze(["owner_id", "icon", "readme_file"]);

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
 * SERVE-49's cap, from policy/limits.json. Never a literal in a gate.
 *
 * Read from THIS repository, not from the tree being signed, which is
 * `tools/validate.mjs`'s rule for the same reason it gives there: a tree
 * supplies the sources to be judged and does not get to supply the rules it is
 * judged by. A catalogue that could raise its own ceiling by editing a file
 * inside itself has no ceiling.
 */
export function maxIndexBytes(root = REPO_ROOT) {
  const limits = JSON.parse(fs.readFileSync(path.join(root, "policy", "limits.json"), "utf8"));
  const n = limits.max_index_bytes;
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new Error(`policy/limits.json max_index_bytes is ${JSON.stringify(n)}, not a positive integer`);
  }
  return n;
}

/**
 * SERVE-49, as a decision over a number so it can be tested at the boundary.
 *
 * `what` says which bytes were measured: `generated`, the plan's early gate
 * over the generator's output, or `signed`, the run's gate over the bytes
 * `signed` will hold and a client receives (`tools/signer/run.mjs`; ops
 * couplings 155). Only the second is SERVE-49 on what clients refuse.
 */
export function indexSizeVerdict(byteLength, limit, what = "generated") {
  if (byteLength <= limit) return { ok: true, message: null };
  const measured = what === "signed"
    ? `the signed catalogue, with its \`issued_at\`, \`expires_at\` and signatures, is ${byteLength} bytes, ` +
      `which the service (SERVE-50) and every client refuse, and policy/limits.json caps it at ${limit}`
    : `the generated catalogue is ${byteLength} bytes and policy/limits.json caps it at ${limit}`;
  return {
    ok: false,
    message:
      `${measured} ` +
      `(SERVE-49). The catalogue at \`signed\`'s head is carried; raising the cap is a written ` +
      `decision in policy/limits.json, and the note there says what grew.`,
  };
}

/**
 * `signed`'s head: the four documents, their exact bytes, and the commit.
 *
 * `{present: false}` before the first signer run has created the branch, which
 * is not an error — it is R1's opening state, and every carry below is
 * conditioned on it.
 *
 * The fetch lands in a ref of the signer's own — not `refs/remotes/<remote>/…`
 * — for two reasons: `remote` may be a URL or a path, which cannot be spliced
 * into a ref name at all, and a job that writes to the remote-tracking ref of
 * the branch it is about to push is a job whose next `git push` has an opinion
 * it did not form itself.
 *
 * @param {{root: string, remote?: string, branch?: string, fetch?: boolean, ref?: string}} opts
 */
export function fetchSignedHead({
  root,
  remote = "origin",
  branch = SIGNED_BRANCH,
  fetch = true,
  ref = `refs/astra-signer/${branch}`,
}) {
  if (fetch) {
    const fetched = gitMaybe(
      ["fetch", "--quiet", "--no-tags", remote, `+refs/heads/${branch}:${ref}`],
      { root },
    );
    if (!fetched.ok) {
      return { present: false, reason: `no ${remote}/${branch}: ${fetched.error}`, sha: null, bytes: {}, documents: {} };
    }
  }
  const resolved = gitMaybe(["rev-parse", "--verify", `${ref}^{commit}`], { root });
  if (!resolved.ok) {
    return { present: false, reason: `no ${ref}: ${resolved.error}`, sha: null, bytes: {}, documents: {} };
  }
  const sha = resolved.out.trim();
  const bytes = {};
  const documents = {};
  const parseErrors = [];
  for (const [name, rel] of Object.entries(SIGNED_FILES)) {
    const text = blobAt({ root, ref: sha, path: rel });
    bytes[name] = text;
    if (text === null) {
      parseErrors.push(`${rel} is missing from ${branch}@${sha.slice(0, 12)}`);
      documents[name] = null;
      continue;
    }
    try {
      documents[name] = JSON.parse(text);
    } catch (e) {
      documents[name] = null;
      parseErrors.push(`${rel} at ${branch}@${sha.slice(0, 12)} is not readable JSON (${e.message})`);
    }
  }
  return { present: true, reason: null, sha, ref, bytes, documents, parseErrors };
}

/**
 * D3's two formulas, at an explicit commit.
 *
 * @param {{root: string, sha: string}} opts
 */
export function serialsAt({ root, sha }) {
  return {
    index: revCount({ root, sha, pathspec: CATALOGUE_PATHSPEC }),
    revocations: revCount({ root, sha, pathspec: SERIAL_PATHSPEC, flags: SERIAL_FLAGS }) + 1,
  };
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
    // A restored entry may name an icon or README file the generator no
    // longer read (BOT-109); its bytes are the head's, which served them.
    const restored = assetFilesFor(candidate, (a) => assets.get(a.rel) ??
      (head.sha ? blobRawAt({ root, ref: head.sha, path: a.rel }) : null));
    for (const [rel, file] of Object.entries(restored.files)) if (!assets.has(rel)) assets.set(rel, file);
    failures.push(...restored.problems.map((p) => `a restored record names an asset that cannot be served (BOT-109): ${p}`));
  }

  // The generator's output, before signing. A necessary condition only:
  // signing adds `issued_at`, `expires_at` and the signatures, so SERVE-49
  // holds on the signed bytes in `tools/signer/run.mjs` (ops couplings 155).
  // This stays because it refuses before a key is touched and names the size
  // an author's listing moved.
  const size = indexSizeVerdict(Buffer.byteLength(bytes, "utf8"), limit);
  if (!size.ok) failures.push(size.message);

  const headDoc = head?.present ? head.documents.index : null;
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

  return { ok: failures.length === 0, failures, notes, alerts, candidate, bytes, assets, serial };
}

/**
 * The members of a catalogue entry `tools/build-index.mjs` derives from the
 * listing's newest release (its `latest`): what `servedBytesProblems` copies
 * from the head when it puts the newest release's signed record back.
 */
export const NEWEST_RELEASE_MEMBERS = Object.freeze(["version", "download_url", "platform_downloads", "capabilities", "updated_at", "staging"]);

/**
 * A version `signed` ever listed keeps its bytes for ever (owner, 2026-12-17).
 *
 * Since that date `main` may replace the record of a version no signed
 * catalogue has listed yet: a re-cut of a release accepted while the signer
 * was behind. The publish job reads the signed history before every attempt,
 * but a signer run already in flight cannot be seen from there: the run reads
 * `main` with bytes A, the publish job replaces them with B, the run signs A,
 * and the next serial would sign the same (id, version) as B. Clients would
 * be served two sets of bytes under one version.
 *
 * **Where `signed`'s head lists the version, its signed record is put back**
 * — the release record only, in main's entry, and, when that version is
 * main's newest and was the head's newest, `NEWEST_RELEASE_MEMBERS` from the
 * head's entry (never the whole entry, which would undo main's later yanks,
 * owner_id and releases) — with a note and a page: the run still publishes every other
 * listing, and a person decides what main should say. Carrying the whole
 * catalogue there (the first cut of this, review S3 of #554) let one author's
 * badly timed re-cut stop every author's publications until main was reverted.
 * The bot already refuses any later re-cut of that version as taken.
 *
 * **Where only an OLDER signed catalogue listed it** — the head dropped the
 * version and main brought it back with other bytes — there is no record to
 * put back, and the catalogue is carried: near-impossible, and worth a stop.
 *
 * When the history cannot be read, the head's catalogue is the whole floor,
 * with a note.
 *
 * @returns {{failures: string[], notes: string[], alerts: string[], candidate: object}}
 *   `candidate` is the input unless a record was put back, then a copy
 */
export function servedBytesProblems({ root, candidate, head, readHistory = readSignedHistory }) {
  const failures = [];
  const notes = [];
  const alerts = [];
  if (!head?.present || !candidate) return { failures, notes, alerts, candidate };
  const pluginsOf = (doc) => (doc?.signed ?? doc)?.plugins ?? [];
  const headDoc = head.documents?.index ?? null;
  const headEntry = new Map(pluginsOf(headDoc).filter((p) => typeof p?.id === "string").map((p) => [p.id, p]));
  const headRelease = (id, version) =>
    (Array.isArray(headEntry.get(id)?.releases) ? headEntry.get(id).releases : []).find((r) => r?.version === version) ?? null;
  const history = head.ref ? readHistory(root, { refs: [head.ref] }) : { ok: false, why: "the head names no ref to read history from" };
  if (!history.ok) {
    notes.push(`the signed history could not be read (${history.why}); a version's bytes are held to \`signed\`'s head only`);
  }
  const signedBytes = (id, version) => {
    if (history.ok) return history.versions.get(`${id}@${version}`) ?? null;
    const r = headRelease(id, version);
    return r ? new Set([digestKey(artifactDigests(r))]) : null;
  };

  let out = candidate;
  const plugins = pluginsOf(candidate);
  for (let i = 0; i < plugins.length; i++) {
    const p = plugins[i];
    for (const r of Array.isArray(p?.releases) ? p.releases : []) {
      const was = signedBytes(p.id, r?.version);
      const now = digestKey(artifactDigests(r));
      if (!was || was.has(now)) continue;
      const back = headRelease(p.id, r.version);
      if (!back) {
        failures.push(
          `${p.id} ${r.version} was signed with other bytes than main now lists (${now}), in a catalogue older ` +
          "than `signed`'s head, which does not list it. A signed version never changes its bytes: the served " +
          "catalogue is carried until main's version file is put back.",
        );
        continue;
      }
      // Main's entry stays main's — its later yanks, owner_id, publisher and
      // releases included; only this release's record is the head's. When it
      // is the newest, the members the generator derives from the newest
      // release come from the head too, and only from a head whose newest it
      // was: any other head's members describe another release.
      const newest = p.version === r.version;
      const he = headEntry.get(p.id);
      if (newest && he?.version !== r.version) {
        failures.push(
          `${p.id} ${r.version} was signed with other bytes than main now lists (${now}), and it is main's newest ` +
          `release but not the newest of \`signed\`'s head (${he?.version ?? "absent"}), so the head has no download ` +
          "members for it to put back. A signed version never changes its bytes: the served catalogue is carried " +
          "until main's version file is put back.",
        );
        continue;
      }
      if (out === candidate) out = structuredClone(candidate);
      const entry = pluginsOf(out)[i];
      entry.releases = entry.releases.map((x) => (x?.version === r.version ? structuredClone(back) : x));
      if (newest) {
        for (const k of NEWEST_RELEASE_MEMBERS) {
          if (Object.hasOwn(he, k)) entry[k] = structuredClone(he[k]);
          else delete entry[k];
        }
      }
      const what =
        `${p.id} ${r.version}: main lists bytes ${now}, and \`signed\`'s head signed ${digestKey(artifactDigests(back))}. ` +
        `The signed release record${newest ? " and its download members" : ""} are served again in its place; a signed version ` +
        "never changes its bytes. Put main's version file back to the signed bytes, or leave it: the bot refuses " +
        "every later re-cut of this version.";
      notes.push(what);
      alerts.push(`RESTORED ${what}`);
    }
  }
  return { failures, notes, alerts, candidate: out };
}

/**
 * The list's gates (D4).
 *
 * Built from `tools/revocations/**` alone. Nothing here reads
 * `registry/v1/revocations.json` on `main`: that file is an unsigned
 * regeneration compared by content at its own serial (ROLL-12), and a stale one
 * — which is what it is between an advisory commit and the next `build-index`
 * run — must not be able to hold a withdrawal back.
 *
 * @param {{root: string, serial: number, head: object}} opts
 */
export function listGate({ root, serial, head }) {
  const failures = [];
  const notes = [];

  let candidate = null;
  let bytes = null;
  try {
    // Advisory validation, ROLL-50's host refusal included, happens inside
    // buildRevocations: it refuses to build from invalid sources.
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

  const headDoc = head?.present ? head.documents.revocations : null;
  const headSerial = headDoc?.signed?.serial;
  if (Number.isSafeInteger(headSerial) && serial < headSerial) {
    failures.push(
      `the list's serial at the Source-Commit is ${serial} and \`signed\`'s head is ${headSerial} ` +
      `(SERVE-36). The daemon replaces its set on a strictly greater serial and may only add on an ` +
      `equal one, so a list that goes backwards is a list every armed client refuses.`,
    );
  }

  return { ok: failures.length === 0, failures, notes, candidate, bytes, serial };
}

/**
 * One document's decision, given its gates and the head.
 *
 * `changed` and `resign` are signed this run at `now`; `unchanged` and `carry`
 * re-commit the head's exact bytes and differ only in whether that is news.
 * `blocked` is the one state the run cannot commit through: the gates failed
 * and there is nothing to carry — either because `signed` has no head yet, or
 * because D10 forbids carrying this one.
 *
 * @param {{name: string, file: string, gate: object, head: object, now: string,
 *          resignAfterHours?: number, carryAllowed?: boolean}} opts
 */
export function decideDocument({
  name,
  file,
  gate,
  head,
  now,
  resignAfterHours = RESIGN_AFTER_HOURS,
  carryAllowed = true,
}) {
  const headDoc = head?.present ? head.documents[name] : null;
  const headBytes = head?.present ? head.bytes[name] : null;
  const canCarry = carryAllowed && headDoc !== null && typeof headBytes === "string";

  const carry = (reasons) => ({
    document: name,
    file,
    decision: "carry",
    reasons,
    serial: headDoc?.signed?.serial ?? null,
    bytes: headBytes,
    issued_at: headDoc?.signed?.issued_at ?? null,
    expires_at: headDoc?.signed?.expires_at ?? null,
  });
  const blocked = (reasons, why) => ({
    document: name,
    file,
    decision: "blocked",
    reasons,
    blocked_because: why,
    serial: gate.serial,
    bytes: null,
  });

  if (!gate.ok) {
    if (!canCarry) {
      return blocked(
        gate.failures,
        carryAllowed
          ? "`signed` has no usable copy of this document to carry forward"
          : "D10's compromise mode forbids carrying a document signed by the dropped key",
      );
    }
    return carry(gate.failures);
  }

  const candidateContent = stableStringify(contentOf(gate.candidate));
  const headContent = headDoc ? stableStringify(contentOf(headDoc)) : null;

  if (headContent !== candidateContent) {
    // SERVE-89: a CHANGED document must carry an `issued_at` later than the
    // one it replaces. Not a style rule — two documents at two serials with the
    // same instant, or with time going backwards, is how a reader that orders
    // by `issued_at` can be walked to the older one.
    const headIssued = headDoc?.signed?.issued_at;
    if (headIssued && !(Date.parse(now) > Date.parse(headIssued))) {
      const reason =
        `the catalogue changed but this run's clock (${now}) is not later than \`signed\`'s head ` +
        `(${headIssued}) (SERVE-89)`;
      return canCarry ? carry([reason]) : blocked([reason], "SERVE-89 and nothing to carry");
    }
    return {
      document: name,
      file,
      decision: "changed",
      reasons: [],
      serial: gate.serial,
      candidate: gate.candidate,
      issued_at: now,
    };
  }

  const age = hoursBetween(headDoc.signed.issued_at, now);
  if (age >= resignAfterHours) {
    return {
      document: name,
      file,
      decision: "resign",
      reasons: [`\`signed\`'s copy was issued ${headDoc.signed.issued_at}, ${age.toFixed(2)} h ago`],
      serial: gate.serial,
      candidate: gate.candidate,
      issued_at: now,
    };
  }
  return {
    document: name,
    file,
    decision: "unchanged",
    reasons: [`unchanged and issued ${age.toFixed(2)} h ago; re-signed at ${resignAfterHours} h`],
    serial: headDoc.signed.serial,
    bytes: headBytes,
    issued_at: headDoc.signed.issued_at,
    expires_at: headDoc.signed.expires_at,
  };
}

/**
 * One of D2's byte copies, against `signed`'s head.
 *
 * trust.json and root.json are not generated, gated or signed by this job:
 * the root ceremony made them, and the signer copies them from the
 * Source-Commit's tree (TRUST-3) into every commit. So whether one changed is
 * a comparison of bytes and nothing else — not of parsed content, because the
 * client verifies the root signature over what it is served, and a copy that
 * differs only in whitespace is still a different file on `main`.
 *
 * `bytes` is the Source-Commit's file as `blobAt` reads it, and the head's is
 * `fetchSignedHead`'s `bytes[name]`, keyed by the `SIGNED_FILES` name (`trust`,
 * `root`) and decoded by the same reader, so equal files compare equal. A file
 * that is not UTF-8 decodes leniently on both sides; `signRun` refuses such a
 * file at the Source-Commit (§0.7) whatever this says.
 *
 * `changed` is a reason to commit on its own. `absent` is a Source-Commit
 * without the file, which D2 cannot commit; `signRun` makes that refusal, so
 * the plan only declines to count it as a reason.
 *
 * @param {{name: string, file: string, bytes: string|null, head: object}} opts
 */
export function decideCopy({ name, file, bytes, head }) {
  if (bytes === null) {
    return { document: name, file, decision: "absent", reason: `${file} is not in the Source-Commit's tree` };
  }
  const headBytes = head?.present ? head.bytes?.[name] : null;
  if (typeof headBytes !== "string") {
    const why = head?.present ? `\`signed\`'s head has no ${file}` : "`signed` has no head yet";
    return { document: name, file, decision: "changed", reason: `${file} is published for the first time: ${why}` };
  }
  if (headBytes !== bytes) {
    return { document: name, file, decision: "changed", reason: `${file} changed at this Source-Commit` };
  }
  return { document: name, file, decision: "unchanged", reason: null };
}

/**
 * What `planRun` would decide for D2's byte copies at `sourceCommit`.
 *
 * Exported so that `tools/signer/run.mjs` names them in its summary line
 * with this function, over the same three inputs, rather than with a
 * comparison of its own that could come to another answer.
 *
 * @param {{root: string, sourceCommit: string, head: object}} opts
 */
export function copiesAt({ root, sourceCommit, head }) {
  return Object.fromEntries(COPIED_DOCUMENTS.map((name) => [
    name,
    decideCopy({ name, file: SIGNED_FILES[name], bytes: blobAt({ root, ref: sourceCommit, path: SIGNED_FILES[name] }), head }),
  ]));
}

/** D4: every carry alerts, and the alert says what is being served meanwhile. */
export function carryAlert(result) {
  const served = result.issued_at
    ? `\`signed\`'s copy, issued ${result.issued_at} and expiring ${result.expires_at}, stays served`
    : "nothing is served for it";
  const outage =
    result.document === "revocations"
      ? " A carried withdrawal list is an outage, not a delay. SERVE-85 reports it 30 minutes after the oldest " +
        "main commit whose list serial passed the carried one; at the carried serial, only when the entries " +
        "differ, 30 minutes after main's head; and at its next run when main's serial is below the carried one " +
        "(SERVE_85_SERIAL_AHEAD). A carry at the carried serial with the carried entries is reported by this " +
        "alert alone."
      : "";
  return `CARRY ${result.file}: ${result.reasons.join("; ")}. ${served}.${outage}`;
}

/**
 * The whole run's plan.
 *
 * Holds no key and signs nothing — `carryCatalogueAllowed` is how D10's
 * compromise mode reaches here, as a boolean from
 * `tools/signer/key-window.mjs`, so that this file never has to know what a
 * key is.
 *
 * `commit` is true when nothing is refused and `commit_reasons` names at least
 * one thing to publish: a changed or re-signed catalogue or list, or a changed
 * trust.json or root.json (`copies`). Each reason is a sentence an operator
 * reads in the run's summary line.
 *
 * @param {object} opts
 * @param {string} opts.root
 * @param {string} opts.sourceCommit  main's head at run start
 * @param {object} opts.head          from fetchSignedHead
 * @param {string} opts.now           RFC 3339
 * @param {number} [opts.limit]       SERVE-49's cap; defaults to policy/limits.json
 * @param {number} [opts.resignAfterHours]
 * @param {boolean} [opts.carryCatalogueAllowed]
 */
export async function planRun({
  root,
  sourceCommit,
  head,
  now,
  limit,
  resignAfterHours = RESIGN_AFTER_HOURS,
  carryCatalogueAllowed = true,
}) {
  const serials = serialsAt({ root, sha: sourceCommit });
  const cap = limit ?? maxIndexBytes();

  const gates = {
    index: await catalogueGate({ root, serial: serials.index, head, limit: cap }),
    revocations: listGate({ root, serial: serials.revocations, head }),
  };

  const documents = {
    index: decideDocument({
      name: "index",
      file: SIGNED_FILES.index,
      gate: gates.index,
      head,
      now,
      resignAfterHours,
      carryAllowed: carryCatalogueAllowed,
    }),
    revocations: decideDocument({
      name: "revocations",
      file: SIGNED_FILES.revocations,
      gate: gates.revocations,
      head,
      now,
      resignAfterHours,
    }),
  };

  const alerts = [...(gates.index.alerts ?? [])];
  const refusals = [];
  for (const result of Object.values(documents)) {
    if (result.decision === "carry") alerts.push(carryAlert(result));
    if (result.decision === "blocked") {
      refusals.push(
        `BLOCKED ${result.file}: ${result.reasons.join("; ")} — ${result.blocked_because}. ` +
        "A `signed` commit holds all four documents (D2), so the run commits nothing.",
      );
    }
  }

  // D2's byte copies. A changed one commits on its own, beside the catalogue
  // and the list exactly as decided above (see the header, 2026-10-12).
  const copies = copiesAt({ root, sourceCommit, head });

  const notes = [...gates.index.notes, ...gates.revocations.notes];
  const commitReasons = [
    ...Object.values(documents)
      .filter((d) => d.decision === "changed" || d.decision === "resign")
      .map((d) => `${d.file} ${d.decision === "changed" ? "changed" : "is due its re-sign"}`),
    ...Object.values(copies).filter((c) => c.decision === "changed").map((c) => c.reason),
  ];
  const commit = refusals.length === 0 && commitReasons.length > 0;

  return {
    source_commit: sourceCommit,
    head_sha: head?.sha ?? null,
    serials,
    gates,
    documents,
    copies,
    alerts,
    notes,
    refusals,
    commit_reasons: commitReasons,
    commit,
  };
}
