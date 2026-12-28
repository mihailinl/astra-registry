// What the key-holding job signs, decided from git and from the prepare
// job's artifact read as data (contract 6.48.0; a trust-root file).
//
// The catalogue build and its checks left the job that holds the key (the
// narrowing plan's step 3): `sign.yml`'s `prepare` job, with no secret and no
// environment, runs `tools/signer/prepare.mjs`, which validates and builds the
// catalogue and the withdrawal list, runs every check on them (the schema, the
// index budget, the asset files, the advisories' rules) and uploads both
// unsigned with the verdict of those checks. The `publish` job checks
// out the run's own commit, downloads that artifact into $RUNNER_TEMP and
// runs `tools/signer/run.mjs`, whose decisions are this file's. Root code
// treats the artifact as data, never as code or authority (TRUST-31, "The key-
// holding job runs root code alone"):
//
//   * it takes from it the catalogue's and the list's unsigned payloads, the
//     asset files, and the checks' verdict for each, and nothing else
//     (`readPrepared`): an artifact holding any other path, a link or an
//     oversized file is refused whole, and a document whose verdict is
//     missing or not `pass` is refused;
//   * the list's content is root's own: `rootListAt` builds it from
//     `tools/revocations/*.json` in git at the Source-Commit, a deterministic
//     function of those files, and holds it to its shape
//     (tools/lib/signed-shape.mjs). The prepare job's list is only its
//     verdict: the advisories' full rules (MOD-41's reason rules among them)
//     must have passed there, or root signs no new list. Its serial is D3's
//     count from git, and it may not go below `signed`'s (SERVE-36);
//   * the catalogue's Source-Commit is the run's own, its serial is D3's count
//     from git (`serialsAt`), it may not go below `signed`'s (SERVE-36) and
//     at an equal serial its listings equal the head's (TRUST-28); otherwise
//     it is refused and `signed`'s copy is carried, as for any catalogue the
//     run may not publish (D4);
//   * the times are stamped by the signers (`stampFreshness`), the
//     size ceiling is checked on the signed bytes (tools/signer/run.mjs), and
//     every asset file is held to its path grammar and to the sha256 its name
//     is (`readPrepared`);
//   * trust.json and root.json are byte copies from git at the Source-Commit
//     (`copiesAt`), never from the artifact;
//   * in the withdrawal-only run the list is also held to keep every entry of
//     the list at `signed`'s head (`supersetProblem`), or it is not signed.
//
// A refusal here is a refusal of that DOCUMENT, never of the run: D4's rule
// that each document stands alone keeps a broken catalogue from holding a
// withdrawal back. The prepare job builds the list apart from the catalogue,
// and a list the artifact does not carry is carried at `signed`'s head.
//
// What a "change" is, the serial formulas, and why trust.json and root.json
// are reasons to commit on their own, are in tools/signer/plan.mjs's header,
// which is where the decisions below were made until this split; they moved
// unchanged.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ijsonProblems, stableStringify } from "../lib/canonical.mjs";
import {
  ASSETS_DIR, ASSETS_TOTAL_MAX_BYTES, ASSET_PATH_RE, ICON_ASSET_MAX_BYTES, ICON_MEDIA_OF_EXTENSION, README_ASSET_MAX_BYTES,
  REVOCATIONS_BANNER, REVOCATIONS_SOURCE_DIR, SERIAL_FLAGS,
  SERIAL_PATHSPEC, mayServeInPlace, newestMembersProblem, revocationsShapeProblem,
} from "../lib/signed-shape.mjs";
import { INDEX_SCHEMA, REVOCATIONS_SCHEMA, TRUST_SCHEMA, verifyEnvelope } from "../../bot/lib/sign.mjs";
import { blobAt, blobRawAt, gitMaybe, revCount } from "./git.mjs";
import { DOCUMENT_DOMAINS, refusesDroppedKey } from "./key-window.mjs";

/** This checkout: where the signer's own rules are read from, never the tree it signs. */
const REPO_ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));

/**
 * D3's catalogue pathspec. Spelt here and not imported from
 * `tools/build-index.mjs`, which is the catalogue build and not root; a test
 * (bot/tests/signer-split.test.mjs) holds the two equal.
 */
export const CATALOGUE_PATHSPEC = "plugins";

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
      `the signer was started by \`${event}\`, and RESIGN_HOURS_BY_EVENT in tools/signer/signed.mjs names no ` +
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
  const plugins = Array.isArray(signed.plugins) ? signed.plugins : [];
  return plugins.map((p) => {
    if (p === null || typeof p !== "object" || Array.isArray(p)) return p;
    const { publisher, ...rest } = p;
    return rest;
  });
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
      `which the service (SERVE-50) refuses over the same number, and policy/limits.json caps it at ${limit}`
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
 * With `rootKeys` the head is also verified, once (`withHeadVerdict`), and
 * comes back with `verified` and `verify_problems`; root code reads a head
 * for its decisions only through `trustedHead`.
 *
 * @param {{root: string, remote?: string, branch?: string, fetch?: boolean, ref?: string, rootKeys?: object[]|null}} opts
 */
export function fetchSignedHead({
  root,
  remote = "origin",
  branch = SIGNED_BRANCH,
  fetch = true,
  ref = `refs/astra-signer/${branch}`,
  rootKeys = null,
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
  const head = { present: true, reason: null, sha, ref, bytes, documents, parseErrors };
  return rootKeys ? withHeadVerdict(head, { rootKeys }) : head;
}

/**
 * Why `signed`'s head is not what a signer made, or nothing: its trust.json
 * signed by a root key, and its catalogue and withdrawal list verifying
 * against that trust.json. Nothing else stops a writer from fast-forwarding
 * `signed` to a commit of their own (delta review of #552, N1), and root
 * reads the head for its floors, its comparisons, its carries and its
 * re-signs. An unverified head never raises or lowers a floor, never supplies
 * a trust.json, a key history or a list to plan from, and is never re-signed:
 * its bytes can only be carried as they are, which the service refuses, with
 * an alert.
 *
 * @returns {string[]} empty when it verifies
 */
export function headProblems(head, { rootKeys }) {
  if (!head?.present) return ["there is no head"];
  if (head.parseErrors?.length) return head.parseErrors.map(inertLine);
  const trust = head.documents?.trust;
  const anchored = verifyEnvelope(trust, TRUST_SCHEMA, rootKeys);
  if (!anchored.ok) return [`its ${SIGNED_FILES.trust} is not signed by a root key (${inertLine(anchored.reason)})`];
  try {
    return refusesDroppedKey({
      trust,
      documents: ["index", "revocations"].map((n) => ({ name: SIGNED_FILES[n], domain: DOCUMENT_DOMAINS[n], doc: head.documents[n] })),
    }).map(inertLine);
  } catch (e) {
    return [`its documents could not be verified (${inertLine(e?.message ?? e)})`];
  }
}

/**
 * The head with `verified` and `verify_problems`. A head that already has a
 * verdict is returned as it is: the verdict is only ever set here, in root
 * code, and never read from the branch.
 */
export function withHeadVerdict(head, { rootKeys }) {
  if (!head || typeof head.verified === "boolean") return head;
  if (!head.present) return { ...head, verified: false, verify_problems: [] };
  const problems = headProblems(head, { rootKeys });
  return { ...head, verified: problems.length === 0, verify_problems: problems };
}

/** The head as root's decisions may read it: itself when verified, no head otherwise. */
export function trustedHead(head) {
  return head?.present && head.verified === true
    ? head
    : { present: false, reason: "`signed`'s head is not verified", sha: null, bytes: {}, documents: {}, verified: false };
}

/** One document of a verified head, or null. */
function trustedDoc(head, name) {
  return head?.present && head.verified === true ? head.documents?.[name] ?? null : null;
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
 * The withdrawal list at a commit, built by root from `tools/revocations/*.json`
 * as git holds them there: one entry per key each advisory names, carrying the
 * advisory's id, severity, action, trimmed reason, MOD-13 URL and versions
 * window, sorted by (kind, value). The same construction as
 * tools/lib/revocations.mjs's `buildRevocations`, which the prepare job runs
 * with every rule on top (a suite holds the two byte-equal); root's copy is
 * the one whose bytes are signed, so the content cannot be anything but a
 * function of those files. Throws on a file it cannot read as an advisory.
 *
 * @param {{root: string, sha: string, serial: number}} o
 */
export function rootListAt({ root, sha, serial }) {
  const listed = gitMaybe(["ls-tree", sha, "--", `${REVOCATIONS_SOURCE_DIR}/`], { root });
  if (!listed.ok) throw new Error(`cannot list ${REVOCATIONS_SOURCE_DIR}/ at ${String(sha).slice(0, 12)}: ${listed.error}`);
  const files = [];
  for (const line of listed.out.split("\n").filter(Boolean)) {
    const [meta, rel] = line.split("\t");
    const name = rel.slice(REVOCATIONS_SOURCE_DIR.length + 1);
    if (!name.endsWith(".json")) continue;
    if (meta.split(/\s+/)[1] !== "blob") throw new Error(`${rel} is not a file`);
    files.push(name);
  }
  const revocations = [];
  for (const name of files.sort()) {
    const rel = `${REVOCATIONS_SOURCE_DIR}/${name}`;
    const advisory = JSON.parse(blobAt({ root, ref: sha, path: rel }));
    if (advisory === null || typeof advisory !== "object" || advisory.id !== name.slice(0, -".json".length) ||
        typeof advisory.reason !== "string" || !Array.isArray(advisory.entries)) {
      throw new Error(`${rel} is not an advisory named for its id with a reason and entries`);
    }
    for (const entry of advisory.entries) {
      const out = {
        kind: entry?.kind, value: entry?.value, id: advisory.id, severity: advisory.severity, action: advisory.action,
        reason: advisory.reason.trim(),
      };
      if (advisory.advisory_url) out.advisory_url = advisory.advisory_url;
      if (entry?.versions) out.versions = { ...entry.versions };
      revocations.push(out);
    }
  }
  revocations.sort((a, b) => (a.kind === b.kind ? (a.value < b.value ? -1 : a.value > b.value ? 1 : 0) : a.kind < b.kind ? -1 : 1));
  return { $comment: REVOCATIONS_BANNER, signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial, revocations } };
}

/**
 * The list's gate as root holds it. The prepare job's verdict gates: unless
 * its list passed every check there (`readPrepared`'s `list`), root signs no
 * new list. Root's own build decides the bytes (`rootListAt`, at D3's serial
 * counted from git), held to its shape, to contract §0.7 and to SERVE-36's
 * floor. Nothing here reads `registry/v1/revocations.json` on `main`, an
 * unsigned regeneration compared by content (ROLL-12).
 *
 * @param {{root: string, sourceCommit: string, prepared: object|undefined, serial: number, head: object}} opts
 */
export function rootListGate({ root, sourceCommit, prepared, serial, head }) {
  const refused = (why, notes = []) => ({ ok: false, failures: [why], notes, candidate: null, bytes: null, serial });
  if (!prepared || typeof prepared.ok !== "boolean") {
    return refused("the prepare job handed over no withdrawal list and no verdict on its checks, so root signs no new list");
  }
  if (!prepared.ok) return { ...prepared, candidate: null, bytes: null, serial };
  const notes = [...(prepared.notes ?? [])];
  let candidate;
  try { candidate = rootListAt({ root, sha: sourceCommit, serial }); } catch (e) {
    return refused(`root cannot build the withdrawal list at the Source-Commit (${inertLine(e?.message ?? e)})`, notes);
  }
  const shape = revocationsShapeProblem(candidate);
  if (shape) return refused(inertLine(shape), notes);
  const unholdable = ijsonProblems(candidate);
  if (unholdable.length) return refused(`the withdrawal list ${inertLine(`${unholdable[0].path} carries ${unholdable[0].problem}`)} (contract §0.7)`, notes);
  let bytes;
  try { bytes = stableStringify(candidate); } catch (e) { return refused(`the withdrawal list has no canonical bytes (${inertLine(e?.message ?? e)})`, notes); }
  if (prepared.candidate) {
    let same = false;
    try { same = stableStringify(prepared.candidate) === bytes; } catch { same = false; }
    if (!same) notes.push("the prepare job's withdrawal list is not root's build at the Source-Commit; root's own build is what is signed");
  }
  const headDoc = trustedDoc(head, "revocations");
  const headSerial = headDoc?.signed?.serial;
  if (Number.isSafeInteger(headSerial) && serial < headSerial) {
    return refused(
      `the list's serial at the Source-Commit is ${serial} and \`signed\`'s head is ${headSerial} ` +
      `(SERVE-36). The daemon replaces its set on a strictly greater serial and may only add on an ` +
      `equal one, so a list that goes backwards is a list every armed client refuses.`,
      notes,
    );
  }
  return { ok: true, failures: [], notes, candidate, bytes, serial };
}

/**
 * What a document becomes when this run may not publish its candidate: the
 * one place that decides it, for a failed gate (`decideDocument`) and for a
 * refusal after planning (tools/signer/run.mjs).
 *
 * **The withdrawal list never ages** (sign.yml: "a failed build must never age
 * the list"). With `resignHead`, the default for the list, it is the head's
 * own content, `signed` minus its two times, re-signed at the head's serial
 * with fresh times once the head is due its re-sign on the ordinary schedule
 * (`resignAfterHours`: 20 h on the schedule, 34 h on a push), and the head's
 * bytes, still fresh, until then. That way a client that holds it learns
 * nothing new and loses nothing, its freshness window starts again in time,
 * and a failure that lasts does not commit every hour. Both ways it is
 * `fallback`, and the run raises the RESIGNED alert. Carrying the head's bytes
 * past their schedule would let a prepare job that fails for seven days block
 * every install (§5.5). The head is re-signed only when it is verified
 * (`withHeadVerdict`), its list is of the shape root signs, and its serial is
 * not above root's own count at the Source-Commit: a key must never lift a
 * forged head into a real signature. Otherwise, and for the catalogue, the
 * head's exact bytes (`carry`, an unverified head's named in the reasons),
 * or `blocked` when there is nothing to carry or D10 forbids it.
 *
 * @param {{name: string, file: string, head: object, reasons: string[], now: string,
 *          carryAllowed?: boolean, resignHead?: boolean, serial?: number|null, resignAfterHours?: number}} o
 */
export function fallbackFor({
  name, file, head, reasons, now, carryAllowed = true, resignHead = name === "revocations", serial = null,
  resignAfterHours = RESIGN_AFTER_HOURS,
}) {
  const headDoc = head?.present ? head.documents?.[name] ?? null : null;
  const headBytes = head?.present ? head.bytes?.[name] ?? null : null;
  const signed = headDoc?.signed;
  const content = signed && typeof signed === "object" ? (({ issued_at, expires_at, ...c }) => c)(signed) : null;
  const resignable = resignHead && head?.verified === true && content !== null &&
    Number.isSafeInteger(signed.serial) && Number.isSafeInteger(serial) && signed.serial <= serial &&
    revocationsShapeProblem({ signatures: [], signed: content }) === null;
  if (resignable) {
    const { issued_at, expires_at } = signed;
    const age = hoursBetween(issued_at, now);
    if (Number.isFinite(age) && age < resignAfterHours && typeof headBytes === "string") {
      return {
        document: name, file, decision: "carry", fallback: true, reasons, serial: signed.serial, bytes: headBytes,
        issued_at, expires_at, resign_after_hours: resignAfterHours,
      };
    }
    return {
      document: name, file, decision: "resign", fallback: true, reasons, serial: signed.serial, issued_at: now,
      candidate: { ...(typeof headDoc.$comment === "string" ? { $comment: headDoc.$comment } : {}), signatures: [], signed: content },
    };
  }
  if (carryAllowed && headDoc !== null && typeof headBytes === "string") {
    const why = head?.verified === false
      ? [`\`signed\`'s head is not verified (${(head.verify_problems ?? []).slice(0, 2).join("; ") || "no reason given"}), so its bytes are carried as they are and never re-signed`]
      : [];
    return {
      document: name, file, decision: "carry", reasons: [...reasons, ...why], serial: signed?.serial ?? null, bytes: headBytes,
      issued_at: signed?.issued_at ?? null, expires_at: signed?.expires_at ?? null,
    };
  }
  return {
    document: name, file, decision: "blocked", reasons, serial, bytes: null,
    blocked_because: carryAllowed
      ? "`signed` has no usable copy of this document to carry forward"
      : "D10's compromise mode forbids carrying a document signed by the dropped key",
  };
}

/** The alert a re-signed head list raises: what was not published, and that the served list stays fresh. */
export function fallbackAlert(result) {
  const how = result.decision === "resign"
    ? "is signed again with fresh times"
    : `issued ${result.issued_at}, stays served and is signed again with fresh times at ${result.resign_after_hours} h`;
  return `RESIGNED ${result.file} AS SERVED: ${result.reasons.map(inertLine).join("; ")}. The list at \`signed\`'s head, ` +
    `serial ${result.serial}, ${how}, so it never ages; nothing at this Source-Commit is ` +
    "published in it until the reason above clears.";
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
 * `hold` is a sentence, or null. When it is set, a document whose content
 * changed is carried at the head instead of signed, and the result says so
 * with `held: true`: it is how a run whose TRUST-31 verdict could not be read
 * keeps a catalogue change unpublished (`verdictHold`, below). A re-sign of
 * identical content is not held, because it serves nothing the head did not.
 *
 * `head` is what the decision compares against (`trustedHead`); a carry and
 * a re-sign come from `fallbackHead`, the head as fetched, whose own verdict
 * `fallbackFor` reads.
 *
 * @param {{name: string, file: string, gate: object, head: object, now: string,
 *          resignAfterHours?: number, carryAllowed?: boolean, hold?: string|null, fallbackHead?: object}} opts
 */
export function decideDocument({
  name,
  file,
  gate,
  head,
  now,
  resignAfterHours = RESIGN_AFTER_HOURS,
  carryAllowed = true,
  hold = null,
  fallbackHead = head,
}) {
  const headDoc = trustedDoc(head, name);
  const headBytes = headDoc ? head.bytes[name] : null;
  const canCarry = carryAllowed && fallbackHead?.present && (fallbackHead.documents?.[name] ?? null) !== null &&
    typeof fallbackHead.bytes?.[name] === "string";

  // A carry here keeps the head's exact bytes on purpose: the held change and
  // SERVE-89's clock are about publishing NEW content, and re-signing the
  // head would not help either (`resignHead: false`).
  const carry = (reasons) => fallbackFor({ name, file, head: fallbackHead, reasons, now, carryAllowed, resignHead: false, serial: gate.serial });
  const blocked = (reasons, why) => ({ ...fallbackFor({ name, file, head: null, reasons, now, serial: gate.serial }), blocked_because: why });

  if (!gate.ok) return fallbackFor({ name, file, head: fallbackHead, reasons: gate.failures, now, carryAllowed, serial: gate.serial, resignAfterHours });

  const candidateContent = stableStringify(contentOf(gate.candidate));
  const headContent = headDoc ? stableStringify(contentOf(headDoc)) : null;

  if (headContent !== candidateContent) {
    if (hold) {
      return canCarry
        ? { ...carry([hold]), held: true }
        : blocked([hold], "`signed` has no copy of this document to keep while the change is held");
    }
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
 * What `planSigning` would decide for D2's byte copies at `sourceCommit`.
 *
 * Exported so that `tools/signer/run.mjs` names them in its summary line
 * with this function, over the same three inputs, rather than with a
 * comparison of its own that could come to another answer.
 *
 * With `hold` set, a copy that changed is kept at `signed`'s head instead
 * (`decision: "held"`, which is no reason to commit), and a copy the head does
 * not have is `blocked`, because there is nothing to keep (`verdictHold`).
 *
 * @param {{root: string, sourceCommit: string, head: object, hold?: string|null}} opts
 */
export function copiesAt({ root, sourceCommit, head, hold = null }) {
  return Object.fromEntries(COPIED_DOCUMENTS.map((name) => {
    const decided = decideCopy({
      name, file: SIGNED_FILES[name], bytes: blobAt({ root, ref: sourceCommit, path: SIGNED_FILES[name] }), head,
    });
    if (!hold || decided.decision !== "changed") return [name, decided];
    const kept = head?.present && head.verified === true && typeof head.bytes?.[name] === "string";
    return [name, kept
      ? { ...decided, decision: "held", reason: `${decided.reason}; kept at \`signed\`'s head: ${hold}` }
      : { ...decided, decision: "blocked", reason: `${decided.reason}, and \`signed\` has no copy to keep: ${hold}` }];
  }));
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
  // Each reason one inert line (contract 6.48.0's review, F4): a reason can
  // quote a listing id or a prepare-job failure, and this sentence is printed
  // as a `::warning::` and written into the `signed` commit's message.
  return `CARRY ${result.file}: ${result.reasons.map(inertLine).join("; ")}. ${served}.${outage}`;
}

// ── the prepare job's artifact ──────────────────────────────────────────────

/**
 * The prepare job's plan file: for each of the two documents it built, the
 * verdict of the checks it ran on it, the serial it built it at, and what it
 * found, and nothing else.
 *
 * `/2` since the checks left the key job: the catalogue's schema, its index
 * budget and its asset files, and the withdrawal list's build from the
 * advisories, run in the prepare job, and the key job signs a document only
 * on that job's `pass` (`readPrepared`).
 */
export const PREPARED_SCHEMA = "astra.registry.signer-prepared/2";
export const PREPARED_PLAN = "plan.json";
export const PREPARED_INDEX = "index.json";
export const PREPARED_LIST = "revocations.json";
export const PREPARED_ASSETS = "assets";
/** The one verdict that lets the key job sign a document; anything else, or none, refuses it. */
export const PREPARED_PASS = "pass";
export const PREPARED_FAIL = "fail";
// `head_sha`: the `signed` head the prepare job judged the documents against
// (null when there was none); root refuses an artifact judged against any
// other head than the one it reads itself (#555's review).
const PREPARED_MEMBERS = ["catalogue", "head_sha", "list", "schema", "source_commit"];
const PREPARED_DOCUMENT_MEMBERS = ["failures", "largest", "notes", "serial", "verdict"];
// The catalogue's `alerts`: the prepare job's pages that are not carries
// (TRUST-51's RESTORED, contract 6.52.0); the publish job pages them as it
// pages its own, and refuses the artifact for any line that is not one.
const PREPARED_CATALOGUE_MEMBERS = ["alerts", ...PREPARED_DOCUMENT_MEMBERS];
/** The one kind of page the prepare job may hand root: TRUST-51's restore. */
export const PREPARED_ALERT_RE = /^RESTORED \S/;
/** Bounds on what is read at all. The catalogue's own cap is policy/limits.json's, checked on the signed bytes. */
export const PREPARED_PLAN_MAX_BYTES = 1024 * 1024;
export const PREPARED_INDEX_MAX_BYTES = 4 * 1024 * 1024;
export const PREPARED_LIST_MAX_BYTES = 4 * 1024 * 1024;
const PREPARED_LINES_MAX = 200;
const PREPARED_LINE_MAX_CHARS = 2000;

/**
 * A line the prepare job wrote, as text this job may print: one line, no
 * control character, bounded. The publish job prints its notes and carries
 * its failures into alerts, so a `::` workflow command or a newline written
 * by code that is not root must never reach the log as one.
 */
export function inertLine(value) {
  const one = String(value).replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, " ").replace(/::/g, ": :").trim();
  return one.length > PREPARED_LINE_MAX_CHARS ? `${one.slice(0, PREPARED_LINE_MAX_CHARS)}…` : one;
}

/**
 * What stops a record's bytes from being a document every party can hold:
 * bytes that are not UTF-8 (a literal lone surrogate is `ED A0 80`, which no
 * UTF-8 decoder accepts and `readFileSync(…, "utf8")` silently turns into three
 * U+FFFD), text that is not JSON, and any member name or string value that is
 * not an I-JSON string — which is where a `\ud800` ESCAPE lands, because
 * `JSON.parse` admits it as one lone UTF-16 unit.
 *
 * Contract §0.7. Here, in root code, because the key-holding job asks it of
 * the four documents it commits (tools/signer/run.mjs) and loads no
 * validator; `tools/validate.mjs` re-exports it for the records it walks. It
 * is not in tools/lib/canonical.mjs, beside `ijsonProblems`, because Astra
 * vendors that file's bytes for its update signer.
 *
 * @param {Buffer} bytes
 * @returns {{path: string, problem: string}[]}
 */
export function recordStringProblems(bytes) {
  let text;
  try {
    // `ignoreBOM` keeps a byte-order mark, so JSON.parse refuses it below as it
    // refuses it everywhere else, and as serde_json does.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return [{ path: "$", problem: "bytes that are not valid UTF-8" }];
  }
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    return [{ path: "$", problem: `text that is not JSON (${e.message})` }];
  }
  return ijsonProblems(doc);
}

/**
 * Every file under `dir`, relative path (with `/`) to bytes, refusing a link,
 * a device or anything but a regular file or a directory. `{}` when `dir` is
 * not there. `limit` bounds the bytes read in all.
 */
export function readTree(dir, { limit = Infinity } = {}) {
  const out = {};
  if (!dir || !fs.existsSync(dir)) return out;
  let total = 0;
  const walk = (rel) => {
    for (const entry of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
      const next = path.join(rel, entry.name);
      const name = next.split(path.sep).join("/");
      const stat = fs.lstatSync(path.join(dir, next));
      if (stat.isDirectory()) { walk(next); continue; }
      if (!stat.isFile()) throw new Error(`${name} is neither a regular file nor a directory`);
      total += stat.size;
      if (total > limit) throw new Error(`the files under ${dir} pass ${limit} bytes`);
      out[name] = fs.readFileSync(path.join(dir, next));
    }
  };
  walk("");
  return out;
}

/**
 * The prepare job's artifact, read as data: a catalogue gate in the shape
 * `planSigning` takes (`ok`, `failures`, `notes`, `alerts`, `candidate`,
 * `assets`, `serial`, and `largest`, the prepare job's line naming the
 * heaviest listings), with the list's gate as its `list` member (`ok`,
 * `failures`, `notes`, `candidate`, `serial`).
 *
 * Every way the artifact can be wrong is a failed gate, never a thrown error
 * and never a refused run. Wrong as a whole — absent (the prepare job failed,
 * or uploaded nothing), a path that is not `plan.json`, `index.json`,
 * `revocations.json` or `assets/<sha256>.<ext>`, a link, a file past its
 * bound, a plan of another shape or for another commit — refuses both
 * documents; each is then carried at `signed`'s head (D4). Wrong for one
 * document refuses that one alone: a verdict that is missing or not `pass`
 * (the checks the key job no longer runs did not pass, or were not run), a
 * document that does not parse, does not state its plan's serial or is not
 * of its shape, or an asset file whose bytes are not the sha256 its name is.
 *
 * @param {string} dir  where the publish job downloaded the artifact ($RUNNER_TEMP, outside the checkout)
 * Wrong as a whole too: a plan judged against another `signed` head than
 * the one this job read (`headSha`), and a catalogue page that is not
 * TRUST-51's `RESTORED` (PREPARED_ALERT_RE): a page is written into the
 * `signed` commit's body, so a prepare job that could write any line could
 * write a `Key: value` one there.
 *
 * @param {string} dir  where the publish job downloaded the artifact ($RUNNER_TEMP, outside the checkout)
 * @param {{sourceCommit: string, headSha?: string|null}} o  the run's own commit (`github.sha`), and the sha of
 *   `signed`'s head as this job fetched it, null when there is none
 */
export function readPrepared(dir, { sourceCommit, headSha = null }) {
  const failed = (why, serial = null, notes = []) => ({ ok: false, failures: [why], notes, candidate: null, serial });
  const refusedWhole = (why) => {
    const said = `the prepare job's artifact is refused: ${why}`;
    return { ...failed(said), alerts: [], assets: new Map(), largest: null, list: failed(said) };
  };
  if (!dir || !fs.existsSync(dir)) return refusedWhole(`there is none at ${dir} (the prepare job failed or uploaded nothing)`);
  let files;
  try {
    files = readTree(dir, { limit: PREPARED_PLAN_MAX_BYTES + PREPARED_INDEX_MAX_BYTES + PREPARED_LIST_MAX_BYTES + ASSETS_TOTAL_MAX_BYTES });
  } catch (e) {
    return refusedWhole(inertLine(e.message));
  }
  const foreign = Object.keys(files).filter((rel) =>
    rel !== PREPARED_PLAN && rel !== PREPARED_INDEX && rel !== PREPARED_LIST && !ASSET_PATH_RE.test(rel)).sort();
  if (foreign.length) {
    return refusedWhole(`it holds ${foreign.length} path(s) that are not the plan, the catalogue, the list or an asset: ` +
      `${foreign.slice(0, 5).map(inertLine).join(", ")}`);
  }
  if (!files[PREPARED_PLAN]) return refusedWhole(`it has no ${PREPARED_PLAN}`);
  if (files[PREPARED_PLAN].length > PREPARED_PLAN_MAX_BYTES) return refusedWhole(`${PREPARED_PLAN} passes ${PREPARED_PLAN_MAX_BYTES} bytes`);
  let plan;
  try { plan = JSON.parse(files[PREPARED_PLAN].toString("utf8")); } catch { return refusedWhole(`${PREPARED_PLAN} is not JSON`); }
  const lines = (v) => Array.isArray(v) && v.length <= PREPARED_LINES_MAX && v.every((x) => typeof x === "string");
  const isObject = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  const exactly = (o, members) => isObject(o) && JSON.stringify(Object.keys(o).sort()) === JSON.stringify(members);
  const documentShaped = (d, members) => exactly(d, members) && lines(d.failures) && lines(d.notes) &&
    Number.isSafeInteger(d.serial) && d.serial >= 0 && (d.largest === null || typeof d.largest === "string");
  if (!exactly(plan, PREPARED_MEMBERS) || plan.schema !== PREPARED_SCHEMA || !/^[0-9a-f]{40}$/.test(String(plan.source_commit)) ||
      !(plan.head_sha === null || /^[0-9a-f]{40}$/.test(String(plan.head_sha))) ||
      !documentShaped(plan.catalogue, PREPARED_CATALOGUE_MEMBERS) || !lines(plan.catalogue.alerts) ||
      !documentShaped(plan.list, PREPARED_DOCUMENT_MEMBERS)) {
    return refusedWhole(`${PREPARED_PLAN} is not ${PREPARED_SCHEMA}: exactly {${PREPARED_MEMBERS.join(", ")}}, the catalogue ` +
      `exactly {${PREPARED_CATALOGUE_MEMBERS.join(", ")}}, the list exactly {${PREPARED_DOCUMENT_MEMBERS.join(", ")}}`);
  }
  if (plan.source_commit !== sourceCommit) {
    return refusedWhole(`it was prepared at ${plan.source_commit}, and this run signs ${sourceCommit} (a document's ` +
      "Source-Commit is the run's own commit, or it is not signed)");
  }
  if (plan.head_sha !== (headSha ?? null)) {
    return refusedWhole(`it was judged against \`${SIGNED_BRANCH}\`@${plan.head_sha ?? "none"}, and this job reads ` +
      `\`${SIGNED_BRANCH}\`@${headSha ?? "none"} (TRUST-28's and TRUST-51's comparisons are against the head this run commits on)`);
  }
  const foreignAlert = plan.catalogue.alerts.find((a) => !PREPARED_ALERT_RE.test(a));
  if (foreignAlert !== undefined) {
    return refusedWhole(`its catalogue pages ${JSON.stringify(inertLine(foreignAlert).slice(0, 80))}, and the one page ` +
      "the prepare job may hand over is TRUST-51's `RESTORED …`");
  }
  const assetPaths = Object.keys(files).filter((r) => ASSET_PATH_RE.test(r));
  return {
    ...readPreparedCatalogue({ plan: plan.catalogue, index: files[PREPARED_INDEX], assets: assetPaths.map((r) => [r, files[r]]), failed }),
    list: readPreparedList({ plan: plan.list, bytes: files[PREPARED_LIST], failed }),
  };
}

/**
 * Why an asset file is not one a `signed` commit may hold under `rel`, or
 * null: a path under ASSETS_DIR in TRUST-49's grammar, whose bytes hash to
 * the sha256 its name is. What root can hold of an asset with node:crypto
 * alone; whether the catalogue names it, at that size, is the prepare job's.
 */
export function assetNameProblem(rel, bytes) {
  const name = String(rel).startsWith(`${ASSETS_DIR}/`) ? `assets/${String(rel).slice(ASSETS_DIR.length + 1)}` : null;
  const hit = name === null ? null : ASSET_PATH_RE.exec(name);
  if (!hit) return `${inertLine(rel)} is not ${ASSETS_DIR}/<sha256>.<png|webp|jpg|md>`;
  if (crypto.createHash("sha256").update(bytes).digest("hex") !== hit[1]) return `${inertLine(rel)}: its bytes are not the sha256 its name is`;
  return null;
}

/** One document's verdict, as root reads it: `pass`, or the failures that refuse it. */
function verdictOf(doc, what) {
  if (doc.verdict === PREPARED_PASS) return null;
  if (doc.verdict === PREPARED_FAIL) {
    const failures = doc.failures.map(inertLine);
    return failures.length ? failures : [`the prepare job says the ${what} failed its checks and names no reason`];
  }
  return [`the prepare job's check verdict for the ${what} is ${inertLine(JSON.stringify(doc.verdict) ?? "missing")}, ` +
    `not ${JSON.stringify(PREPARED_PASS)}; the key job signs only what the checks passed`];
}

function readPreparedCatalogue({ plan, index, assets, failed }) {
  const notes = plan.notes.map(inertLine);
  const largest = typeof plan.largest === "string" ? inertLine(plan.largest) : null;
  const alerts = plan.alerts.map(inertLine);
  const refused = (why) => ({ ...failed(`the prepare job's artifact is refused: ${why}`, plan.serial, notes), alerts: [], assets: new Map(), largest });
  const failures = verdictOf(plan, "catalogue");
  if (failures) {
    if (plan.verdict === PREPARED_FAIL && (index || assets.length)) {
      return refused("its plan says the catalogue failed its checks, and it carries a catalogue anyway");
    }
    return { ok: false, failures, notes, alerts, candidate: null, assets: new Map(), serial: plan.serial, largest };
  }
  if (!index) return refused(`its plan says the catalogue passed, and it has no ${PREPARED_INDEX}`);
  if (index.length > PREPARED_INDEX_MAX_BYTES) return refused(`${PREPARED_INDEX} passes ${PREPARED_INDEX_MAX_BYTES} bytes`);
  // Every value root cannot sign is a refused catalogue here, never a throw
  // inside the signer, which would take the withdrawal list down with it: the
  // depth and the numbers first (a walk without recursion), then contract
  // §0.7 on the bytes (UTF-8, JSON, I-JSON strings: a lone surrogate, a
  // noncharacter).
  let candidate;
  try { candidate = JSON.parse(index.toString("utf8")); } catch { return refused(`${PREPARED_INDEX} is not JSON`); }
  const valueProblem = catalogueValueProblem(candidate);
  if (valueProblem) return refused(valueProblem);
  let strings;
  try { strings = recordStringProblems(index); } catch (e) { strings = [{ path: "$", problem: inertLine(e?.message ?? e) }]; }
  if (strings.length) return refused(`${PREPARED_INDEX} ${inertLine(`${strings[0].path} carries ${strings[0].problem}`)} (contract §0.7)`);
  const envelopeProblem = catalogueEnvelopeProblem(candidate);
  if (envelopeProblem) return refused(envelopeProblem);
  if (candidate.signed.serial !== plan.serial) {
    return refused(`${PREPARED_INDEX} states serial ${JSON.stringify(candidate.signed.serial)} and its plan ${plan.serial}`);
  }
  // Each file is named by its own sha256 (TRUST-49), and that much root holds
  // with node:crypto alone. Which files the catalogue names, their sizes and
  // the total are the prepare job's checks, in the verdict above
  // (tools/lib/catalogue-assets.mjs); a file the service does not find as
  // named is SERVE-115's refusal of the commit.
  const out = new Map();
  for (const [rel, bytes] of assets) {
    const at = `${ASSETS_DIR}/${rel.slice(PREPARED_ASSETS.length + 1)}`;
    const why = assetNameProblem(at, bytes);
    if (why) return refused(`it carries ${inertLine(rel)}, and ${why}`);
    out.set(at, bytes);
  }
  return { ok: true, failures: [], notes, alerts, candidate, assets: out, serial: plan.serial, largest };
}

function readPreparedList({ plan, bytes, failed }) {
  const notes = plan.notes.map(inertLine);
  const refused = (why) => failed(`the prepare job's withdrawal list is refused: ${why}`, plan.serial, notes);
  const failures = verdictOf(plan, "withdrawal list");
  if (failures) {
    if (plan.verdict === PREPARED_FAIL && bytes) return refused("its plan says the list failed its checks, and it carries a list anyway");
    return { ok: false, failures, notes, candidate: null, serial: plan.serial };
  }
  if (!bytes) return refused(`its plan says the list passed, and it has no ${PREPARED_LIST}`);
  if (bytes.length > PREPARED_LIST_MAX_BYTES) return refused(`${PREPARED_LIST} passes ${PREPARED_LIST_MAX_BYTES} bytes`);
  let strings;
  try { strings = recordStringProblems(bytes); } catch (e) { strings = [{ path: "$", problem: inertLine(e?.message ?? e) }]; }
  if (strings.length) return refused(`${PREPARED_LIST} ${inertLine(`${strings[0].path} carries ${strings[0].problem}`)} (contract §0.7)`);
  const candidate = JSON.parse(bytes.toString("utf8"));
  let shape;
  try { shape = revocationsShapeProblem(candidate); } catch (e) { shape = `its shape could not be read (${e?.message ?? e})`; }
  if (shape) return refused(inertLine(shape));
  if (candidate.signed.serial !== plan.serial) {
    return refused(`${PREPARED_LIST} states serial ${candidate.signed.serial} and its plan ${plan.serial}`);
  }
  return { ok: true, failures: [], notes, candidate, serial: plan.serial };
}

/** How deep a prepared catalogue may nest. The generator's deepest path is a handful of levels. */
export const PREPARED_MAX_DEPTH = 32;

/**
 * Why a prepared catalogue holds a value root cannot sign, or null: deeper
 * than PREPARED_MAX_DEPTH, or a number that is not a safe integer (the
 * catalogue carries none, and RFC 8785 as the signer canonicalises refuses
 * what JSON.parse admits: 1e400 is Infinity, 2**60 and 0.5 are not
 * integers it may write). Walked without recursion, so the depth itself
 * cannot exhaust the stack.
 */
export function catalogueValueProblem(doc) {
  const stack = [[doc, 0, "$"]];
  while (stack.length) {
    const [value, depth, where] = stack.pop();
    if (depth > PREPARED_MAX_DEPTH) return `${PREPARED_INDEX} nests deeper than ${PREPARED_MAX_DEPTH} levels`;
    if (typeof value === "number" && !Number.isSafeInteger(value)) {
      return `${PREPARED_INDEX} carries a number that is not a safe integer at ${inertLine(where)}`;
    }
    if (value !== null && typeof value === "object") {
      for (const [k, v] of Object.entries(value)) stack.push([v, depth + 1, `${where}.${k}`.slice(0, 200)]);
    }
  }
  return null;
}

/**
 * Why a prepared catalogue is not an unsigned catalogue envelope, or null.
 * The banner outside `signed` is unauthenticated text a client never reads
 * as a decision (bot/sign-index.mjs), so it is bounded and kept to one line
 * rather than trusted; `signatures` is empty, as the generator writes it.
 */
function catalogueEnvelopeProblem(doc) {
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) return `${PREPARED_INDEX} is not a JSON object`;
  const keys = Object.keys(doc).filter((k) => k !== "$comment").sort().join(",");
  if (keys !== "signatures,signed") return `${PREPARED_INDEX} holds {${Object.keys(doc).join(", ")}}, not an unsigned catalogue`;
  if (!Array.isArray(doc.signatures) || doc.signatures.length !== 0) return `${PREPARED_INDEX} carries signatures`;
  if (doc.$comment !== undefined && (typeof doc.$comment !== "string" || doc.$comment.length > 1024 || /[\u0000-\u001f\u007f]/.test(doc.$comment))) {
    return `${PREPARED_INDEX}'s $comment is not one short line`;
  }
  const signed = doc.signed;
  if (signed === null || typeof signed !== "object" || Array.isArray(signed)) return `${PREPARED_INDEX}'s \`signed\` is not an object`;
  if (signed.schema !== INDEX_SCHEMA) return `${PREPARED_INDEX}'s schema is not ${INDEX_SCHEMA}`;
  if (!Number.isSafeInteger(signed.serial) || signed.serial < 0) return `${PREPARED_INDEX}'s serial is not a whole number`;
  if (!Array.isArray(signed.plugins)) return `${PREPARED_INDEX}'s \`plugins\` is not a list`;
  // Every list root reads holds objects (the re-check: a null listing threw
  // in TRUST-28's comparison and took the run down).
  const isObject = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  const at = signed.plugins.findIndex((x) => !isObject(x));
  if (at >= 0) return `${PREPARED_INDEX}'s \`plugins\`[${at}] is not an object`;
  if (signed.publishers !== undefined) {
    if (!isObject(signed.publishers)) return `${PREPARED_INDEX}'s \`publishers\` is not an object`;
    const bad = Object.keys(signed.publishers).find((k) => !isObject(signed.publishers[k]));
    if (bad !== undefined) return `${PREPARED_INDEX}'s \`publishers\` holds a member that is not an object (${inertLine(bad).slice(0, 60)})`;
  }
  return null;
}

/** The members of a listing that name an asset file (TRUST-49), each `{path, sha256, size}`. */
/** Each member's file: the extensions it may have and its Table 5-A cap. */
const ASSET_MEMBERS = Object.freeze({
  icon: { extensions: Object.keys(ICON_MEDIA_OF_EXTENSION), cap: ICON_ASSET_MAX_BYTES },
  readme_file: { extensions: ["md"], cap: README_ASSET_MAX_BYTES },
});

/**
 * Why the prepared catalogue's asset files are not exactly the files its
 * `icon` and `readme_file` members name, or null: each member's path in
 * TRUST-49's grammar with its `sha256` as the name, an extension its member
 * may have (an icon png/webp/jpg with the matching `media_type`, a README
 * .md), a whole `size` within that member's Table 5-A cap, one size per name, and the files handed over exactly that set, each its
 * member's size and its name's sha256. Root code alone: what SERVE-115
 * refuses a whole `signed` commit for, refused here for the catalogue only,
 * so the list and trust.json still go out. The 32 MiB total and the formats'
 * magic bytes stay the prepare job's (tools/lib/catalogue-assets.mjs).
 *
 * @param {object} candidate  the unsigned catalogue
 * @param {Map<string, Buffer>} assets  `registry/v1/assets/<name>` → bytes
 */
export function catalogueAssetProblem(candidate, assets) {
  const named = new Map();
  for (const [i, listing] of (candidate?.signed?.plugins ?? []).entries()) {
    for (const [member, rule] of Object.entries(ASSET_MEMBERS)) {
      if (listing === null || typeof listing !== "object" || !Object.hasOwn(listing, member)) continue;
      const m = listing[member];
      const hit = typeof m?.path === "string" ? ASSET_PATH_RE.exec(m.path) : null;
      if (!hit || m.sha256 !== hit[1] || !Number.isSafeInteger(m.size) || m.size < 1) {
        return `plugins[${i}].${member} is not {path: assets/<sha256>.<ext>, sha256: that name, size: a whole number} (TRUST-49)`;
      }
      const ext = hit[2];
      if (!rule.extensions.includes(ext)) return `plugins[${i}].${member} names a .${ext} file, and a ${member} is ${rule.extensions.join("/")}`;
      if (member === "icon" && m.media_type !== ICON_MEDIA_OF_EXTENSION[ext]) {
        return `plugins[${i}].icon states ${inertLine(JSON.stringify(m.media_type))} for a .${ext} file`;
      }
      if (m.size > rule.cap) return `plugins[${i}].${member} states ${m.size} bytes, over the ${rule.cap} a ${member} may be (Table 5-A)`;
      const rel = `${ASSETS_DIR}/${m.path.slice("assets/".length)}`;
      if (named.has(rel) && named.get(rel) !== m.size) return `${inertLine(rel)} is named with two sizes`;
      named.set(rel, m.size);
    }
  }
  const held = assets instanceof Map ? assets : new Map();
  for (const [rel, size] of named) {
    const bytes = held.get(rel);
    if (!bytes) return `the catalogue names ${inertLine(rel)}, and the prepare job handed over no such file (SERVE-115)`;
    if (bytes.length !== size) return `${inertLine(rel)} is ${bytes.length} bytes, and its member says ${size} (SERVE-115)`;
    const why = assetNameProblem(rel, bytes);
    if (why) return why;
  }
  const extra = [...held.keys()].filter((rel) => !named.has(rel));
  if (extra.length) return `the prepare job handed over ${inertLine(extra[0])}, which the catalogue does not name (SERVE-115)`;
  return null;
}

/**
 * The catalogue gate as root holds it, over what `readPrepared` returned:
 * D3's serial recounted from git at the Source-Commit, never the artifact's
 * (a serial the artifact chose could lock clients out of later catalogues);
 * SERVE-36's floor; and TRUST-28's equal-serial rule. The prepare job asked
 * the last two already (`catalogueGate`, plan.mjs); they are asked again here
 * because the answer that counts is the one made where the key is. Then
 * TRUST-51 (`servedRecordProblem`). `head` is the head as fetched, with its
 * verdict (`withHeadVerdict`); the floors read only a verified one.
 */
export function rootCatalogueGate({ prepared, serial, head }) {
  if (!prepared.ok) return { ...prepared, serial };
  const fail = (why) => ({ ...prepared, ok: false, failures: [why], candidate: null, assets: new Map(), serial });
  // Whatever handed it over, a catalogue whose canonical bytes cannot be
  // written is refused here, before any comparison would throw on it (review F1).
  const unsignable = catalogueValueProblem(prepared.candidate);
  if (unsignable) return fail(unsignable);
  try { stableStringify(prepared.candidate); } catch (e) { return fail(`the prepared catalogue has no canonical bytes (${inertLine(e?.message ?? e)})`); }
  const assetProblem = catalogueAssetProblem(prepared.candidate, prepared.assets);
  if (assetProblem) return fail(assetProblem);
  if (prepared.serial !== serial) {
    return fail(`the prepared catalogue states serial ${prepared.serial}, and D3's count at the Source-Commit is ${serial} ` +
      "(DEC-9); the serial is recounted where the key is, never taken from the artifact");
  }
  const headDoc = trustedDoc(head, "index");
  const headSerial = headDoc?.signed?.serial;
  if (Number.isSafeInteger(headSerial) && serial < headSerial) {
    return fail(`the catalogue's serial at the Source-Commit is ${serial} and \`signed\`'s head is ${headSerial} (SERVE-36)`);
  }
  if (Number.isSafeInteger(headSerial) && serial === headSerial &&
      stableStringify(pluginsWithoutPublisher(prepared.candidate)) !== stableStringify(pluginsWithoutPublisher(headDoc))) {
    return fail(`the prepared catalogue differs from \`signed\`'s head at the same serial ${serial} (TRUST-28)`);
  }
  const reserved = servedRecordProblem(prepared.candidate, head);
  if (reserved) return fail(reserved);
  return { ...prepared, serial };
}

/**
 * TRUST-51 asked again where the key is (#555's review, and #552's): for
 * every (id, version) both `signed`'s head and the prepared catalogue list,
 * the prepared release record may stand in the served one's place
 * (`mayServeInPlace`, tools/lib/signed-shape.mjs: the whole record but its
 * `review` mark, or its one noarch file on fewer systems), and an entry whose newest release is one of them carries
 * the members that release derives (`newestMembersProblem`), or the
 * catalogue is refused and carried. The prepare job restores the head's
 * record where `main` re-cut a listed version (`servedBytesProblems`,
 * plan.mjs) by the same predicate; this is the check that a prepare job which
 * did not, or could not, never gets another record signed under a served
 * version. Null when every shared version agrees, or when there is no
 * verified head to agree with.
 */
export function servedRecordProblem(candidate, head) {
  // No head, or one that does not verify: nothing here to compare against.
  // Refusing would carry the unverified bytes (`fallbackFor`) for as long as
  // they stand, or block the run where they hold no catalogue, so one bad push
  // to `signed` would stop publication until a person reset it. The prepare
  // job's restore already fails, by the signed history under such a head,
  // any version listed there with another record (`servedBytesProblems`).
  if (!head?.present || head.verified !== true) return null;
  const pluginsOf = (doc) => { const at = (doc?.signed ?? doc)?.plugins; return Array.isArray(at) ? at : []; };
  const served = new Map();
  for (const p of pluginsOf(head.documents?.index)) {
    if (typeof p?.id !== "string" || !Array.isArray(p.releases)) continue;
    for (const r of p.releases) if (typeof r?.version === "string") served.set(`${p.id}@${r.version}`, r);
  }
  const changed = [];
  const derived = [];
  for (const p of pluginsOf(candidate)) {
    if (typeof p?.id !== "string" || !Array.isArray(p.releases)) continue;
    for (const r of p.releases) {
      const at = `${p.id}@${r?.version}`;
      if (served.has(at) && !mayServeInPlace(r, served.get(at))) changed.push(at);
    }
    if (served.has(`${p.id}@${p.releases[0]?.version}`)) {
      const why = newestMembersProblem(p);
      if (why) derived.push(`${p.id}: ${why}`);
    }
  }
  if (changed.length) {
    return `the prepared catalogue lists ${changed.length} version(s) \`signed\`'s head serves with another release record ` +
      `(${changed.slice(0, 5).map(inertLine).join(", ")}); a signed version never changes (TRUST-51)`;
  }
  if (derived.length) {
    return `the prepared catalogue's download members are not what a served newest release derives ` +
      `(${derived.slice(0, 3).map(inertLine).join("; ")}) (TRUST-51)`;
  }
  return null;
}

/**
 * The withdrawal-only run's second check (contract 6.48.0): the list root
 * is about to sign keeps every entry of the list at `signed`'s head, or it is
 * not signed. Null when it does, or when there is no head list to keep.
 */
export function supersetProblem(candidate, head) {
  const headEntries = trustedDoc(head, "revocations")?.signed?.revocations ?? null;
  if (!Array.isArray(headEntries)) return null;
  const now = new Set((candidate?.signed?.revocations ?? []).map((e) => stableStringify(e)));
  const lost = headEntries.filter((e) => !now.has(stableStringify(e)));
  if (!lost.length) return null;
  return `the withdrawal list built at the Source-Commit drops ${lost.length} entr${lost.length === 1 ? "y" : "ies"} of the list ` +
    `at \`signed\`'s head (${lost.slice(0, 5).map((e) => inertLine(e?.id ?? "?")).join(", ")}), and a withdrawal-only run ` +
    "signs a list that keeps every one (TRUST-31, contract 6.48.0)";
}

/**
 * Every file under `registry/v1/assets/` at a `signed` commit, path → bytes:
 * the files a carried or unchanged catalogue is committed with. That head
 * was a fresh tree of exactly what its catalogue names (SERVE-115 refuses
 * any other), so its directory is that catalogue's files, read as git holds
 * them and never re-derived from the catalogue here.
 */
export function headAssetFiles({ root, sha }) {
  // A head that names no commit here holds no files (the suite's synthetic
  // heads); a real head always resolves, because `fetchSignedHead` resolved it.
  if (!gitMaybe(["rev-parse", "--verify", "--quiet", `${sha}^{commit}`], { root }).ok) return {};
  const listed = gitMaybe(["ls-tree", "-r", "--name-only", sha, "--", `${ASSETS_DIR}/`], { root });
  if (!listed.ok) throw new Error(`cannot list ${ASSETS_DIR}/ at \`signed\`@${String(sha).slice(0, 12)}: ${listed.error}`);
  const files = {};
  for (const rel of listed.out.split("\n").filter(Boolean)) {
    const bytes = blobRawAt({ root, ref: sha, path: rel });
    if (bytes === null) throw new Error(`\`signed\`@${String(sha).slice(0, 12)} lists ${rel} and has no blob for it`);
    files[rel] = bytes;
  }
  return files;
}

// ── the signing plan ────────────────────────────────────────────────────────

/**
 * The whole run's plan, from git and the prepared catalogue and list.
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
 * @param {string} opts.sourceCommit  the run's own commit
 * @param {object} opts.head          from fetchSignedHead
 * @param {string} opts.now           RFC 3339
 * @param {object} opts.catalogue     the prepared catalogue gate (`readPrepared`, or plan.mjs's `catalogueGate`)
 * @param {object} [opts.list]        the prepared list (`readPrepared`'s `list`, or plan.mjs's `listGate`);
 *   absent, the list is refused and carried at `signed`'s head
 * @param {number} [opts.resignAfterHours]
 * @param {boolean} [opts.carryCatalogueAllowed]
 * @param {string|null} [opts.hold]   `verdictHold`'s sentence: the catalogue
 *   and the two copies are kept at `signed`'s head unless unchanged, and only
 *   the withdrawal list may be signed
 */
export function planSigning({
  root,
  sourceCommit,
  head,
  now,
  catalogue,
  list,
  resignAfterHours = RESIGN_AFTER_HOURS,
  carryCatalogueAllowed = true,
  hold = null,
}) {
  const serials = serialsAt({ root, sha: sourceCommit });
  // `head` comes with its verdict (`withHeadVerdict`); every comparison below
  // reads `trusted`, and only a carry or a re-sign reads the head as fetched.
  const fetched = head;
  head = trustedHead(fetched);

  let revocations;
  try {
    revocations = rootListGate({ root, sourceCommit, prepared: list, serial: serials.revocations, head });
  } catch (e) {
    revocations = { ok: false, failures: [`the prepared withdrawal list could not be judged (${inertLine(e?.message ?? e)})`], notes: [], candidate: null, bytes: null, serial: serials.revocations };
  }
  const gates = { index: null, revocations };
  // The withdrawal-only run's second check, made on the list root holds.
  if (hold && gates.revocations.ok) {
    const lost = supersetProblem(gates.revocations.candidate, head);
    if (lost) gates.revocations = { ...gates.revocations, ok: false, failures: [lost], candidate: null, bytes: null };
  }

  // The catalogue side, whole, in one try: everything that reads the
  // prepared catalogue (root's gate, TRUST-28's comparison, the decision's
  // content comparison). Any throw there is a catalogue that failed its gate,
  // carried at `signed`'s head (D4), and the list, root's own, still commits
  // (contract 6.48.0's review). The fallback decision reads no candidate.
  const decideIndex = (gate) => decideDocument({
    name: "index",
    file: SIGNED_FILES.index,
    gate,
    head,
    fallbackHead: fetched,
    now,
    resignAfterHours,
    carryAllowed: carryCatalogueAllowed,
    hold,
  });
  let indexDecision;
  try {
    // The head as fetched, with its verdict: every comparison in the gate reads
    // only a verified one, and TRUST-51's re-check refuses past one that is not.
    gates.index = rootCatalogueGate({ prepared: catalogue, serial: serials.index, head: fetched });
    indexDecision = decideIndex(gates.index);
  } catch (e) {
    gates.index = {
      ok: false, failures: [`the prepared catalogue could not be judged (${inertLine(e?.message ?? e)})`],
      notes: (catalogue?.notes ?? []).map(inertLine), alerts: Array.isArray(catalogue?.alerts) ? catalogue.alerts : [],
      candidate: null, assets: new Map(), serial: serials.index,
    };
    indexDecision = decideIndex(gates.index);
  }

  const documents = {
    index: indexDecision,
    revocations: decideDocument({
      name: "revocations",
      file: SIGNED_FILES.revocations,
      gate: gates.revocations,
      head,
      fallbackHead: fetched,
      now,
      resignAfterHours,
    }),
  };

  // The catalogue gate's own pages first (TRUST-51's RESTORED: the run
  // publishes, and somebody has to look), then one per carry. A restore the
  // run does not sign says so: what is served is still the head's catalogue.
  const indexSigned = indexDecision.decision === "changed" || indexDecision.decision === "resign";
  const alerts = (gates.index.alerts ?? []).map(inertLine).map((a) => (indexSigned ? a : `not signed: ${a}`));
  const refusals = [];
  for (const result of Object.values(documents)) {
    if (result.fallback) alerts.push(fallbackAlert(result));
    else if (result.decision === "carry") alerts.push(carryAlert(result));
    if (result.decision === "blocked") {
      refusals.push(
        `BLOCKED ${result.file}: ${result.reasons.join("; ")} — ${result.blocked_because}. ` +
        "A `signed` commit holds all four documents (D2), so the run commits nothing.",
      );
    }
  }

  // D2's byte copies. A changed one commits on its own, beside the catalogue
  // and the list exactly as decided above (plan.mjs's header, 2026-10-12).
  const copies = copiesAt({ root, sourceCommit, head, hold });
  for (const c of Object.values(copies)) {
    if (c.decision === "blocked") refusals.push(`BLOCKED ${c.file}: ${c.reason}. A \`signed\` commit holds all four documents (D2), so the run commits nothing.`);
  }
  const held = [
    ...Object.values(documents).filter((d) => d.held).map((d) => `${d.file} changed and is carried at \`signed\`'s head`),
    ...Object.values(copies).filter((c) => c.decision === "held").map((c) => c.reason),
  ];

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
    head_sha: fetched?.sha ?? null,
    head_verified: fetched?.present ? fetched.verified === true : null,
    serials,
    gates,
    documents,
    copies,
    alerts,
    notes,
    refusals,
    held,
    commit_reasons: commitReasons,
    commit,
  };
}
