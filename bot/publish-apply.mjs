#!/usr/bin/env node
// Apply what the bot decided, hold it to this repository's rules, and get it
// onto `main` — or refuse, saying which of the two it is.
//
//   node bot/publish-apply.mjs --reports reports --watch-state watch-state \
//                              --base "$GITHUB_SHA"
//
// Exit codes, because a workflow branches on them:
//
//   0  committed and pushed, or there was nothing to commit
//   1  refused — the derived output is not something this repository will take
//   2  the bot broke
//   3  conflict — another commit touched the same listing; nothing was committed
//
// ── why this is a file, and not the shell block it replaces ────────────────
//
// The `publish` job used to end with one line:
//
//     git push || { git pull --rebase --autostash && git push; }
//
// which is three separate defects wearing one fallback.
//
// **It re-applies without re-checking.** The rebase puts the bot's commit on
// top of whatever landed in the meantime and pushes it. `registry/v1/index.json`
// in that commit was generated against the tree the job *built on*, not the tree
// it *landed on*, and `build-index.yml` asserts on every push that the committed
// index is byte-identical to a fresh generation. So a rebase that "worked"
// leaves a red build on the next person's commit, with the mismatch attributed
// to them.
//
// **It cannot see a version regression.** Two runs publishing the same id can
// both succeed — a drain of a queued 0.2.0 landing after a fresh 0.3.0 rewrites
// `plugin.json` backwards, and every check in the job passes, because each run
// was individually correct. That is INV-12's publish-time half, and it is
// checked here, per attempt, against the tree as it is at that moment.
//
// **And the pending run it protects can be dropped.** The job carried
// `concurrency: { group: registry-publish, cancel-in-progress: false }`. GitHub
// keeps exactly one *pending* run per group: queue a third and the middle one is
// cancelled. Any stranger who can make this workflow run — a release ping is
// enough — could therefore delete another author's pending publication, and
// nothing anywhere would say so. The group is gone; this file is what makes that
// safe, because two runs racing to push now end in a refusal rather than in a
// lost commit or a silent overwrite.
//
// ── what it does NOT do ────────────────────────────────────────────────────
//
// It runs no submitter code and reads no submitter JSON as JSON beyond the
// version files it must compare. The artifact it copies from was produced by
// `bot/decide.mjs` in a job with no write access; every path is checked against
// the shape it is allowed to have before anything is copied, and the registry's
// own validator runs over the result. This file changes where those checks live,
// not how many there are.

import { execFileSync } from "node:child_process";
import { cleanEnv } from "../tools/lib/git-env.mjs";
import fs from "node:fs";
import path from "node:path";

import { compareSemver, parseSemver } from "../tools/lib/semver.mjs";
import { invalidId, unsafePathComponent } from "../tools/lib/ids.mjs";
import { readTree, treeProblems } from "../tools/lib/tree-modes.mjs";
import { entriesBesideMe, refusal } from "../tools/lib/trust31-set.mjs";
import { setPathsInCommit } from "../tools/lib/trust31-refuse.mjs";
import { PIN_REL, REVOKED_DIR, canonicalBody, keyByCredential, loadPin, pinRefusal } from "./lib/operator-act.mjs";
import { baselineNamesRepository } from "./lib/identity.mjs";
import { claimsVoiding } from "./lib/decisions.mjs";
import { publicationUnlisted, stagingListingIdAt } from "../tools/lib/reserved.mjs";
import { readSignedHistory, versionStanding } from "../tools/lib/signed-versions.mjs";
import { artifactDigests } from "./lib/policy/release.mjs";

export const EXIT = { ok: 0, refused: 1, broke: 2, conflict: 3 };

/** The registry's own rules refused the derived listing. Not a bug in the bot. */
export class ChecksFailed extends Error {
  constructor(message) {
    super(message);
    this.name = "ChecksFailed";
  }
}

/** A refusal names the file it is about, because the comment quotes it. */
export class Refusal extends Error {
  constructor(message, { file } = {}) {
    super(message);
    this.name = "Refusal";
    this.file = file ?? null;
  }
}

// The icon extensions are listed one by one rather than as `icon.*`, and must
// stay in step with `AstraPlugins/spec/icon-formats.yaml`. A glob here would
// accept `icon.sh` out of an artifact this job is about to commit.
const LISTING_FILE =
  /^plugins\/[^/]+\/(plugin\.json|README\.md|icon\.(png|webp|svg|jpg|jpeg|ico)|versions\/[^/]+\.json)$/;
const QUEUE_FILE = /^state\/queue\/[^/]+\.json$/;
/** A listing's card files beside `plugin.json`: what a re-cut of an OLDER version must not overwrite. */
const PRESENTATION_FILE = /^plugins\/[^/]+\/(README\.md|icon\.(png|webp|svg|jpg|jpeg|ico))$/;

/**
 * DEC-7's record, and the ONE path under `log/` a publish job may write
 * (B-T3.7; BOT-33's publish row). The marker, a rollout record, a migration
 * notice and anything else under `log/` are other writers' — the baseline
 * dispatch, the owner, the rollout's exit commits — and a publish report that
 * carries one is refused, never copied.
 *
 * Exported so the service path's publish job (B-T3.4) applies the same
 * grammar rather than a second spelling of it.
 */
export const DECISION_RECORD_FILE = /^log\/decisions\/([0-9]{4})\/(0[1-9]|1[0-2])\/([0-9a-f]{32})\.json$/;

/**
 * The two record kinds the SERVICE path's publish job adds (registry plan
 * B-T3.4), and only that job: `plugins-ingest.yml` passes `--service-path`,
 * `ingest.yml` does not, so the legacy path can never write an identity
 * record (BOT-77) or an alert record.
 *
 *   * `state/alerts/<fingerprint>.json` — TRUST-14's record, with the
 *     delivery TRUST-32's window counts from. Its name is its fingerprint.
 *   * `plugins/<id>/identity.json` — ID-15's record, written in a publishing
 *     commit only (ID-40): an identity record in a report with no `published`
 *     decision record beside it is refused.
 */
export const ALERT_FILE = /^state\/alerts\/([0-9a-f]{16})\.json$/;
export const IDENTITY_FILE = /^plugins\/([^/]+)\/identity\.json$/;

/** What is wrong with one service-path record in a report, before it is copied, or null. */
export function serviceFileProblem(reportDir, rel) {
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(path.join(reportDir, rel), "utf8"));
  } catch (e) {
    return `${rel} is not JSON (${e.message})`;
  }
  const alert = ALERT_FILE.exec(rel);
  if (alert) {
    if (doc?.schema !== "astra.registry.alert/1") return `${rel} is not an astra.registry.alert/1 record`;
    if (doc.fingerprint !== alert[1]) return `${rel} names fingerprint ${doc.fingerprint}; an alert record's name is its fingerprint`;
    return null;
  }
  const ident = IDENTITY_FILE.exec(rel);
  if (ident) {
    if (doc?.schema !== "astra.registry.identity/1") return `${rel} is not an astra.registry.identity/1 record`;
    if (doc.plugin_id !== ident[1]) return `${rel} names plugin_id ${doc.plugin_id}`;
    const members = Object.keys(doc).sort().join(",");
    if (members !== "plugin_id,repo,repository_id,repository_owner_id,schema,token_hash") {
      return `${rel} carries ${members}; an identity record has exactly B.4's six members`;
    }
    return null;
  }
  return `${rel} is not a service-path record`;
}

/** MIG-20's marker, whose presence turns BOT-34's commit rule on. */
export const BASELINE_MARKER = "log/baseline.json";

/**
 * Is MIG-20's baseline on this tree? Read here rather than imported from
 * `bot/baseline.mjs`, which pulls in the whole ingest; the answer is the same
 * one `markerOnMain` gives — the file parses and names its schema.
 */
export function baselineOnTree(root) {
  try {
    const doc = JSON.parse(fs.readFileSync(path.join(root, BASELINE_MARKER), "utf8"));
    return doc?.schema === "astra.registry.baseline/1";
  } catch {
    return false;
  }
}

/**
 * Everything wrong with one decision record in a report, before it is copied.
 *
 * The NAME is the record: the basename is its `decision_id` and the two
 * directories are its `decided_at` (BOT-35's writer, `recordPath`). A file
 * whose contents disagree with its path is one BOT-36's dedupe looks for
 * somewhere it is not. The full DEC-7 schema is `tools/validate.mjs`'s, which
 * this job runs over the applied tree before it commits; this is the part
 * that has to hold before a byte is copied.
 */
export function recordFileProblem(reportDir, rel) {
  const m = DECISION_RECORD_FILE.exec(rel);
  if (!m) return `${rel} is not a decision record path`;
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(path.join(reportDir, rel), "utf8"));
  } catch (e) {
    return `${rel} is not JSON (${e.message})`;
  }
  if (doc?.schema !== "astra.registry.decision/1") return `${rel} is not an astra.registry.decision/1 record`;
  if (doc.decision_id !== m[3]) return `${rel} names decision_id ${doc.decision_id}; a record's name is its id`;
  // MIG-20's baseline writes `migration` records once, by bot/baseline.mjs, never through a publication; and ID-64
  // reads them as who is a sibling of whom, so one carried in a report could make a listing a sibling of anything.
  if (doc.trigger === "migration") return `${rel} is a \`migration\` record; only MIG-20's baseline writes those, never a publication (ID-64)`;
  // DEC-7's voiding record ends a listing's baseline (`effectiveBaseline`): it lifts TRUST-23's
  // `B_REPOSITORY_RECYCLED` and, under ID-64, drops the listing as a sibling. Only the moderation run writes one,
  // for an applied `M_IDENTITY_RESET`; validate checks a voiding record's shape, not who wrote it, so a well-formed
  // one carried in a publication report would void any listing's baseline. Anything that claims to be one is refused.
  if (claimsVoiding(doc)) return `${rel} is an identity-reset (voiding) record; only the moderation run writes those, never a publication (DEC-7; M_IDENTITY_RESET)`;
  const at = typeof doc.decided_at === "string" ? doc.decided_at : "";
  if (at.slice(0, 4) !== m[1] || at.slice(5, 7) !== m[2]) {
    return `${rel}: decided_at ${at} files it under log/decisions/${at.slice(0, 4)}/${at.slice(5, 7)}, not here`;
  }
  return null;
}

/**
 * BOT-34's commit-level rule, for one report: once MIG-20's baseline is on the
 * tree, every `plugins/<id>/versions/<v>.json` the report ADDS carries a
 * `published` record for that id and version in the same report, and every
 * `state/queue/<id>@<v>.json` it adds carries a `delayed` one.
 *
 * An addition, or a version file replaced by a re-cut of a never-signed
 * version — not an identical re-publish, which changes no bytes, and not a
 * queue entry re-written by a drain that re-decided `delayed` is not a new
 * entry into `delayed` (BOT-34: "for every ENTRY … into"). Before the marker
 * nothing writes records at all (B-T3.7's gate), so the rule has nothing to
 * hold a publication to and does not run.
 *
 * Exported for the service path's publish job (B-T3.4), which holds its
 * additions to the same rule with its own records.
 *
 * @returns {string[]} one problem per addition without its record
 */
export function recordRequirementProblems({ root, reportDir, rels }) {
  if (!baselineOnTree(root)) return [];
  const records = rels.filter((rel) => DECISION_RECORD_FILE.test(rel)).map((rel) => {
    try {
      return JSON.parse(fs.readFileSync(path.join(reportDir, rel), "utf8"));
    } catch {
      return null;
    }
  }).filter(Boolean);
  const has = (state, id, version) => records.some((d) => d.state === state && d.plugin_id === id && d.version === version);
  const problems = [];
  for (const rel of rels) {
    const v = /^plugins\/([^/]+)\/versions\/([^/]+)\.json$/.exec(rel);
    const onTree = path.join(root, rel);
    if (fs.existsSync(onTree)) {
      // A version file REPLACED — a re-cut of a version that was never signed
      // (`refuseVersionRegressions`) — is a publication of other bytes, and
      // carries its own record like any other; only identical bytes are not one.
      if (!v || fs.readFileSync(onTree).equals(fs.readFileSync(path.join(reportDir, rel)))) continue;
    }
    if (v && !has("published", v[1], v[2])) {
      problems.push(
        `${rel} is added with no \`published\` decision record for ${v[1]} ${v[2]} in the same commit. MIG-20's ` +
        "baseline is on this tree, and from it every publication carries its record (contract BOT-34)",
      );
    }
    const q = /^state\/queue\/([^/@]+)@([^/]+)\.json$/.exec(rel);
    if (q && !has("delayed", q[1], q[2])) {
      problems.push(
        `${rel} is added with no \`delayed\` decision record for ${q[1]} ${q[2]} in the same commit. A promise ` +
        "with no record is the lost publish BOT-34 exists to end",
      );
    }
  }
  return problems;
}

/**
 * B-T3.4's half of this file, refused by name.
 *
 * Shaped like `bot/baseline.mjs`'s own refusals and for the reason
 * `dev/couplings.md` now carries as a rule: a refusal that holds a defect out
 * of reach is a refusal whose removal SHIPS the defect, so it names what it
 * protects, and whoever lifts it runs what was behind it end to end.
 *
 * B-T3.4 asks this job to commit, in ONE commit: a decision record per state
 * entry, identity records, queue entries carrying `decision_id`, and
 * `state/alerts/` records — with **a version or queue addition carrying no
 * record refused**. The allow-list above is what would have to widen for any
 * of it, and widening it is the whole risk: it is the line between a job that
 * may write four shapes of file and one that may write `log/` as well.
 *
 * THE FILE THIS PARAGRAPH WAITED FOR IS ON `main`, since B-T2.2 — **and the
 * work below is not done**, which is a different sentence and the reason this
 * edit is narrow.
 *
 * `bot/lib/decisions.mjs` exists. The allow-list is still not widened, because
 * widening it is B-T3.4's, and `recordCommitRefusal` still refuses — correctly,
 * because it checks the `available` argument a CALLER passes rather than which
 * files exist, so it stops refusing when a caller can supply both and not when
 * one of them lands.
 *
 * This said TWO, then ONE, and now this. Three edits to one paragraph in a day,
 * and the first draft of this very edit said "nothing is missing any more" —
 * true of the file list and false about the work, which is the exact failure
 * the paragraph is being edited for. Gap 28's `@absent <path> (<task>)` marker
 * is the answer; a count a person re-reads is not.
 *
 *   * **`bot/lib/decisions.mjs`** (B-T2.2) — the record writer. Without it no
 *     record exists for an addition to be checked against, so "a version
 *     without its record is refused" is either inert or refuses every
 *     publication this registry makes. Inert is the worse of the two: it
 *     reads, in a wall of green, exactly like a check that passed.
 *   * ~~`.github/workflows/plugins-ingest.yml`~~ (B-T3.1) — **landed
 *     `e6520be`**, twelve jobs, and the `publish` job this function belongs
 *     to is one of them. The line above used to say TWO, and this is the
 *     third module header in this repository to state an absence that had
 *     stopped being true — after `bot/baseline.mjs` and `bot/lib/identity.mjs`,
 *     both the same day. A header stating an absence has no reader that can
 *     disagree with it: nothing executes a comment, so there is no run in
 *     which it goes red, and the commits that edit the file around it do not
 *     re-read it.
 *
 * **The refusal below is unchanged, deliberately.** It checks the `available`
 * argument its caller passes, not which files exist, so it stops being a
 * refusal when a caller can supply both — not when one of the two lands.
 * `recordCommitRefusal`'s two-argument shape and `bot/tests/policy.test.mjs`'s
 * assertions stay exactly as they are: landing the piece a refusal names is
 * not a licence to loosen the refusal.
 *
 * So the allow-list is not widened here. Widening it now opens the door
 * before anything is behind it — a `publish` job entitled to write `log/`,
 * with no writer, no record requirement and no canary, is strictly worse than
 * one that cannot — and on the day the writer lands nobody re-reads this
 * function.
 *
 * What IS built: BOT-92's suppression, at `bot/lib/policy/decision.mjs`'s
 * funnel, where a shadow answer empties every member that could cause a write
 * rather than the four kinds the plan happens to name.
 *
 * @param {{decisionsWriter?: unknown, jobGraph?: unknown}} available
 */
export function recordCommitRefusal(available = {}) {
  const missing = [];
  if (!available.decisionsWriter) {
    missing.push(
      "`bot/lib/decisions.mjs` (B-T2.2), which derives BOT-35's `decision_id` and renders BOT-37's " +
      "trailers. Nothing else may compose a record: a second composer is a second answer to what a " +
      "decision id is, and the two collide silently because both are 32 hex characters",
    );
  }
  if (!available.jobGraph) {
    missing.push(
      "`.github/workflows/plugins-ingest.yml` (B-T3.1), whose `publish` job this is. `ingest.yml`'s " +
      "publish job is the legacy one, and B-T3.7 keys its record writing on `log/baseline.json`",
    );
  }
  if (missing.length === 0) return { ok: true, reason: "every input the record commit needs is present" };
  return {
    ok: false,
    reason:
      "this job cannot commit decision records, and says so rather than widening its allow-list to a " +
      "directory nothing writes: " + missing.join("; ") +
      ". BOT-92's suppression is in bot/lib/policy/decision.mjs and is not affected.",
  };
}

/** Every file under `dir`, as paths relative to it, `/`-separated and sorted. */
export function filesUnder(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => path.relative(dir, path.join(e.parentPath ?? e.path, e.name)).split(path.sep).join("/"))
    .sort();
}

/**
 * The id a registry path belongs to, or null.
 *
 * Both shapes carry one: `plugins/<id>/…` and `state/queue/<id>@<version>.json`.
 * The queue's `@` is why this is a function and not a `split("/")[1]`.
 */
export function idOfPath(rel) {
  const listing = /^plugins\/([^/]+)\//.exec(rel);
  if (listing) return listing[1];
  const queued = /^state\/queue\/([^/@]+)@[^/]+\.json$/.exec(rel);
  if (queued) return queued[1];
  return null;
}

/**
 * Which of the paths another commit changed are a conflict with this run.
 *
 * Pure, so the interesting half of the retry loop can be tested without a
 * network, a clone or a race. The rule, from the plan (B-T0.3):
 *
 *  - a listing directory or queue entry of an id THIS run touched is a conflict:
 *    somebody else published the same plugin while this job was working, and
 *    re-applying on top would be this job deciding whose publication wins;
 *  - a path this run is deleting is a conflict for the same reason;
 *  - `state/releases-seen.json` is not a conflict — it is a cache, and the newer
 *    copy is the better one, so this run drops its own;
 *  - anything else is somebody else's plugin, and re-applying is correct.
 */
export function classifyChanges(paths, { touchedIds = new Set(), removals = [] } = {}) {
  const conflicts = [];
  let seenChanged = false;
  for (const rel of paths) {
    if (removals.includes(rel)) {
      conflicts.push(rel);
      continue;
    }
    const id = idOfPath(rel);
    if (id && touchedIds.has(id)) {
      conflicts.push(rel);
      continue;
    }
    if (rel === "state/releases-seen.json") seenChanged = true;
  }
  return { conflicts, seenChanged };
}

/**
 * The newest version already in the tree for `id`, or null.
 *
 * Read off the filenames rather than the documents: a version file is named for
 * the version it carries, `tools/validate.mjs` holds it to that, and this runs
 * before the validator on every attempt.
 */
export function newestVersionInTree(root, id) {
  const dir = path.join(root, "plugins", id, "versions");
  if (!fs.existsSync(dir)) return null;
  const versions = fs
    .readdirSync(dir)
    .filter((n) => n.endsWith(".json"))
    .map((n) => n.slice(0, -".json".length))
    .filter((v) => parseSemver(v) !== null);
  if (versions.length === 0) return null;
  return versions.sort(compareSemver).at(-1);
}

/** The version records on the tree for `id`, in `versionStanding`'s `listed` shape. */
function versionsOnTree(root, id) {
  const dir = path.join(root, "plugins", id, "versions");
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((n) => n.endsWith(".json")).map((n) => {
    // The version is the file's name, as `newestVersionInTree` reads it;
    // `tools/validate.mjs` holds the document to it.
    const version = n.slice(0, -".json".length);
    try {
      return { doc: { ...JSON.parse(fs.readFileSync(path.join(dir, n), "utf8")), version } };
    } catch {
      // Unreadable: it still names a version, so it still counts as one.
      return { doc: { version } };
    }
  });
}

/**
 * Hold one report directory's version files to the rules that need the tree,
 * BEFORE anything is copied into it.
 *
 * Both are the same failure from two directions: a publication that rewrites
 * what users were served. The first is a version file that already exists with
 * different bytes — a release re-cut under a version that is already
 * published, which no listing may silently adopt. The second is INV-12's
 * publish-time half: a version that is not strictly newer than the newest
 * already listed. A queued release drains hours after it was decided, and in
 * those hours a newer one can land; without this, the drain walks the listing
 * backwards and every check still passes.
 *
 * **"Published" means signed (owner, 2026-12-17).** A version file on the tree
 * that no commit on `signed` ever listed was accepted and never served, and a
 * re-cut of it REPLACES it: the signer stalled for 26 hours on 12-16/17 and
 * every author who re-cut a release in that window was refused for a version
 * no user had seen. `signed` is `readSignedHistory`'s answer, read again by
 * `run` before every attempt; when it could not be read, every version file on
 * the tree counts as published, which is the rule before that date.
 *
 * A replaced version that is not the newest on the tree keeps the card: its
 * report's `plugin.json`, README and icon are the OLDER bundle's, and writing
 * them would walk the card backwards the way INV-12's drain would. Those paths
 * come back in `skip`, and the version file and its records land alone.
 *
 * An identical re-publish is allowed through as a no-op, because it is one: the
 * bytes on disk do not change, so nothing is rewritten.
 *
 * @returns {{skip: Set<string>, replaced: string[]}}
 */
export function refuseVersionRegressions(root, reportDir, rels, signed = null) {
  const skip = new Set();
  const replaced = [];
  for (const rel of rels) {
    const m = /^plugins\/([^/]+)\/versions\/([^/]+)\.json$/.exec(rel);
    if (!m) continue;
    const [, id, version] = m;
    const target = path.join(root, rel);
    const incoming = fs.readFileSync(path.join(reportDir, rel));
    const onTree = fs.existsSync(target);
    if (onTree && fs.readFileSync(target).equals(incoming)) continue;
    let doc;
    try {
      doc = JSON.parse(incoming.toString("utf8"));
    } catch (e) {
      throw new Refusal(`${rel} in the report is not JSON (${e.message})`, { file: rel });
    }
    // One judge for every case, `signed` readable or not: unreadable is the
    // strict rule inside `versionStanding`, not a second copy of it here.
    const standing = versionStanding({
      id, version, digests: artifactDigests(doc), listed: versionsOnTree(root, id), signed,
    });
    if (standing.verdict === "new") continue;
    if (standing.verdict === "replace") {
      replaced.push(rel);
      const newest = newestVersionInTree(root, id);
      if (newest !== null && compareSemver(version, newest) < 0) {
        for (const r of rels) {
          if (r === `plugins/${id}/plugin.json` || (PRESENTATION_FILE.test(r) && idOfPath(r) === id)) skip.add(r);
        }
      }
      continue;
    }
    throw new Refusal(
      onTree
        ? `${rel} is already published with different bytes; a released version is never rewritten (${standing.message})`
        : `${rel}: ${standing.message} (INV-12)`,
      { file: rel },
    );
  }
  return { skip, replaced };
}

/**
 * Copy one report directory into the tree, checking every path first.
 *
 * `reports/*\/` globs WITH a trailing slash in the shell this replaces, so
 * `$dir/plugins` was `reports/1//plugins`, `find` printed the doubled separator
 * back verbatim, and stripping the prefix left a LEADING SLASH on every path —
 * `/plugins/x/plugin.json`, which matched neither shape pattern. Both guards
 * therefore rejected every file they were ever handed, and the zero-touch
 * publication this workflow exists to perform had never once run to completion.
 * `path.relative` cannot produce that, which is half of why this is here.
 */
/**
 * ID-64's sibling test, on main's tree as it stands before this report: does listing `id` already name
 * `repositoryId`, by its identity record or by a MIG-20 baseline (`migration`) record that no later voiding
 * record ended? The same rule as service-decide's `siblingsOf` — both ask `baselineNamesRepository` — read here
 * without importing the decide job (this module stays small; `lib/identity.mjs` is pure).
 */
function namesRepositoryOnMain(root, id, repositoryId) {
  const want = String(repositoryId);
  try {
    const ident = JSON.parse(fs.readFileSync(path.join(root, "plugins", id, "identity.json"), "utf8"));
    if (String(ident?.repository_id) === want) return true;
  } catch {
    /* no identity record */
  }
  // This id's records — its baselines and its voidings — so that an `M_IDENTITY_RESET` ends the baseline here
  // exactly as `effectiveBaseline` ends it everywhere else.
  const mine = [];
  const walk = (d) => {
    let entries;
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) { walk(full); continue; }
      if (!e.isFile() || !e.name.endsWith(".json")) continue;
      try {
        const r = JSON.parse(fs.readFileSync(full, "utf8"));
        if (r?.plugin_id === id) mine.push(r);
      } catch {
        /* not a record */
      }
    }
  };
  walk(path.join(root, "log", "decisions"));
  return baselineNamesRepository(mine, id, want);
}

export function applyReport(root, reportDir, state) {
  const servicePath = state.servicePath === true;
  // Only `plugins/` and `state/` are copied, and that is not tidiness: the
  // artifact this reads is the whole of `bot/decide.mjs`'s output directory, so
  // it also carries `comment.md` and `decision.json` — which the `comment` job
  // downloads from the same artifact and which must never reach the tree. The
  // shell this replaces ignored them by only ever looking inside those two
  // directories, and a stricter "every file must be a listing file" written here
  // would have refused every real publication on its first run. A top-level
  // DIRECTORY that is neither is refused, because that is output nobody
  // designed; a top-level file is ignored, because that is where the bot's own
  // paperwork lives.
  for (const entry of fs.readdirSync(reportDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    if (entry.name !== "plugins" && entry.name !== "state" && entry.name !== "log") {
      throw new Refusal(`${entry.name}/ is not something the publish job knows how to apply`, {
        file: entry.name,
      });
    }
  }

  let rels = [
    ...filesUnder(path.join(reportDir, "plugins")).map((r) => `plugins/${r}`),
    ...filesUnder(path.join(reportDir, "state")).map((r) => `state/${r}`),
    ...filesUnder(path.join(reportDir, "log")).map((r) => `log/${r}`),
  ];

  for (const rel of rels) {
    if (rel.startsWith("log/")) {
      if (!DECISION_RECORD_FILE.test(rel)) {
        throw new Refusal(`${rel} is not a listing file, a queue entry or a decision record`, { file: rel });
      }
      const problem = recordFileProblem(reportDir, rel);
      if (problem) throw new Refusal(problem, { file: rel });
      // A record is written once (DEC-7; git never forgets): the same bytes
      // are a no-op, and different bytes under one id are a second answer to
      // one decision.
      const target = path.join(root, rel);
      if (fs.existsSync(target) && !fs.readFileSync(target).equals(fs.readFileSync(path.join(reportDir, rel)))) {
        throw new Refusal(`${rel} is already on main with different bytes; a decision record is never rewritten`, { file: rel });
      }
      continue;
    }
    if (ALERT_FILE.test(rel) || IDENTITY_FILE.test(rel)) {
      if (!servicePath) {
        throw new Refusal(
          `${rel} is a service-path record, and only the plugins-ingest publish job writes one ` +
          "(the legacy path never binds a listing, BOT-77)",
          { file: rel },
        );
      }
      const problem = serviceFileProblem(reportDir, rel);
      if (problem) throw new Refusal(problem, { file: rel });
      const ident = IDENTITY_FILE.exec(rel);
      if (ident) {
        const bad = unsafePathComponent(ident[1]) ?? invalidId(ident[1]);
        if (bad) throw new Refusal(`${rel}: ${bad}`, { file: rel });
      }
      continue;
    }
    if (!LISTING_FILE.test(rel) && !QUEUE_FILE.test(rel)) {
      throw new Refusal(`${rel} is not a listing file, a queue entry or a decision record`, { file: rel });
    }
    const id = idOfPath(rel);
    const bad = id === null ? "has no id" : (unsafePathComponent(id) ?? invalidId(id));
    if (bad) throw new Refusal(`${rel}: ${bad}`, { file: rel });
  }

  const { skip } = refuseVersionRegressions(root, reportDir, rels, state.signed ?? null);
  if (skip.size) rels = rels.filter((r) => !skip.has(r));
  // ID-40 and ID-64: an identity record changes only in a publishing commit, and only for the listing that commit
  // publishes or for a SIBLING of it — a listing that already names the same repository id, by its identity record
  // or by MIG-20's baseline record — which the same commit rebinds to the same ids (service-decide writes them
  // together). Until 2026-11-18 any `published` record let any identity record through; now each one must be its
  // own listing's, or a sibling's naming exactly the ids of the publication beside it.
  const identities = rels.filter((r) => IDENTITY_FILE.test(r));
  if (identities.length) {
    const published = rels.filter((r) => DECISION_RECORD_FILE.test(r)).map((r) => {
      try {
        return JSON.parse(fs.readFileSync(path.join(reportDir, r), "utf8"));
      } catch {
        return null;
      }
    }).filter((d) => d?.state === "published");
    if (!published.length) {
      const at = identities[0];
      throw new Refusal(`${at} is written with no \`published\` decision record beside it; an identity record changes only in a publishing commit (ID-40)`, { file: at });
    }
    // Both ids must be on the publication and equal, and the repository name too (case-folded, as GitHub's).
    const sameIds = (d, doc) => ["repository_id", "repository_owner_id"].every((k) => d[k] !== undefined && d[k] !== null && String(d[k]) === String(doc[k])) &&
      String(d.repo ?? "").toLowerCase() === String(doc.repo ?? "").toLowerCase();
    for (const at of identities) {
      const id = IDENTITY_FILE.exec(at)[1];
      const doc = JSON.parse(fs.readFileSync(path.join(reportDir, at), "utf8")); // serviceFileProblem read it already
      const own = published.filter((d) => d.plugin_id === id);
      if (own.length) {
        if (!own.some((d) => sameIds(d, doc))) {
          throw new Refusal(`${at} names repository ${doc.repository_id}/${doc.repository_owner_id}, and the \`published\` record for ${id} names another; an identity record binds the repository its publication came from (ID-40; ID-41)`, { file: at });
        }
        continue;
      }
      const sibling = published.some((d) => sameIds(d, doc) && namesRepositoryOnMain(root, id, d.repository_id));
      if (!sibling) {
        throw new Refusal(`${at} is written beside \`published\` records for ${[...new Set(published.map((d) => d.plugin_id))].join(", ")}, none for ${id}, and ${id} is not a listing already naming that publication's repository id; an identity record changes only in its own listing's publishing commit, or a sibling's (ID-40; ID-64)`, { file: at });
      }
    }
  }
  const unrecorded = recordRequirementProblems({ root, reportDir, rels });
  if (unrecorded.length) throw new Refusal(unrecorded[0], { file: rels.find((r) => unrecorded[0].startsWith(r)) ?? null });

  // What stops waiting. Only a queue entry may be deleted, and only one this
  // run is entitled to name: `remove.txt` comes out of the same artifact as the
  // files above, from a job that cannot write here.
  //
  // Read and CHECKED here, before the copy loop, and deleted after it. Every
  // refusal this function can raise now happens before it writes anything,
  // which is what lets `applyAll` skip one bad report and keep the rest of the
  // run: a report that is refused half-way through copying is a report that
  // cannot be skipped, only aborted on.
  const removeFile = path.join(reportDir, "remove.txt");
  const removals = !fs.existsSync(removeFile)
    ? []
    : fs
        .readFileSync(removeFile, "utf8")
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
  for (const rel of removals) {
    if (!QUEUE_FILE.test(rel)) throw new Refusal(`refusing to delete ${rel}`, { file: rel });
    if (idOfPath(rel) === null) throw new Refusal(`${rel}: has no id`, { file: rel });
  }

  // MIG-27: a publication never lists or delists. `unlisted` is the tree's,
  // read HERE, on every attempt, against the main this attempt is applied to:
  // an `M_DELIST` that lands between the decide job and this one would
  // otherwise be undone by a plugin.json the report carried from before it
  // (review of #521, finding 2). A new listing is unlisted only when it is
  // MOD-16's staging id. Read and checked before anything is written.
  const stagingId = stagingListingIdAt(root);
  const pluginDocs = new Map();
  for (const rel of rels) {
    const m = /^plugins\/([^/]+)\/plugin\.json$/.exec(rel);
    if (!m) continue;
    const read = (file, whose) => {
      try {
        return JSON.parse(fs.readFileSync(file, "utf8"));
      } catch (e) {
        throw new Refusal(`${rel} ${whose} is not JSON (${e.message})`, { file: rel });
      }
    };
    const doc = read(path.join(reportDir, rel), "in the report");
    const target = path.join(root, rel);
    const onTree = fs.existsSync(target) ? read(target, "on main") : null;
    const unlisted = publicationUnlisted({ onTree, id: m[1], stagingId });
    if ((doc?.unlisted === true) === unlisted) continue;
    const { unlisted: _fromReport, ...rest } = doc;
    pluginDocs.set(rel, `${JSON.stringify(unlisted ? { ...rest, unlisted: true } : rest, null, 2)}\n`);
  }

  for (const rel of rels) {
    const target = path.join(root, rel);
    if (DECISION_RECORD_FILE.test(rel)) {
      // Checked above: absent, or identical. Identical is a no-op, and a
      // no-op that set `changed` would make a run with nothing new to say
      // commit an empty diff's worth of regeneration.
      if (fs.existsSync(target)) continue;
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.copyFileSync(path.join(reportDir, rel), target);
      state.records.push(rel);
      state.changed = true;
      continue;
    }
    fs.mkdirSync(path.dirname(target), { recursive: true });
    if (pluginDocs.has(rel)) fs.writeFileSync(target, pluginDocs.get(rel));
    else fs.copyFileSync(path.join(reportDir, rel), target);
    if (!ALERT_FILE.test(rel)) state.touchedIds.add(idOfPath(rel));
    if (QUEUE_FILE.test(rel)) state.queued.push(rel);
    state.changed = true;
  }

  for (const rel of removals) {
    state.removals.push(rel);
    state.touchedIds.add(idOfPath(rel));
    const target = path.join(root, rel);
    if (fs.existsSync(target)) {
      fs.rmSync(target);
      state.changed = true;
    }
  }
}

/**
 * Report directories in the order the bot decided them, not in the order a
 * string sort puts them.
 *
 * The artifacts are named `ingest-report-<strategy.job-index>`, the index is a
 * decimal that reaches 19 (`MAX_DISPATCH` in `bot/watch.mjs`), and a plain sort
 * gives 0, 1, 10, 11, …, 19, 2, 3 — so on the busiest drains, and only on those,
 * the queue order that `readQueue` carefully sorted by `publish_after` was
 * discarded. Two ripe releases of one plugin would then be applied newest-first,
 * and `refuseVersionRegressions` would refuse the older one for being older,
 * correctly, having been handed them backwards.
 */
export function compareReportNames(a, b) {
  const n = (s) => {
    const m = /(\d+)\s*$/.exec(s);
    return m ? Number(m[1]) : null;
  };
  const [x, y] = [n(a), n(b)];
  if (x !== null && y !== null && x !== y) return x - y;
  return a < b ? -1 : a > b ? 1 : 0;
}

const FINGERPRINT_RE = /^[0-9a-f]{16}$/;

/**
 * The fingerprints a report PUBLISHES: those of its `published` decision
 * records. A held, refused or stopped record publishes nothing, so a deny has
 * nothing to withdraw from it. `ownerApproved` holds the ones published on
 * the owner's passkey approval (`actor: "operator"`, `trigger: "approval"`).
 */
export function publishedFingerprints(reportDir, { ownerApproved = null } = {}) {
  const fps = new Set();
  for (const r of filesUnder(path.join(reportDir, "log"))) {
    if (!DECISION_RECORD_FILE.test(`log/${r}`)) continue;
    let doc;
    try {
      doc = JSON.parse(fs.readFileSync(path.join(reportDir, "log", r), "utf8"));
    } catch {
      continue;
    }
    if (doc?.state === "published" && FINGERPRINT_RE.test(String(doc.fingerprint ?? ""))) {
      fps.add(doc.fingerprint);
      if (ownerApproved && doc.actor === "operator" && doc.trigger === "approval") ownerApproved.add(doc.fingerprint);
    }
  }
  return fps;
}

/**
 * The fingerprints at `ref` with an owner's approve act whose key is still
 * the owner's there: no `state/passkeys/revoked/<kid>.json` and no `revoked`
 * status in the pin at `ref` (operator-acts design §4.7, review finding 1).
 * The key is named by THIS checkout's pin, which is the one the ingest
 * honoured the act under.
 */
export function ownerApprovedAt(root, ref, { pin = loadPin() } = {}) {
  const out = new Set();
  if (pinRefusal(pin).length) return out;
  const show = (rel) => {
    try {
      return git(root, ["show", `${ref}:${rel}`], { stdio: "pipe" });
    } catch {
      return null;
    }
  };
  let pinAtRef = null;
  try {
    pinAtRef = JSON.parse(show(PIN_REL) ?? "null");
  } catch {
    pinAtRef = null;
  }
  const revoked = new Set(git(root, ["ls-tree", "-r", "--name-only", ref, "--", REVOKED_DIR]).split("\n").filter(Boolean)
    .map((rel) => rel.slice(REVOKED_DIR.length + 1, -".json".length)));
  for (const rel of git(root, ["ls-tree", "-r", "--name-only", ref, "--", "state/acts"]).split("\n").filter(Boolean)) {
    let doc;
    try {
      doc = JSON.parse(show(rel) ?? "null");
    } catch {
      continue;
    }
    const body = canonicalBody(doc?.body);
    if (body?.act !== "approve" || !FINGERPRINT_RE.test(String(body.target?.fingerprint ?? ""))) continue;
    const key = keyByCredential(pin, doc?.assertion?.credential_id);
    if (!key || revoked.has(key.kid)) continue;
    const there = (Array.isArray(pinAtRef?.keys) ? pinAtRef.keys : []).find((k) => k?.kid === key.kid);
    if (key.status !== "active" || there?.status === "revoked") continue;
    out.add(body.target.fingerprint);
  }
  return out;
}

/**
 * The fingerprints an operator deny record names at `ref` (TRUST-33). Read as
 * `readGitState` reads them: the file name OR the `fingerprint` member, because
 * the direction a disagreement errs in is withholding.
 */
export function deniedAt(root, ref) {
  const denied = new Set();
  const listed = git(root, ["ls-tree", "-r", "--name-only", ref, "--", "state/deny"]).split("\n").filter(Boolean);
  for (const rel of listed) {
    if (!/^state\/deny\/[^/]+\.json$/.test(rel)) continue;
    const stem = rel.slice("state/deny/".length, -".json".length);
    if (FINGERPRINT_RE.test(stem)) denied.add(stem);
    try {
      const doc = JSON.parse(git(root, ["show", `${ref}:${rel}`], { stdio: "pipe" }));
      if (FINGERPRINT_RE.test(String(doc?.fingerprint ?? ""))) denied.add(doc.fingerprint);
    } catch {
      /* unreadable: the name alone already counted, which is the withholding side */
    }
  }
  return denied;
}

/**
 * The reports `main`, as it stands at `ref`, no longer lets this run publish,
 * each with the sentence that says why (design finding 1, 2026-10-31).
 *
 * The ingest decided against the tree it checked out. Everything that withholds
 * and can land AFTER that — an operator's deny (TRUST-33) — used to be read only
 * there: the push carried a decision main had since overruled, and on a
 * rejected push the redo re-applied the same reports onto the newer main
 * without reading it either. So a deny pressed while the ingest ran did not
 * stop the publication it named, on the first push or on any redo, and nothing
 * said so. This is asked of the fetched main before EVERY push.
 */
export function withdrawnAt(root, ref, reports, names, { pin = null } = {}) {
  const out = new Map();
  if (!reports || !fs.existsSync(reports)) return out;
  const denied = deniedAt(root, ref);
  let stillOwner = null;
  for (const name of names) {
    const dir = path.join(reports, name);
    if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) continue;
    const owner = new Set();
    for (const fp of publishedFingerprints(dir, { ownerApproved: owner })) {
      if (denied.has(fp)) {
        out.set(name, `an operator deny record on main names fingerprint ${fp} (TRUST-33); this publication is dropped and not pushed`);
        break;
      }
      // Published on the owner's passkey approval: only while the key that
      // gave it is still his at main. A revocation that landed while this run
      // held the report stops it as a deny does (§4.7; review finding 1).
      if (owner.has(fp)) {
        stillOwner ??= ownerApprovedAt(root, ref, { pin: pin ?? loadPin() });
        if (!stillOwner.has(fp)) {
          out.set(name, `the owner's approval of fingerprint ${fp} is signed by a passkey revoked on main, or no longer on main; this publication is dropped and not pushed`);
          break;
        }
      }
    }
  }
  return out;
}

/**
 * Apply everything this run has: the backstop's etag memory, then each report.
 *
 * Returns the state the retry loop reasons about. Every attempt calls this
 * again, against the tree as it is at that moment, which is the point: the
 * version rules above are only true of the tree they were checked against.
 */
export function applyAll(root, { reports, watchState, dropWatchState = false, servicePath = false, skip = new Map(), signed = null }) {
  const state = {
    signed,
    changed: false,
    touchedIds: new Set(),
    removals: [],
    queued: [],
    records: [],
    refusals: [],
    watchState: false,
    servicePath,
  };

  // The etag memory the backstop wrote. Not derived from anything a stranger
  // controls beyond an HTTP header, and it is a cache: the worst a bad value
  // does is cost one extra poll. `dropWatchState` is set after a competing
  // commit changed the same file — the newer memory is the better one.
  if (!dropWatchState && watchState && fs.existsSync(watchState)) {
    for (const rel of filesUnder(watchState)) {
      const target = path.join(root, "state", rel);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.copyFileSync(path.join(watchState, rel), target);
    }
    state.changed = true;
    state.watchState = true;
  }

  if (reports && fs.existsSync(reports)) {
    for (const name of fs.readdirSync(reports).sort(compareReportNames)) {
      const dir = path.join(reports, name);
      if (!fs.statSync(dir).isDirectory()) continue;
      // A report main withdrew from under this run (`withdrawnAt`): never
      // applied again, on any later attempt, and reported as a refusal.
      if (skip.has(name)) {
        state.refusals.push({ report: name, file: null, message: skip.get(name) });
        continue;
      }
      try {
        applyReport(root, dir, state);
      } catch (err) {
        // One report's refusal is one release's refusal. It used to be the
        // whole run's: a single bad report aborted the process before anything
        // was committed, which also meant the `remove.txt` that would have
        // cleared the offending queue entry was never applied — so the drain
        // re-dispatched the identical set an hour later and refused again, and
        // every other author in that batch lost their publication each time.
        //
        // Safe to continue because `applyReport` raises every refusal it has
        // before it copies anything, so a refused report has written nothing.
        if (!(err instanceof Refusal)) throw err;
        state.refusals.push({ report: path.basename(dir), file: err.file, message: err.message });
      }
    }
  }

  return state;
}

// `stdio` is the one option a caller passes. The environment is never the
// caller's: `cleanEnv()` drops any variable that would name another
// repository over `-C` (tools/lib/git-env.mjs).
const git = (root, args, { stdio } = {}) =>
  execFileSync("git", ["-C", root, ...args], {
    encoding: "utf8", ...(stdio === undefined ? {} : { stdio }), env: cleanEnv(),
  }).trim();

/** The registry's own rules, in the order that can pass. */
function registryChecks(root, log) {
  // It used to validate first and regenerate second, which cannot pass: the
  // committed index does not describe a listing that was added a moment ago,
  // and `validate.mjs` compares the two. The listings are still checked BEFORE
  // the generator runs, because regenerating first would feed freshly derived
  // documents to the generator ahead of the schema check.
  const steps = [
    ["tools/validate.mjs", "--allow-staging", "--no-index"],
    ["tools/build-index.mjs"],
    ["tools/build-index.mjs", "--check"],
    ["tools/validate.mjs", "--allow-staging"],
    // No `tools/selftest.mjs` since contract 6.32.0 (the owner's over-security
    // cleanup of 2026-11-18, report row "Selftest блокирует весь пакет
    // публикации"): a red case in the registry's own test suite held every
    // author's release in the batch. It gates changes instead, as the
    // `registry-selftest` check on every pull request to `main` (to be REQUIRED
    // by main's ruleset, with a bypass for the bot's pushes; not yet, see
    // build-index.yml); the checks it
    // ran over live data are `tools/validate.mjs`'s
    // (`catalogueListingProblems`), which runs twice above.
  ];
  for (const step of steps) {
    log(`    ${step.join(" ")}`);
    execFileSync(process.execPath, step, { cwd: root, stdio: "inherit" });
  }
}

/**
 * What `signed` has ever listed, fetched for THIS attempt (`readSignedHistory`).
 *
 * Fetched every attempt rather than read off the checkout: the check job judged
 * a re-cut against the branch as it stood minutes ago, and a version the signer
 * listed since then is published and must not be replaced. A fetch that fails
 * answers "unreadable", never the stale ref beside it — a stale history is one
 * that has not yet seen the newest signature, which is exactly the version a
 * replacement could reach.
 */
export function signedNow(root, remote, log = () => {}) {
  const ref = `refs/remotes/${remote}/signed`;
  try {
    git(root, ["fetch", "--quiet", "--no-tags", remote, `+refs/heads/signed:${ref}`], { stdio: "pipe" });
  } catch {
    log("    `signed` could not be fetched; every version already on main counts as published this attempt");
    return { ok: false, why: `\`signed\` could not be fetched from ${remote}` };
  }
  const history = readSignedHistory(root, { refs: [ref] });
  if (!history.ok) log(`    ${history.why}; every version already on main counts as published this attempt`);
  return history;
}

/**
 * Apply, check, commit, push; on a rejected push decide whether to retry.
 *
 * `skipChecks` exists for this file's own tests, which run against a toy
 * repository with no listings in it, and `bot/tests/workflows.test.mjs` asserts
 * that no workflow ever passes it. An escape hatch that CI can reach is not an
 * escape hatch, it is the behaviour.
 */
export function run({
  root = process.cwd(),
  reports = "reports",
  watchState = "watch-state",
  base,
  remote = "origin",
  branch = "main",
  attempts = 5,
  message = "registry: publish",
  trailer = "",
  skipChecks = false,
  push = true,
  dryRun = false,
  servicePath = false,
  pin = null,
  log = console.log,
} = {}) {
  const abs = (p) => (path.isAbsolute(p) ? p : path.resolve(root, p));
  let at = base ?? git(root, ["rev-parse", "HEAD"]);
  let dropWatchState = false;

  // Anything thrown out of an attempt leaves the checkout as it was found. The
  // workspace is a runner and is discarded either way, but three tests assert
  // "the working tree is untouched" and until this existed they only ever
  // asserted it on the refusal paths, which throw before the copy loop and so
  // could not have dirtied it. An assertion that can only pass is not one.
  const undo = () => {
    git(root, ["reset", "--hard", at], { stdio: "pipe" });
    const present = ["plugins", "state", "log/decisions"].filter((d) => fs.existsSync(path.join(root, d)));
    if (present.length > 0) git(root, ["clean", "-qfd", "--", ...present], { stdio: "pipe" });
  };
  const attemptFailed = (err) => {
    try {
      undo();
    } catch {
      /* the tree is already beyond tidying; the thrown error is the news */
    }
    throw err;
  };

  // Reports main withdrew while this run held them (`withdrawnAt`), by name,
  // with the reason. Kept across attempts: a deny is never un-pressed.
  const withdrawn = new Map();

  for (let attempt = 1; attempt <= attempts; attempt++) {
    log(`attempt ${attempt} of ${attempts}, base ${at.slice(0, 8)}`);
    const state = applyAll(root, {
      reports: abs(reports),
      watchState: abs(watchState),
      dropWatchState,
      servicePath,
      skip: withdrawn,
      signed: signedNow(root, remote, log),
    });
    // The queue entries this run is answerable for: the ones that are on disk
    // when it settles. `comment` promises an author "publishes itself at 14:00"
    // and that promise is only true if the file that makes it true reached the
    // repository — so the promise is made from this list, not from the decision.
    const queued = () => state.queued.filter((rel) => fs.existsSync(path.join(root, rel)));

    const refusals = state.refusals;
    for (const r of refusals) log(`refused ${r.report}: ${r.message}`);

    if (!state.changed) {
      // Nothing landed. Which of the two "nothings" it is matters to the
      // author: an empty run is routine, a run where every report was refused
      // is a refusal and has to exit non-zero and say so.
      log(refusals.length > 0 ? "every report was refused" : "nothing to apply");
      return {
        outcome: refusals.length > 0 ? "refused" : "nothing",
        attempts: attempt,
        touchedIds: [],
        queued: [],
        refusals,
      };
    }

    if (!skipChecks) {
      try {
        registryChecks(root, log);
      } catch (err) {
        // A failed registry check is the derived listing being refused by this
        // repository's own rules — the single most likely real failure of a
        // publication, and not the bot breaking. It used to reach the CLI as a
        // plain Error, which recorded `outcome=refused` and then exited with
        // the code for "the bot broke": three answers to one question, in the
        // exit code, the step output and two comments.
        attemptFailed(new ChecksFailed(`${err?.message ?? err}`.split("\n")[0]));
      }
    }

    // Named pathspecs, not `git add -A`: this job's workspace also holds the
    // downloaded artifacts, and a bare `-A` would commit them. Absent ones are
    // dropped rather than passed, because `git add` fails on a pathspec that
    // matches nothing and a registry with no `state/` yet is a legal registry.
    // `log/decisions` and not `log`: the marker and every other file under
    // `log/` are other writers', and `applyReport` refuses them in a report.
    const pathspecs = ["plugins", "state", "log/decisions", "registry/v1/index.json"].filter((p) =>
      fs.existsSync(path.join(root, p)),
    );
    if (pathspecs.length > 0) git(root, ["add", "-A", ...pathspecs], { stdio: "pipe" });
    if (git(root, ["diff", "--cached", "--name-only"]) === "") {
      log("nothing to commit");
      return { outcome: "nothing", attempts: attempt, touchedIds: [...state.touchedIds], queued: queued(), refusals };
    }
    git(root, ["commit", "-m", message, ...(trailer ? ["-m", trailer] : [])], { stdio: "pipe" });

    // The tree rule, asked of THIS commit before anything leaves the runner
    // (tools/lib/tree-modes.mjs). `registryChecks` ran `tools/validate.mjs`
    // before anything was staged: its tree rule read the commit this run
    // started from, and its loaders walked the files, refusing a link in some
    // places and reading straight through one in others
    // (`plugins/<id>/plugin.json`, `identity.json`). `git add -A` above then
    // takes whatever stands under the pathspecs, an untracked symlink
    // included, and only the commit says what was taken. So a bot commit can
    // never carry a link, a gitlink or an empty directory to `main`, nor a
    // tree object or a listing past the two bounds the plugins service relies
    // on (ops couplings 215): the attempt is undone as a failed check, whose
    // outcome the author's comment already explains.
    //
    // Not behind `skipChecks`. That flag exists because this file's own toy
    // repositories hold no listings for the validator to judge; every
    // repository has a tree, and this rule needs nothing else but this
    // repository's policy/limits.json, which it reads from beside itself.
    let swept = [];
    try {
      swept = treeProblems(readTree(root, "HEAD"));
    } catch (err) {
      attemptFailed(err);
    }
    if (swept.length > 0) {
      attemptFailed(new ChecksFailed(
        "the commit this run made holds what the registry's tree may not: " +
        swept.map((p) => `${p.path}: ${p.message}`).join("; "),
      ));
    }

    // TRUST-31 (contract 6.43.0): the commit writes no path in the set. The
    // pathspecs above name none, and this is what says so of the commit
    // itself: a bot push to main has no pull request, and a set change goes
    // live on the acknowledgement of a reviewed merge (tools/lib/trust31-refuse.mjs).
    // The set is this checkout's, read beside this file, as the tree rule's
    // limits are; it is the tree the run started from.
    let intoSet = [];
    try {
      intoSet = setPathsInCommit(root, "HEAD", { entries: entriesBesideMe() ?? undefined }).paths;
    } catch (err) {
      attemptFailed(err);
    }
    if (intoSet.length > 0) attemptFailed(new ChecksFailed(refusal(intoSet, "the commit this run made")));

    if (!push) {
      return { outcome: "committed", attempts: attempt, touchedIds: [...state.touchedIds], queued: queued(), refusals };
    }

    // What main says NOW, before this push leaves the runner — the first push
    // and every redo alike (`withdrawnAt`). A report main withdrew is dropped,
    // the attempt is undone and rebuilt without it, and that rebuild does not
    // count against `attempts`: each one drops at least one more report, so
    // there are never more of them than reports.
    let withdrawnNow;
    try {
      git(root, ["fetch", remote, branch], { stdio: "pipe" });
      const fetched = git(root, ["rev-parse", "FETCH_HEAD"]);
      const live = fs.existsSync(abs(reports))
        ? fs.readdirSync(abs(reports)).filter((n) => !withdrawn.has(n))
        : [];
      withdrawnNow = withdrawnAt(root, fetched, abs(reports), live, { pin });
    } catch (err) {
      // Not knowing what main says is not leave to push: a fetch that fails
      // here would also fail the redo, and the push it guards is the one
      // thing that cannot be taken back. Said like a refused push, because
      // it is one (no retry; what git said).
      const said = `${err?.stderr ?? ""}${err?.stdout ?? ""}`.trim() || String(err?.message ?? err);
      attemptFailed(new Error(
        `main could not be read before the push, so nothing was pushed, for a reason that will not change on a retry:\n${said}`,
      ));
    }
    if (withdrawnNow.size > 0) {
      for (const [name, why] of withdrawnNow) {
        withdrawn.set(name, why);
        log(`withdrawn ${name}: ${why}`);
      }
      undo();
      attempt--;
      continue;
    }

    // `DRY_RUN` (registry plan B-T3.6 step 1): everything a publication does
    // — the allow-list, the version rules, the five registry checks, the
    // commit — and then the path list instead of the push. It is a
    // production mode, not `--no-push` (which is this file's own tests', and
    // which no workflow may pass): the outcome says `dry-run`, so nothing
    // downstream can read it as a commit that landed.
    if (dryRun) {
      for (const f of git(root, ["show", "--name-only", "--format=", "HEAD"]).split("\n").filter(Boolean)) log(`would push  ${f}`);
      return { outcome: "dry-run", attempts: attempt, touchedIds: [...state.touchedIds], queued: queued(), refusals };
    }

    try {
      git(root, ["push", remote, `HEAD:${branch}`], { stdio: "pipe" });
      log(`pushed on attempt ${attempt}`);
      return { outcome: "committed", attempts: attempt, touchedIds: [...state.touchedIds], queued: queued(), refusals };
    } catch (err) {
      // Only a rejection meaning "somebody else got there first" is worth
      // retrying. A branch protection, a revoked token or a hook that declined
      // is refused identically by every attempt, and five retries of that end
      // in a message telling an author another commit changed their listing —
      // which is false, and the kind of false that sends somebody to look in
      // the wrong repository. Anything unrecognised stops here, carrying what
      // git actually said.
      const said = `${err?.stderr ?? ""}${err?.stdout ?? ""}`;
      if (!/non-fast-forward|fetch first|behind its remote|\[rejected\]/i.test(said)) {
        attemptFailed(
          new Error(`the push was refused for a reason that will not change on a retry:\n${said.trim()}`),
        );
      }
      log(`push refused on attempt ${attempt}; reading what landed`);
    }

    git(root, ["fetch", remote, branch], { stdio: "pipe" });
    // FETCH_HEAD, not `origin/main`: whether a one-branch fetch updates the
    // remote-tracking ref depends on the remote's configured refspec, and this
    // runs in a checkout somebody else configured.
    const head = git(root, ["rev-parse", "FETCH_HEAD"]);
    const changed = git(root, ["diff", "--name-only", at, head]).split("\n").filter(Boolean);
    const { conflicts, seenChanged } = classifyChanges(changed, {
      touchedIds: state.touchedIds,
      removals: state.removals,
    });

    // A path another commit touched is not by itself a conflict, and treating
    // it as one told two runs publishing the SAME release that somebody had
    // changed their listing. What decides it is `refuseVersionRegressions`, on
    // the next attempt, against the tree as it now is: identical bytes apply
    // and commit nothing, an older version is refused for being older, and a
    // newer one lands. So this logs what moved and re-applies; the only thing
    // that ends the run with nothing committed is a refusal, which names the
    // release it is about, or running out of attempts.
    if (conflicts.length > 0) {
      log(`another commit changed ${conflicts.join(", ")}; re-applying and letting the version rules judge`);
    }

    if (seenChanged) dropWatchState = true;
    git(root, ["reset", "--hard", head], { stdio: "pipe" });
    at = head;
  }

  return { outcome: "exhausted", attempts, refusals: [], queued: [] };
}

function parseArgv(argv) {
  const opts = {};
  const flags = {
    "--root": "root",
    "--reports": "reports",
    "--watch-state": "watchState",
    "--base": "base",
    "--remote": "remote",
    "--branch": "branch",
    "--attempts": "attempts",
    "--message": "message",
    "--trailer": "trailer",
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--skip-checks") opts.skipChecks = true;
    else if (a === "--no-push") opts.push = false;
    else if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--service-path") opts.servicePath = true;
    else if (flags[a]) opts[flags[a]] = argv[++i];
    else throw new Refusal(`unknown argument ${a}`);
  }
  if (opts.attempts !== undefined) opts.attempts = Number(opts.attempts);
  return opts;
}

function record(result) {
  const out = process.env.GITHUB_OUTPUT;
  if (!out) return;
  // These five keys are the whole contract with `.github/workflows/ingest.yml`,
  // which reads them as `steps.apply.outputs.*` and republishes three as job
  // outputs. `bot/tests/workflows.test.mjs` asserts that every key written here
  // is read there and every key read there is written here — this file and that
  // YAML were the only two places that knew, and nothing compared them.
  const lines = [
    `outcome=${result.outcome}`,
    `attempts=${result.attempts ?? 0}`,
    `changed=${result.outcome === "committed" ? 1 : 0}`,
    `queued=${(result.queued ?? []).join(" ")}`,
    `refused=${(result.refusals ?? []).map((r) => r.report).join(" ")}`,
  ];
  try {
    fs.appendFileSync(out, `${lines.join("\n")}\n`);
  } catch {
    /* a missing summary file is not a reason to fail a publication */
  }
}

/** Every outcome `run` can return, and what the process exits with for it. */
export const OUTCOMES = {
  committed: EXIT.ok,
  "dry-run": EXIT.ok,
  nothing: EXIT.ok,
  refused: EXIT.refused,
  "checks-failed": EXIT.refused,
  exhausted: EXIT.conflict,
};

if (import.meta.filename === process.argv[1]) {
  let result;
  try {
    result = run(parseArgv(process.argv.slice(2)));
  } catch (err) {
    // The outcome is decided BEFORE it is recorded. The version this replaces
    // wrote `outcome=refused` into the step output and then chose an exit code
    // separately, so a failed registry check reported "refused" to the author's
    // comment and "the bot broke" to the workflow, out of one error.
    const outcome =
      err instanceof ChecksFailed ? "checks-failed" : err instanceof Refusal ? "refused" : "broke";
    record({ outcome, attempts: 0 });
    if (outcome === "checks-failed") {
      console.error(`::error::this repository's own rules refused the derived listing: ${err.message}`);
      process.exit(EXIT.refused);
    }
    if (outcome === "refused") {
      console.error(`::error::${err.message}`);
      process.exit(EXIT.refused);
    }
    console.error(err?.stack ?? String(err));
    process.exit(EXIT.broke);
  }
  record(result);
  for (const r of result.refusals ?? []) {
    console.error(`::warning::${r.report} was refused and the rest of the run went on: ${r.message}`);
  }
  if (result.outcome === "exhausted") {
    console.error(
      `::error::the tree moved under this run ${result.attempts} times running; nothing was committed. ` +
        "Every attempt re-applied and re-checked cleanly and was then beaten to the push, which is a " +
        "publication rate this design did not expect rather than a conflict with any one listing.",
    );
    process.exit(EXIT.conflict);
  }
  const code = OUTCOMES[result.outcome];
  if (code === undefined) {
    console.error(`::error::unknown outcome ${result.outcome}; treating it as a fault in this file`);
    process.exit(EXIT.broke);
  }
  process.exit(code);
}
