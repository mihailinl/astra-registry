// The decision compiler: one service decision in, the artefacts it becomes out.
//
// Registry plan M-T3.1 (BOT-31, BOT-34, FLOW-79, MOD-3, MOD-4, MOD-10, MOD-19,
// MOD-32, MOD-33, MOD-34, MOD-41, MIG-27, MIG-30, TRUST-26, DEC-13, DEC-14,
// PRIV-2). At R2 exit this is DARK: nothing imports it. `bot/moderation-run.mjs`
// (M-T3.4) is the first caller, and its `commit` job is what turns the return
// value into one commit.
//
// ── IT IS A PURE FUNCTION, AND WHAT THAT BUYS ───────────────────────────────
//
// In: one entry already checked against M-T3.4's schema, and the `main` tree.
// Out: edits, log entries, advisories and decision records — or one of §0.8's
// seven service-decision refusal codes, or a MOD-9 hold kind. It writes
// nothing, commits nothing, posts nothing and reaches no network.
//
// That is not tidiness. A takedown is the one act in this estate that cannot be
// rehearsed in production: the first real `M_REVOKE` with `disable` stops
// software on somebody's machine, and there is no staging catalogue that
// installed copies poll. So the compile has to be exercisable against fixture
// trees, hundreds of times, before it is exercised once for real — and a
// function that committed as it went could only be tested by letting it commit.
//
// ── WHAT IT READS, AND WHAT IT REFUSES TO READ ──────────────────────────────
//
// Reads: `plugins/<id>/plugin.json` and `plugins/<id>/versions/*.json` (MOD-4's
// digests, the listed set, the containment check), `plugins/<id>/identity.json`
// (whether the listing is BOUND, and the three repository members DEC-7's
// author-action record carries), `tools/revocations/**` through git history
// (MOD-13's next advisory id) and through the tree (MOD-10's
// `relist_under_advisory`), `bot/moderation/` (MOD-47's `-<n>` suffix),
// `log/cutover.json` (the appeal-link deadline) and
// `schema/contract-tokens-v1.json` (SCOPE-7's fixed `A_*` reason strings).
//
// Does not read: the decision's payload, for anything but `severity`, `action`
// and the moderator's public reason. MOD-4 states that as a rule and the reason
// is DEC-11: the payload is the service's word about the registry's own tree,
// and a digest taken from it is a digest nobody in this repository can check.
// The mechanism is `ENTRY_ALLOWLIST` below — the entry is copied member by
// member into a decision object, so a member the schema ignored on the read
// side (SCOPE-3: readers ignore unknown members) cannot ride into git on the
// write side. That split is M-T3.4's attack M-1, and this is its write half.
//
// ── SEVEN REFUSALS, AND WHY THE ORDER IS PART OF THE ANSWER ─────────────────
//
// A refusal is FINAL: BOT-81 makes `refused` one of the three final results, so
// a decision refused here is settled, leaves BOT-80's list, pages nobody
// (BOT-84 pages only for a decision with NO settled result), and reaches a
// moderator as "the takedown did not land" with no further stage. That is the
// failure M-T3.4's attack M-1 walks in full, and it is why nothing below
// refuses for a condition that is merely unknown: an unreadable tree, an
// unpublished fixed reason or a code this file has not been taught THROWS, and
// a thrown error fails the run loudly, which is the direction a compiler that
// does not know must take.
//
// Refusals are checked BEFORE the MOD-9 hold, and that order is load-bearing.
// A takedown whose target is gone is refused rather than held: holding it
// would put an entry in `state/holds/` that waits for TRUST-26's window to
// release something that can never be applied. A release re-asks every
// refusal against the tree it writes (`release`), because the hold waited.
//
// ── THE TWO YANKS ARE NOT SYMMETRIC, AND THAT IS DELIBERATE ─────────────────
//
// `A_YANK`: any named version that is not listed, or is already yanked, makes
// the whole decision `target_changed`. FLOW-79 makes that case the SERVICE's
// own `plugin_not_listed` refusal at the served `Source-Commit`, so one
// reaching the bot means the tree moved under the service between its read and
// this run — and a partial apply would yank versions the author asked about
// under a decision the service believes was about others.
//
// `M_YANK`: the versions that can move, move; `target_changed` only when none
// can. §0.8 gives the service no pre-filter for a moderator's yank, so a
// moderator naming a set where one version was already yanked is ordinary, and
// refusing the lot would stall a takedown — the one class of failure contract
// §7 calls unsafe, because only a withdrawal reaches a machine that already has
// the plugin on it.
//
// ── M_REVIEW ADDS TRUST, SO NOTHING ABOUT IT IS A TAKEDOWN (contract 3.0.0) ─
//
// From contract 3.0.0 a release publishes at once, its version record marked
// `review: "unreviewed"` (B.4; DEC-19), and a moderator's `M_REVIEW` is the one
// thing that moves a version to `reviewed`. MOD-56 is the whole rule:
// `compileReview` sets the mark on each named version whose listing record is
// not `unlisted` — `grandfathered` and `frozen` listings included, which is
// the listing RECORD and never B.3's state `listed` — whose version record
// exists and is not yanked, and whose mark is not already `reviewed`; in one
// commit carrying `Service-Decision:`, with one log entry `review` naming the
// versions it moved; and it is `target_changed` when none can move. It takes
// `M_YANK`'s side of the asymmetry above and for the same reason: nothing
// pre-filters a moderator's list against a mark set a minute earlier, and
// nothing is lost by marking the rest.
//
// Three things it is NOT, each enforced somewhere other than this branch and
// each held by a test that names it: it is never held (`holdKindFor` answers
// null for it at any bound, because `isTakedown` does not list it); it spends
// nothing of TRUST-26's bound (`bot/lib/takedown-bound.mjs` counts a listing
// turned `unlisted`, a version turned `yanked` and an advisory, and a mark is
// none of them); and it is never reversed — a review found wrong is answered
// by a withdrawal, which clients show over the mark, so the only direction a
// mark ever moves is the one detector A's row 11 can check every other against.
//
// ── WHAT THIS FILE DOES NOT COMPILE, WRITTEN DOWN RATHER THAN DISCOVERED ────
//
//   * Nothing here is held for a person any more. Until contract 6.6.0 MOD-9
//     held `M_RELIST`, `M_UNREVOKE` and `M_IDENTITY_RESET` for 24 hours and an
//     operator's confirmation, and an `M_REVOKE` with action `disable` for a
//     confirmation; on 2026-10-29 the owner made the console's step-up the
//     only confirmation. So the three reversals compile in the run that reads
//     them (`compileRelist`, `compileUnrevoke`, `composeIdentityReset`), after
//     their refusals — the relist's three and MOD-10's for a reset, which
//     still refuses rather than holds — and a `disable` compiles as every
//     advisory does. The same branches release a hold left on the tree from
//     before (`release`), so there is one composer per code and not two.
//   * MOD-33's decision record for an appealed refusal. The log entry is
//     composed; the record is not, and it CANNOT be today: BOT-35 has four key
//     domains and none of them is an appeal. `submission:<submission_id>` — the
//     only one an appeal of a submission refusal could use — derives the id the
//     REFUSAL's own record already has, so the write would collide with it and
//     BOT-36's dedupe would drop it. `appealRecordOwed` below reports that as a
//     named gap instead of inventing a fifth domain, which `bot/lib/decisions.mjs`
//     says in its own words is a contract amendment and not an argument.

import fs from "node:fs";
import path from "node:path";

import { VOIDING_CATEGORY, VOIDING_CODE, composeAuthorActions, composeVoidingRecord } from "./decisions.mjs";
import { holdKindFor } from "./holds.mjs";
import { isVoidingRecord } from "./identity.mjs";
import {
  CATEGORIES,
  CORRECTABLE_ACTIONS,
  checkEntry,
  effectiveCategories,
  cutoverAt,
  fileNameFor,
  isSafetyTakedown,
  loadEntries,
  reasonProblems,
  SOURCE_DIR as MODERATION_DIR,
  suffixOf,
} from "./moderation.mjs";
import { git } from "../../tools/coverage/git.mjs";
import { isTimeWithFraction } from "../../tools/lib/time.mjs";
import { ID_PATTERN, UUID_V47_PATTERN } from "../../tools/lib/ids.mjs";
import {
  ACTIONS as ADVISORY_ACTIONS,
  ADVISORY_FILE,
  ADVISORY_URL_BASE,
  SEVERITIES,
  SOURCE_DIR as REVOCATIONS_DIR,
  checkAdvisory,
  loadAdvisories,
} from "../../tools/lib/revocations.mjs";
import { REPO_ROOT, loadRecords } from "../../tools/lib/sources.mjs";
import { compareSemver, parseSemver } from "../../tools/lib/semver.mjs";

const ID_RE = new RegExp(ID_PATTERN);
// §0.7: a service decision id (the one pattern, `tools/lib/ids.mjs`) and a bot decision record's id.
const SERVICE_DECISION_ID_RE = new RegExp(UUID_V47_PATTERN);
const DECISION_RECORD_ID_RE = /^[0-9a-f]{32}$/;

/** SCOPE-7's token file, the one artifact carrying the fixed `A_*` reasons. */
export const TOKEN_FILE = "schema/contract-tokens-v1.json";

/**
 * §0.8's service-decision refusal codes. Seven, and there is no eighth.
 *
 * BOT-82 makes the service accept a well-formed code it does not know, record
 * it verbatim and alarm — which is the SERVICE's safety net against a registry
 * that ships a new code before the service's pinned token file has it. It is
 * not a licence to invent one here: a code outside this list reaches a
 * moderator as "unrecognised" and tells them nothing about what to do.
 */
export const REFUSALS = Object.freeze([
  "target_not_in_registry",
  "kind_refused",
  "relist_under_advisory",
  "relist_unbound",
  "relist_contained",
  "reason_refused",
  "target_changed",
]);

/**
 * The advisory kinds this compiler emits, and the two halves of why.
 *
 * TRUST-26 permits the bot to compile a service decision "into advisories with
 * action `warn`, `block_install` or `disable` and kind `digest`, `id`,
 * `id_version` or `version_range` … or `github:` `identity` entries (registry
 * plan: MOD-19)". So the set is FOUR withdrawal kinds plus `identity`, and
 * `identity` only under MOD-19's account-level rule, only with a `github:`
 * value, and never with `origin:` — which this registry could not resolve to a
 * listing anyway (`bot/lib/takedown-bound.mjs` measured that: no listing
 * records an origin host).
 *
 * `publisher_key` and `binary` are the two `tools/lib/revocations.mjs` accepts
 * and this file never emits. Both are keyed on something that lives on a user's
 * machine — a signer key id, the sha256 of a resolved `entry.command` — so the
 * registry cannot derive either from git, and MOD-4's whole rule is that an
 * advisory entry is derived from git and never from a decision's payload.
 *
 * RC-R1-6's "Advisory kinds" couplings row is what keeps this set and the
 * daemon's `RevocationKind` in step (AV-7): a kind the daemon cannot parse is a
 * withdrawal that does not happen.
 */
export const ADVISORY_KINDS = Object.freeze(["digest", "id", "id_version", "version_range"]);

/** The one kind MOD-19 adds, for an account-level decision, and its one prefix. */
export const IDENTITY_KIND = "identity";
export const IDENTITY_PREFIX = "github:";

/**
 * MOD-13's advisory page base, compiled onto every advisory this file writes.
 *
 * Declared here AND published in the token file as `page:MOD-13-advisory-base`,
 * and `bot/tests/compile-decision.test.mjs` compares them. Two copies with a
 * comparison between them is a different thing from two copies: the daemon
 * prints this URL in a signed notice, so a base that drifts from the page the
 * service serves is a signed link to a 404 on the one document a user reads
 * when something has already gone wrong.
 */
// Imported from `tools/lib/revocations.mjs`, whose `checkAdvisory` refuses any
// other value since M-T3.9, and re-exported so its readers here keep one name.
// A second literal would be a second base, and the gate that runs before the
// commit job's push would refuse every advisory compiled from it.
export { ADVISORY_URL_BASE };

/**
 * §7.2's two account-level categories, which are the only ones MOD-19's
 * `github:` identity entries may ride on (DEC-13: account-level moderation
 * compiles only into per-listing artefacts, never naming an account).
 *
 * `account_sanction` is in PRIV-2's permitted list by name — "each decision's
 * public category, `account_sanction` included, which ties a sanction to a
 * listing's public GitHub owner and never to a Minice account". An identity
 * entry under any other category would be reaching sibling listings for a
 * reason that was not about the account.
 */
export const ACCOUNT_LEVEL_CATEGORIES = Object.freeze(["account_compromise", "account_sanction"]);

/**
 * MIG-30's contained owner, case-folded.
 *
 * `KNICE-TECH` is a login the organisation freed when it renamed itself
 * MINICE-AI, which means anybody may register it. `policy/reserved-ids.json`
 * carried `KNICE-TECH/astra-chess` until M-T6.3 step 3 (2026-11-18), after
 * astra-chess was re-released from MINICE-AI; no repository under the login validates now, and
 * the file's note says why the OWNER was never in `first_party_owners`. The literal is here
 * rather than read out of that file because the two say different things: that
 * file says which repository names may list under a reserved prefix, and this
 * says which owner no relist may put back into the catalogue.
 */
export const CONTAINED_OWNERS = Object.freeze(["knice-tech"]);

/**
 * MIG-25's one exception to MIG-27, by id.
 *
 * MIG-27 refuses `relist_unbound` for a plugin with no bound release "except
 * astra-chess under MIG-25 before cutover". The exception is not a way to
 * relist astra-chess: it is what lets the decision fall through to
 * `relist_contained`, which is the refusal that actually describes why it
 * cannot come back. Without it the moderator is told "no bound release", fixes
 * that, and is refused again for the reason nobody mentioned.
 */
export const MIG25_UNBOUND_EXCEPTION = "astra-chess";

/**
 * BOT-80's members, per kind, as an ALLOWLIST.
 *
 * SCOPE-3 binds the read side — "within `/n` only optional members are added
 * and readers ignore unknown ones" — so M-T3.4's schema validates what it names
 * and ignores the rest. DEC-7 binds the write side, and this is it: the entry
 * is copied through here before anything is composed from it, so an optional
 * member minice-be adds in a MINOR reaches this compiler, is ignored, and
 * reaches no committed file.
 *
 * `moderator` and `declared_interest` are on the `M_*` list and off the `A_*`
 * one, which is n4: no moderator decided an author action, and 0.12.0's wording
 * would have let a moderator handle ride onto an author's yank and into the
 * public log (DEC-14; PRIV-2).
 */
export const ENTRY_ALLOWLIST = Object.freeze({
  moderator: Object.freeze([
    "service_decision_id", "code", "category", "plugin_id", "versions", "decided_at",
    "reason", "reverses", "appeal_of", "outcome", "severity", "action",
    "moderator", "declared_interest", "corrects", "low_tools", "basis",
  ]),
  author: Object.freeze([
    "service_decision_id", "code", "category", "plugin_id", "versions", "decided_at", "reason",
  ]),
});

/**
 * BOT-80's THIRD kind, which is not a service decision and does not come
 * through `compileDecision` at all.
 *
 * A stop or an `M_REJECT` arrives in the answer's `submissions[]`, removes the
 * queue entry and gets the terminal record (BOT-30), so M-T3.4's `commit` job
 * composes it directly rather than through the switch below. That is exactly
 * why the allowlist belongs HERE and not in the run: the rule M-1 states is
 * "`bot/lib/compile-decision.mjs` **and the record composers** take their
 * inputs from an allowlist", and a third entry kind whose composer took the
 * service's object whole would be the same hole in a place nobody was looking,
 * because the two lists above would still read as complete.
 *
 * The `M_REJECT` row is the longer one: `category`, `moderator`, `decided_at`
 * and `declared_interest` are a moderator's, and a STOP has none of them — a
 * stop is the author's own act through the panel, so a stop entry that arrived
 * carrying a moderator handle would put one into a terminal record under an
 * act no moderator made. That is the same failure n4 names for `A_*`, one
 * record shape over.
 */
export const SUBMISSION_ALLOWLIST = Object.freeze({
  stop: Object.freeze([
    "submission_id", "repo", "tag", "trigger", "service_repository_id",
    "stop_status", "fingerprints", "code",
  ]),
  reject: Object.freeze([
    "submission_id", "repo", "tag", "trigger", "service_repository_id",
    "stop_status", "fingerprints", "code",
    "category", "moderator", "decided_at", "declared_interest",
  ]),
});

/** The one submission code that is a moderator's decision rather than a stop. */
export const REJECT_CODE = "M_REJECT";

/** The author-action codes. Neither carries a moderator (BOT-80; n4). */
export const AUTHOR_CODES = Object.freeze(["A_REMOVAL_REQUEST", "A_YANK"]);

/**
 * Every code this file has an answer for, and what that answer is.
 *
 * A code outside this table THROWS rather than refusing `kind_refused`. The
 * distinction is the one the header draws: `kind_refused` says "the registry
 * read this decision and will not compile it", which is a final result a
 * moderator can act on; a code nobody taught this file is a registry that does
 * not know what it was asked, and settling that as a refusal is how a takedown
 * disappears quietly.
 */
export const KNOWN_CODES = Object.freeze({
  M_YANK: "yank",
  M_DELIST: "delist",
  M_DEPRECATE: "advisory",
  M_REVOKE: "advisory",
  M_APPEAL: "appeal",
  M_RELIST: "reversal",
  M_UNREVOKE: "reversal",
  // MOD-9 named it a reversal (contract 2.5.0). Since 6.6.0 no reversal is
  // held: its artefacts are composed in the run that compiles it
  // (`composeIdentityReset`), after MOD-10's refusal.
  M_IDENTITY_RESET: "reversal",
  M_BINDING_REVOKE: "nothing",
  // Contract 3.0.0 (MOD-56): the one decision that adds trust. Compiled by
  // `compileReview`; never held, never counted, never reversed.
  M_REVIEW: "review",
  // Contract 6.7.0: the category of an applied entry, corrected by a new,
  // appended entry. Never held, never counted; it withdraws nothing.
  M_CORRECT_CATEGORY: "correct",
  A_YANK: "yank",
  A_REMOVAL_REQUEST: "delist",
});

/**
 * §7.2's left column, keyed by code: which moderation-log action each becomes.
 * Exported for `bot/tests/moderation.test.mjs`, which holds the log's `ACTIONS`
 * to exactly these values, and these to the `log \`<action>\`` words the token
 * file publishes in §7.2's artefact cells (ops couplings 154, the registry half).
 *
 * `M_BINDING_REVOKE` is absent because it produces no log entry at all — §7.2's
 * "Git artefact" cell for it is "none" — so there is no action to check its
 * category against, and `CATEGORIES` has no row that would be the right one.
 * `M_APPEAL` maps to `appeal`, whose allowed-category list is deliberately
 * EMPTY: §7.2 gives one category per `M_*` decision except that one.
 */
export const LOG_ACTION = Object.freeze({
  M_YANK: "yank",
  A_YANK: "yank",
  M_DELIST: "delist",
  A_REMOVAL_REQUEST: "delist",
  M_DEPRECATE: "deprecate",
  M_REVOKE: "revoke",
  M_RELIST: "relist",
  M_UNREVOKE: "unrevoke",
  M_IDENTITY_RESET: "reset",
  M_REVIEW: "review",
  M_APPEAL: "appeal",
  M_CORRECT_CATEGORY: "correct",
});

/** B.4's review mark (contract 3.0.0): the value `M_REVIEW` writes, and the member it writes it to. */
export const REVIEW_MEMBER = "review";
export const REVIEWED = "reviewed";

/** §7.2's one category for `M_REVIEW`, which it carries and which no takedown may. */
export const REVIEW_CATEGORY = "review_passed";

/** The refusal `M_IDENTITY_RESET` exists to lift (ID-41 row 1; TRUST-23). */
export const RECYCLED_CODE = "B_REPOSITORY_RECYCLED";

// ── reading the tree ────────────────────────────────────────────────────────

const readJson = (file) => {
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return undefined; // present and unreadable: told apart from absent below
  }
};

const pluginDir = (root, id) => path.join(root, "plugins", id);

/**
 * One listing, as this compiler needs it. `null` when there is no directory,
 * which is TRUST-26's `target_not_in_registry`.
 */
function readListing(root, id) {
  const dir = pluginDir(root, id);
  if (!fs.existsSync(dir)) return null;

  const plugin = readJson(path.join(dir, "plugin.json"));
  if (plugin === undefined || plugin === null) {
    throw new Error(
      `plugins/${id}/plugin.json is missing or unreadable, so this run cannot say what the listing is. That is ` +
      "not a refusal: a decision refused here is settled for ever (BOT-81), and a tree this run could not read " +
      "is a fact about the run",
    );
  }
  const identity = readJson(path.join(dir, "identity.json"));
  if (identity === undefined) {
    throw new Error(`plugins/${id}/identity.json is present and unreadable, so "is this listing bound" has no answer`);
  }

  const versionsDir = path.join(dir, "versions");
  const versions = [];
  if (fs.existsSync(versionsDir)) {
    for (const name of fs.readdirSync(versionsDir).sort()) {
      if (!name.endsWith(".json")) continue;
      const version = name.slice(0, -".json".length);
      const doc = readJson(path.join(versionsDir, name));
      if (doc === undefined) throw new Error(`plugins/${id}/versions/${name} is unreadable`);
      versions.push({ version, doc });
    }
  }
  versions.sort((a, b) => compareSemver(a.version, b.version));

  return {
    id,
    plugin,
    identity,
    versions,
    listed: plugin.unlisted !== true,
    bound: identity !== null,
  };
}

/** Every `release.repo` in the listing's version records, and every historic `source.repo`. */
function historicRepos(root, listing) {
  const repos = new Set();
  const add = (v) => { if (typeof v === "string" && v.includes("/")) repos.add(v); };

  add(listing.plugin?.source?.repo);
  for (const { doc } of listing.versions) add(doc?.release?.repo);

  // MOD-19: "every distinct `source.repo` in the HISTORY of
  // `plugins/<id>/plugin.json`". The identity record holds only the last name,
  // and a pin keeps the install-time one — so a rename that this tree no longer
  // shows is still the name an installed copy was published under.
  const file = `plugins/${listing.id}/plugin.json`;
  const shas = git(["log", "--format=%H", "--", file], { cwd: root, allowFailure: true })
    .split("\n").map((s) => s.trim()).filter(Boolean);
  for (const sha of shas) {
    const blob = git(["show", `${sha}:${file}`], { cwd: root, allowFailure: true });
    if (!blob) continue;
    try { add(JSON.parse(blob)?.source?.repo); } catch { /* an unparsable ancestor names no repo */ }
  }
  return [...repos].sort();
}

/**
 * MOD-13's next advisory id: one more than the highest ever ADDED.
 *
 * `--diff-filter=A` and not the tree, and the canary is the reason: add
 * `ASTRA-2026-0001`, delete it, and a tree reading hands the next advisory the
 * same id. Two advisories with one id is a signed document in which the second
 * silently replaces the first in every reader that keys on it.
 *
 * The serial does not reset with the year. "One more than the highest ever
 * added" is what the plan says and what the canary asserts, and a per-year
 * reset would make `ASTRA-2027-0001` a second use of a number this registry has
 * already published under a different year — legible to a person, and not to a
 * reader that parses the four digits.
 */
export function nextAdvisoryId({ root = REPO_ROOT, year, taken = null } = {}) {
  const out = git(
    ["log", "--diff-filter=A", "--name-only", "--format=", "--", `${REVOCATIONS_DIR}/`],
    { cwd: root, allowFailure: true },
  );
  let highest = 0;
  for (const line of out.split("\n")) {
    // `ADVISORY_FILE` is built from `REVOCATIONS_DIR`, the constant this log's
    // pathspec is built from, so the two cannot name different directories
    // (gap 72); its group 1 is the id, whose serial is everything after the
    // second hyphen — four digits or more, which is what this writes.
    const m = ADVISORY_FILE.exec(line.trim());
    if (!m) continue;
    const serial = Number(m[1].slice(m[1].lastIndexOf("-") + 1));
    if (Number.isSafeInteger(serial) && serial > highest) highest = serial;
  }
  // The ids this RUN has already given out and not yet committed (M-T3.4's
  // batch). Git cannot see them, so without this the second advisory of a
  // batch took the first one's id and its file overwrote the first: the first
  // plugin's revocation was logged as done and never published.
  for (const id of taken ?? []) {
    const serial = Number(String(id).slice(String(id).lastIndexOf("-") + 1));
    if (Number.isSafeInteger(serial) && serial > highest) highest = serial;
  }
  const next = highest + 1;
  return `ASTRA-${year}-${String(next).padStart(4, "0")}`;
}

/**
 * SCOPE-7's fixed registry reason for an `A_*` code, out of the token file.
 *
 * `null` when the file carries `fixed_reasons: null`, which is where `main`
 * stood until contract 2.3.0 published the two strings (ops.15); §1.3 row 8.5
 * makes minice-be's half due at R4a "before the first author yank". On `main`
 * today a null means a token file that lost them.
 *
 * The caller must not turn that null into `reason_refused`. See
 * `compileDecision`: an unpublished string is a registry that does not yet know
 * what an author yank says, and settling every author yank as refused until
 * ops.15 lands would be indistinguishable, from the panel, from the service
 * having sent something wrong.
 */
export function fixedReason(code, { root = REPO_ROOT } = {}) {
  const file = path.join(root, TOKEN_FILE);
  const doc = readJson(file);
  if (doc === null) throw new Error(`${TOKEN_FILE} is not on this tree, and SCOPE-7 requires it on \`main\` before R2`);
  if (doc === undefined) throw new Error(`${TOKEN_FILE} is unreadable`);
  const fixed = doc.fixed_reasons;
  if (fixed === null || fixed === undefined) return null;
  const value = fixed[code];
  return typeof value === "string" && value.length ? value : null;
}

/** The token file's own statement of MOD-13's base, for the canary to compare. */
export function tokenAdvisoryBase({ root = REPO_ROOT } = {}) {
  const doc = readJson(path.join(root, TOKEN_FILE));
  if (!doc) return null;
  const entry = (doc.entries ?? []).find((e) => e?.id === "page:MOD-13-advisory-base");
  return typeof entry?.url === "string" ? entry.url : null;
}

// ── composing ───────────────────────────────────────────────────────────────

/**
 * §0.7's RFC 3339 UTC with whole seconds, from a `decided_at` that may carry a
 * fraction.
 *
 * TRUNCATED, never rounded. A record's PATH is derived from its `decided_at`
 * (`log/decisions/<YYYY>/<MM>/`), so a `…T23:59:59.7Z` rounded forward on the
 * last second of December files the record under the next year, where the
 * year's walk does not look for it and BOT-36's dedupe does not find it.
 */
export function wholeSeconds(at) {
  const text = String(at ?? "");
  // The grammar and the real-instant test are §0.7's, from tools/lib/time.mjs:
  // until contract 0.34.0 this admitted second 60, hour 24 and `2026-02-30`,
  // and filed the record under whatever month the string's digits said.
  if (!isTimeWithFraction(text)) throw new Error(`\`decided_at\` ${JSON.stringify(at)} is not §0.7's RFC 3339 UTC`);
  return `${text.slice(0, 19)}Z`;
}

/**
 * One object, copied member by member out of a named list.
 *
 * A COPY and not a filtered view, and the difference is the whole mechanism:
 * a `delete` over the service's own object leaves the caller holding that
 * object, and the next composer that takes it whole undoes the work. Nothing
 * downstream of this ever sees the wire object again.
 */
function copyThrough(source, members) {
  const out = {};
  for (const member of members) {
    if (Object.hasOwn(source ?? {}, member) && source[member] !== undefined) out[member] = source[member];
  }
  return out;
}

/** The entry, copied through BOT-80's allowlist for its kind. */
export function allowlisted(entry) {
  const code = entry?.code;
  const members = AUTHOR_CODES.includes(code) ? ENTRY_ALLOWLIST.author : ENTRY_ALLOWLIST.moderator;
  return copyThrough(entry, members);
}

/**
 * A `submissions[]` entry, copied through BOT-80's allowlist for a stop or an
 * `M_REJECT` (BOT-30).
 *
 * The discriminant is `code === "M_REJECT"` and not "does it carry a
 * moderator", which is the reading that would make the entry choose its own
 * allowlist: an entry arriving with a moderator handle would be read as a
 * rejection, widen its own list, and commit the handle. The code names the
 * kind; the kind names the members.
 */
export function allowlistedSubmission(entry) {
  const members = entry?.code === REJECT_CODE ? SUBMISSION_ALLOWLIST.reject : SUBMISSION_ALLOWLIST.stop;
  return copyThrough(entry, members);
}

/**
 * The name a new log entry takes, with MOD-47's `-<n>` for a second the same
 * day (M-T1.6).
 *
 * Counted over the entries already on the tree rather than over a number the
 * caller passes, because the caller would have to read the same directory to
 * produce one and two readings of a directory a moment apart is how two entries
 * claim `-2`.
 */
function logEntryFile(root, doc, takenFiles = null) {
  const { entries, files } = loadEntries({ root });
  // The suffixes actually TAKEN, read off the names, rather than a count of
  // matching entries. They are the same number while the directory is
  // contiguous and they are not the same fact: a hand-deleted `-2` leaves a
  // `-3` behind, and a count would hand the next entry `-2` and overwrite
  // nothing while two files claim one place in the log's ordering.
  const taken = new Set();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.date !== doc.date || e.plugin !== doc.plugin || e.action !== doc.action) continue;
    const n = suffixOf(files[i], e);
    if (n !== null) taken.add(n);
  }
  // And the names this run has already given out (M-T3.4's batch), which the
  // directory does not hold yet.
  let n = 1;
  while (taken.has(n) || takenFiles?.has(`${MODERATION_DIR}/${fileNameFor(doc, n)}`)) n += 1;
  return `${MODERATION_DIR}/${fileNameFor(doc, n)}`;
}

/** A composed log entry, refused here if the directory would refuse it. */
function logEntry(root, doc, batch = null) {
  const problems = checkEntry(doc, "<compiled>", { cutoverAt: cutoverAt(root) });
  if (problems.length) {
    throw new Error(
      `refusing to compile a moderation log entry the log would refuse: ${problems.join("; ")}. MOD-3 commits the ` +
      "artefact and its log entry together, so an entry that cannot be written is an artefact that must not be",
    );
  }
  return { file: logEntryFile(root, doc, batch?.logFiles), doc };
}

/** `plugins/<id>/versions/<v>.json` gains `"yanked": true`. */
const yankEdit = (id, version) => ({
  op: "set", file: `plugins/${id}/versions/${version}.json`, member: "yanked", value: true,
});

/** `plugins/<id>/versions/<v>.json`'s `review` becomes `"reviewed"` (MOD-56). */
const reviewEdit = (id, version) => ({
  op: "set", file: `plugins/${id}/versions/${version}.json`, member: REVIEW_MEMBER, value: REVIEWED,
});

/** `plugins/<id>/plugin.json` gains `"unlisted": true`. */
const unlistEdit = (id) => ({
  op: "set", file: `plugins/${id}/plugin.json`, member: "unlisted", value: true,
});

/**
 * MOD-4's advisory entries, derived from git and from nothing else.
 *
 * `digest`: `artifacts.<platform>.sha256`, `artifacts` being an OBJECT keyed by
 * platform (m11 corrected the plan's `artifacts[].sha256`), so a version built
 * for two platforms yields two digests. A version record with no `sha256` at
 * all yields none, which is why there is always a non-digest entry beside them.
 *
 * The non-digest entry, and the one reading this file has to choose:
 *
 *   * no versions named → `id`, the whole listing.
 *   * the named versions are exactly a contiguous run of this listing's version
 *     records with a record above them → one `version_range` `[introduced,
 *     fixed)`, which expresses that set and no more.
 *   * otherwise → one `id_version` per named version.
 *
 * The rule the fallback exists for is *never withdraw a version the decision
 * did not name*. A `version_range` with an open `fixed` covers everything above
 * `introduced`, including versions published after the advisory was signed, and
 * a moderator who named three versions did not ask for that. So the range is
 * used only when it is exact, and the exact-but-verbose form is used otherwise.
 * The plan says "an `id_version` or `version_range` entry" and does not say
 * which when; this is the reading, written down so the next reader meets it.
 */
function advisoryEntries(listing, versions) {
  const entries = [];
  const named = versions ?? [];

  for (const version of named) {
    const record = listing.versions.find((v) => v.version === version);
    for (const artifact of Object.values(record?.doc?.artifacts ?? {})) {
      if (typeof artifact?.sha256 === "string" && /^[0-9a-f]{64}$/.test(artifact.sha256)) {
        entries.push({ kind: "digest", value: artifact.sha256 });
      }
    }
  }

  if (named.length === 0) {
    entries.push({ kind: "id", value: listing.id });
    return entries;
  }

  const all = listing.versions.map((v) => v.version);
  const sorted = [...named].sort(compareSemver);
  const first = all.indexOf(sorted[0]);
  const contiguous = first >= 0
    && sorted.every((v, i) => all[first + i] === v)
    && all.length > first + sorted.length;

  if (contiguous) {
    entries.push({
      kind: "version_range",
      value: listing.id,
      versions: { introduced: sorted[0], fixed: all[first + sorted.length] },
    });
  } else {
    for (const version of sorted) entries.push({ kind: "id_version", value: `${listing.id}@${version}` });
  }
  return entries;
}

/** MOD-19's `github:` identity entries, for an account-level decision only. */
function identityEntries(root, listing) {
  return historicRepos(root, listing).map((repo) => ({
    kind: IDENTITY_KIND,
    value: `${IDENTITY_PREFIX}${repo}`,
  }));
}

// ── the compile ─────────────────────────────────────────────────────────────

const refuse = (d, code, why) => ({
  outcome: "refused",
  code: d.code,
  service_decision_id: d.service_decision_id,
  refusal: code,
  why,
  edits: [], log: [], advisories: [], records: [], alerts: [],
});

const held = (d, held_for, why) => ({
  outcome: "held",
  code: d.code,
  service_decision_id: d.service_decision_id,
  held_for,
  why,
  decision: d,
  edits: [], log: [], advisories: [], records: [],
  // MOD-8: every hold entered is alerted before the push.
  alerts: [{ kind: "hold", held_for, service_decision_id: d.service_decision_id, why }],
});

/**
 * What one moderation run has already compiled and not yet committed (M-T3.4).
 *
 * A run compiles a whole list answer and commits it once (BOT-73), so every
 * decision after the first compiles against a tree that does not yet show the
 * ones before it. Git can answer "what is the next advisory id", "is this
 * listing listed" and "is this log name taken" only for what is committed, and
 * three defects followed from asking it anyway: two advisories took one id and
 * the second file overwrote the first; two log entries for one plugin, date and
 * action took one name; and a second delist of a plugin compiled again, onto
 * the same edit. `compileAll` in `bot/moderation-run.mjs` keeps one of these
 * per run and records each compiled result into it.
 */
export function newBatch() {
  return {
    advisoryIds: new Set(), logFiles: new Set(), unlisted: new Set(), yanked: new Set(), reviewed: new Set(),
    // A released relist's listing and a released unrevoke's advisory (M-T3.3):
    // a second release of either in the same run would undo nothing twice.
    relisted: new Set(), unrevoked: new Set(),
    // The `service_decision_id` of every decision this run compiled: an appeal of one of them in the
    // same run names a decision the tree does not show yet (`refuseUnknownAppealTarget`).
    decided: new Set(),
  };
}

/** Record one compiled result into the run's batch. */
export function recordInBatch(batch, result) {
  if (!batch || result?.outcome !== "compiled") return;
  if (typeof result.service_decision_id === "string") batch.decided.add(result.service_decision_id);
  for (const a of result.advisories ?? []) if (a?.id) batch.advisoryIds.add(a.id);
  for (const l of result.log ?? []) if (l?.file) batch.logFiles.add(l.file);
  for (const e of result.edits ?? []) {
    if (e?.op !== "set") continue;
    const plugin = /^plugins\/([^/]+)\/plugin\.json$/.exec(String(e.file));
    const version = /^plugins\/([^/]+)\/versions\/([^/]+)\.json$/.exec(String(e.file));
    if (e.member === "unlisted" && e.value === true && plugin) batch.unlisted.add(plugin[1]);
    if (e.member === "yanked" && e.value === true && version) batch.yanked.add(`${version[1]}@${version[2]}`);
    // A mark this run already set: a second review of the version in the same
    // batch would write the same edit and a second log entry for one mark.
    if (e.member === REVIEW_MEMBER && e.value === REVIEWED && version) batch.reviewed.add(`${version[1]}@${version[2]}`);
  }
  for (const e of result.edits ?? []) {
    const plugin = /^plugins\/([^/]+)\/plugin\.json$/.exec(String(e?.file));
    if (e?.op === "unset" && e.member === "unlisted" && plugin) batch.relisted.add(plugin[1]);
    const advisory = new RegExp(`^${REVOCATIONS_DIR}/([^/]+)\\.json$`).exec(String(e?.file));
    if (e?.op === "delete" && advisory) batch.unrevoked.add(advisory[1]);
  }
}

/**
 * The hold kinds a release may name (M-T3.3): every kind but `unbound_yank`,
 * which nothing releases. `bound` on a MOD-52 confirmation or when TRUST-26's
 * window admits it; `unbound_removal` on a confirmation; and the two kinds the
 * rule before contract 6.6.0 wrote, `reversal` and `disable_confirmation`,
 * when a run meets one left on the tree (`bot/lib/holds.mjs`'s header).
 */
export const RELEASABLE_KINDS = Object.freeze(["unbound_removal", "reversal", "disable_confirmation", "bound"]);

/**
 * Compile one service decision.
 *
 * @param {object} entry   one BOT-80 service-decision entry, already checked
 *                         against M-T3.4's schema.
 * @param {object} ctx
 * @param {string}  ctx.root        the `main` tree to read.
 * @param {boolean} ctx.overBound   TRUST-26's count is at or above the bound
 *                                  (M-T3.2 counts; this file only believes it).
 * @param {object}  [ctx.batch]     what this run already compiled and has not committed
 *                                  (`newBatch`); absent, the decision is compiled alone.
 * @returns {{outcome: "compiled"|"refused"|"held", ...}}
 */
export function compileDecision(entry, { root = REPO_ROOT, overBound = false, batch = null, release = null } = {}) {
  const d = allowlisted(entry);
  const code = d.code;
  if (release !== null && !RELEASABLE_KINDS.includes(release)) {
    throw new Error(
      `a release of a \`${release}\` hold was asked for, and MOD-9 releases ${RELEASABLE_KINDS.join(", ")} only: ` +
      "an unbound A_YANK is never applied (FLOW-79)",
    );
  }

  // ── the three things that are a fault of the run, not of the decision ────
  if (typeof code !== "string" || !Object.hasOwn(KNOWN_CODES, code)) {
    throw new Error(
      `\`${code}\` is not a service-decision code this compiler has an answer for ` +
      `(${Object.keys(KNOWN_CODES).join(", ")}). Settling it as \`kind_refused\` would take it off BOT-80's list ` +
      "with a final result, and a moderator re-deciding would be refused again",
    );
  }
  if (typeof d.plugin_id !== "string" || !ID_RE.test(d.plugin_id)) {
    throw new Error(`\`plugin_id\` ${JSON.stringify(d.plugin_id)} is not a plugin id`);
  }
  const decidedAt = wholeSeconds(d.decided_at);
  const date = decidedAt.slice(0, 10);

  // ── kind_refused: what BOT-80's payload must carry, by code ──────────────
  if (AUTHOR_CODES.includes(code)) {
    for (const member of ["moderator", "declared_interest"]) {
      if (Object.hasOwn(entry ?? {}, member)) {
        return refuse(d, "kind_refused",
          `an \`${code}\` entry carries no \`${member}\`: no moderator decided an author action, and DEC-14 and ` +
          "MOD-41 forbid an author-typed reason reaching git (BOT-80; n4)");
      }
    }
  }
  if (code === "M_DEPRECATE" || code === "M_REVOKE") {
    if (!SEVERITIES.includes(d.severity)) {
      return refuse(d, "kind_refused",
        `an ${code} carries \`severity\` (${SEVERITIES.join(", ")}) and this one carries ` +
        `${JSON.stringify(d.severity)}; git holds no source for it, so an advisory cannot be derived (MOD-4; MOD-10)`);
    }
  }
  if (code === VOIDING_CODE) {
    // §7.2 allows `identity_reset` with IDENTITY_RESET and nothing else, and
    // the category is not optional here as it is for a code the generic check
    // below skips when absent: DEC-7's voiding record carries it, and a reset
    // compiled without one would be a record the schema refuses at release.
    if (d.category !== VOIDING_CATEGORY) {
      return refuse(d, "kind_refused",
        `an M_IDENTITY_RESET carries category \`${VOIDING_CATEGORY}\` and no other (§7.2), and this one carries ` +
        `${JSON.stringify(d.category)}`);
    }
    // DEC-7's voiding record names the moderator who reset the id; BOT-80
    // carries the handle for an `M_*` code. One arriving without it is a
    // decision whose record cannot be written, and it is refused here rather
    // than failing at the composer with a record the schema refuses.
    if (typeof d.moderator !== "string" || d.moderator === "") {
      return refuse(d, "kind_refused",
        "an M_IDENTITY_RESET carries its `moderator` (BOT-80), which DEC-7's voiding record names, and this one " +
        "carries none");
    }
  }
  if (code === "M_REVIEW" && d.category !== REVIEW_CATEGORY) {
    // Required, as the reset's is, and for the same reason: the generic check
    // below skips an absent category, and the log refuses a `review` entry
    // without one — which would THROW at compile and take the batch with it.
    return refuse(d, "kind_refused",
      `an M_REVIEW carries category \`${REVIEW_CATEGORY}\` and no other (§7.2; MOD-56), and this one carries ` +
      `${JSON.stringify(d.category)}`);
  }
  if (code === "M_REVOKE" && !["block_install", "disable"].includes(d.action)) {
    return refuse(d, "kind_refused",
      `an M_REVOKE carries \`action\` (block_install, disable) and this one carries ${JSON.stringify(d.action)} ` +
      "(MOD-10); tools/lib/revocations.mjs requires it and git holds no source for it");
  }

  // §7.2's category table, refused here rather than at the log. It is the same
  // rule `checkEntry` enforces, and the difference is what a moderator is told:
  // this returns `kind_refused`, which M-T3.4's `list` job already maps a bad
  // category to and which BOT-81 posts back as a final result they can act on.
  // Letting it reach `logEntry` instead would throw and fail the whole run for
  // one decision's category, taking every other decision in the batch with it.
  const logAction = LOG_ACTION[code];
  if (logAction && d.category !== undefined) {
    const allowed = CATEGORIES[logAction] ?? [];
    if (!allowed.includes(d.category)) {
      return refuse(d, "kind_refused",
        `category ${JSON.stringify(d.category)} is not one §7.2 allows with ${code}` +
        (allowed.length ? `: ${allowed.join(", ")}` : ", which carries none"));
    }
  }

  // ── reason_refused ───────────────────────────────────────────────────────
  //
  // Two rules, and the `A_*` one is a VALUE comparison. SCOPE-8 and SCOPE-9
  // compare member names and vocabularies, so without this the token file's
  // copy of the string and the one a log entry carries could diverge invisibly
  // (attack M-7). MOD-41's pattern set governs the moderator's own reason.
  let reason = d.reason;
  if (AUTHOR_CODES.includes(code)) {
    const fixed = fixedReason(code, { root });
    if (fixed === null) {
      throw new Error(
        `${TOKEN_FILE} carries no fixed reason for \`${code}\`: \`fixed_reasons\` is null, and the file's own ` +
        "`pending` record says the two strings land with contract version ops.15 (§1.3 row 8.5 makes minice-be's " +
        "half due at R4a, before the first author yank). Refusing the decision would settle every author action " +
        "as `reason_refused` until then, which reads from the panel exactly like a service that sent something " +
        "wrong; substituting a string of our own is the invention SCOPE-7 exists to prevent",
      );
    }
    if (reason !== fixed) {
      return refuse(d, "reason_refused",
        `an \`${code}\` entry's reason is the one fixed registry string SCOPE-7's file lists for that code, and ` +
        `this entry carries ${JSON.stringify(reason)}. An author never types it and a moderator never sees it ` +
        "(BOT-80; DEC-14; MOD-41)");
    }
  } else if (code !== "M_BINDING_REVOKE") {
    const problems = reasonProblems(reason);
    if (problems.length) {
      return refuse(d, "reason_refused", problems.map((p) => p.why).join("; "));
    }
  }

  // ── M_APPEAL is about a DECISION, not about a listing ────────────────────
  //
  // Checked before `target_not_in_registry`, and the case is not an edge. An
  // appeal of an `M_REJECT` is an appeal of a REFUSAL: the submission never
  // became a listing, so `plugins/<id>/` does not exist and cannot, and
  // refusing it here would mean an appeal of a rejection could never be logged
  // at all — while MOD-33 requires the log entry for every decided appeal and
  // FLOW-18 turns a reversed one into the estate's only Recheck. Nothing in
  // this branch reads the tree for the listing, so there is nothing to derive.
  if (code === "M_APPEAL") return compileAppeal(root, d, { decidedAt, date, reason, batch });
  // 6.7.0: a correction is about an applied ENTRY, found by its id in the log.
  if (code === "M_CORRECT_CATEGORY") return compileCorrection(root, d, { decidedAt, date, reason, batch });

  // ── target_not_in_registry ───────────────────────────────────────────────
  const listing = readListing(root, d.plugin_id);
  if (listing === null) {
    return refuse(d, "target_not_in_registry",
      `\`${d.plugin_id}\` has no \`plugins/\` directory on \`main\` (TRUST-26). The bot compiles a decision only ` +
      "into artefacts derived from git, and there is nothing here to derive one from");
  }

  // ── M_BINDING_REVOKE compiles to nothing (§7.2) ──────────────────────────
  if (code === "M_BINDING_REVOKE") {
    return {
      outcome: "compiled", code, service_decision_id: d.service_decision_id,
      edits: [], log: [], advisories: [], records: [],
      alerts: [],
      note: "§7.2: none; the next release gets `B_BINDING_UNUSABLE`. The revocation itself is the service's record.",
    };
  }

  // ── the three relist refusals, before any hold ───────────────────────────
  if (code === "M_RELIST") {
    const covered = advisoryCovering(root, listing);
    if (covered) {
      return refuse(d, "relist_under_advisory",
        `${listing.id}'s latest listed version is covered by ${covered} (MOD-10). Relisting under a signed ` +
        "advisory would put a plugin back in the catalogue that installed copies are already refusing");
    }
    // MIG-25's exception holds only while the listing is still contained: since 2026-11-16 (M-T6.3 step 2)
    // astra-chess is released from MINICE-AI, and an UNBOUND astra-chess (say after an identity reset) is
    // refused `relist_unbound` like any other listing, rather than falling through to nothing.
    if (!listing.bound && !(listing.id === MIG25_UNBOUND_EXCEPTION && containedRepo(listing))) {
      return refuse(d, "relist_unbound",
        `${listing.id} has no identity record on \`main\`, so it has no bound release, and a release cannot lift ` +
        "`unlisted` by itself (MIG-27)");
    }
    const contained = containedRepo(listing);
    if (contained) {
      return refuse(d, "relist_contained",
        `${listing.id} is published from ${contained}, whose owner login was freed by the rename to MINICE-AI ` +
        "and is claimable by anybody (MIG-30). Neither a moderator nor the bot may relist such a plugin");
    }
  }

  // ── MOD-10's reset refusal ───────────────────────────────────────────────
  //
  // "reset the identity of a `plugin_id` for which `main` holds no decision
  // record whose `reasons` carry `B_REPOSITORY_RECYCLED` and that is newer
  // than the id's newest voiding record" — refused `target_changed`. MOD-9
  // since contract 6.6.0: checked when the reset is compiled, and a reset
  // whose condition fails is refused, never held. The same question is asked
  // of a leftover reset's release, against the tree the release writes.
  if (code === VOIDING_CODE) {
    const target = resetTarget(root, listing.id);
    if (!target.recycled) {
      return refuse(d, "target_changed",
        `\`main\` holds no decision record for ${listing.id} whose reasons carry ${RECYCLED_CODE}` +
        (target.voidedAt ? ` newer than its newest voiding record (${target.voidedAt})` : "") +
        ", so there is no permanent refusal for this reset to lift (MOD-10; ID-41)");
    }
  }

  // ── MOD-9's holds, after the refusals and before any artefact ────────────
  //
  // `release` is the kind being released (M-T3.3) — on an operator's MOD-52
  // confirmation, on TRUST-26's window admitting a `bound` hold, or for a
  // leftover from before contract 6.6.0: the hold it names, and no other, is
  // passed. Every refusal above was asked again first, because the hold waited
  // and the tree may have moved; and a decision the tree would now hold for a
  // DIFFERENT, stricter reason — a listing that lost its identity record under
  // an `A_REMOVAL_REQUEST` released as a bound takedown — is held for that
  // reason, which the caller refuses to release rather than applying it on an
  // answer to another.
  const kind = holdKindFor(d, { overBound, listingBound: listing.bound });
  if (kind && kind !== release) {
    return held(d, kind, holdWhy(kind, d, listing));
  }

  // ── what is left compiles ────────────────────────────────────────────────
  switch (KNOWN_CODES[code]) {
    case "yank": return compileYank(root, d, listing, { decidedAt, date, reason, batch });
    case "delist": return compileDelist(root, d, listing, { decidedAt, date, reason, batch });
    case "advisory": return compileAdvisory(root, d, listing, { decidedAt, date, reason, batch });
    case "review": return compileReview(root, d, listing, { decidedAt, date, reason, batch });
    case "reversal":
      // MOD-9 since contract 6.6.0: a reversal applies in the run that
      // compiles it, like any other decision. The moderator's step-up in the
      // console is its confirmation.
      if (code === "M_RELIST") return compileRelist(root, d, listing, { decidedAt, date, reason, batch });
      if (code === "M_UNREVOKE") return compileUnrevoke(root, d, listing, { decidedAt, date, reason, batch });
      return composeIdentityReset(root, d, listing, { decidedAt, date, batch });
    default:
      // Said out loud rather than fallen through: a code in KNOWN_CODES with a
      // compile kind this switch does not name would otherwise return nothing,
      // and the run would settle a decision it never compiled.
      throw new Error(
        `\`${code}\` reached the compile as \`${KNOWN_CODES[code]}\`, which this switch has no branch for`,
      );
  }
}

/** Which advisory, if any, covers the listing's latest non-yanked version. */
function advisoryCovering(root, listing) {
  const live = listing.versions.filter((v) => v.doc?.yanked !== true);
  if (live.length === 0) return null;
  const latest = live[live.length - 1];

  const { advisories } = loadAdvisories({ root });
  const digests = new Set(
    Object.values(latest.doc?.artifacts ?? {})
      .map((a) => (typeof a?.sha256 === "string" ? a.sha256.toLowerCase() : null))
      .filter(Boolean),
  );

  for (const advisory of advisories) {
    for (const e of advisory.entries) {
      const value = String(e?.value ?? "");
      if (e.kind === "id" && value === listing.id) return advisory.id;
      if (e.kind === "id_version" && value === `${listing.id}@${latest.version}`) return advisory.id;
      if (e.kind === "digest" && digests.has(value.toLowerCase())) return advisory.id;
      if (e.kind === "version_range" && value === listing.id) {
        const introduced = e.versions?.introduced;
        const fixed = e.versions?.fixed;
        const above = !introduced || compareSemver(latest.version, introduced) >= 0;
        const below = !fixed || compareSemver(latest.version, fixed) < 0;
        if (above && below) return advisory.id;
      }
      if (e.kind === IDENTITY_KIND && value.startsWith(IDENTITY_PREFIX)) {
        const slug = value.slice(IDENTITY_PREFIX.length).toLowerCase();
        if (String(listing.plugin?.source?.repo ?? "").toLowerCase() === slug) return advisory.id;
      }
    }
  }
  return null;
}

/** MIG-30's containment: the listing's own source, or any non-yanked release repo. */
function containedRepo(listing) {
  const owner = (repo) => String(repo ?? "").split("/")[0].toLowerCase();
  const source = listing.plugin?.source?.repo;
  if (CONTAINED_OWNERS.includes(owner(source))) return source;
  for (const { doc } of listing.versions) {
    if (doc?.yanked === true) continue;
    if (CONTAINED_OWNERS.includes(owner(doc?.release?.repo))) return doc.release.repo;
  }
  return null;
}

/**
 * MOD-10's question for a reset: does `main` hold a `B_REPOSITORY_RECYCLED`
 * record for this id newer than the id's newest voiding record?
 *
 * Read from the decision log on the tree (`log/decisions/**`), by `plugin_id`,
 * and compared by `decided_at` — §0.7's whole-second UTC strings, which order
 * as text. "Newer than" is strict: a refusal recorded in the same second as a
 * voiding record is one the reset already answered.
 *
 * A record the loader could not read, or filed under a name its directory
 * refuses, THROWS rather than counting as absent. "No such refusal" settles the
 * reset as `target_changed`, which is final (BOT-81), and a tree this run
 * could not read is a fact about the run, not about the id.
 *
 * @returns {{recycled: object|null, voidedAt: string|null}} the newest
 *   qualifying refusal record, and the newest voiding record's time.
 */
export function resetTarget(root, pluginId) {
  const { decisions, errors } = loadRecords(root);
  if (errors.length) {
    throw new Error(
      `the decision log cannot be read in full (${errors.map((e) => `${e.file}: ${e.message}`).join("; ")}), so ` +
      "MOD-10's question for a reset — is there a newer `B_REPOSITORY_RECYCLED` record — has no answer, and " +
      "`target_changed` would settle the reset for good on a tree this run could not read",
    );
  }
  const mine = decisions.map((r) => r.doc).filter((doc) => doc && doc.plugin_id === pluginId);
  const voidedAt = mine.filter(isVoidingRecord).map((r) => String(r.decided_at ?? "")).filter(Boolean).sort().at(-1) ?? null;
  const recycled = mine
    .filter((r) => Array.isArray(r.reasons) && r.reasons.includes(RECYCLED_CODE))
    .filter((r) => typeof r.decided_at === "string" && (voidedAt === null || r.decided_at > voidedAt))
    .sort((a, b) => a.decided_at.localeCompare(b.decided_at));
  return { recycled: recycled.at(-1) ?? null, voidedAt };
}

/**
 * `M_IDENTITY_RESET` (MOD-9; §7.2; ID-40; DEC-7; MOD-47): what the one commit
 * carrying `Service-Decision:` writes for a reset.
 *
 * Since contract 6.6.0 that is the run that compiles it: no reversal is held,
 * so `compileDecision` reaches this after MOD-10's refusal and every other
 * question it asks. Until then the reset waited 24 hours and a confirmation,
 * and this was its release.
 *
 * What it writes, in both of B-T4.2's cases:
 *
 *   - DEC-7's voiding record, which ends every earlier baseline of the id
 *     (MIG-20; `bot/lib/identity.mjs`'s `effectiveBaseline`), keyed by BOT-35's
 *     `service-decision:<id>:<plugin_id>::identity_reset`;
 *   - the log entry `reset`, category `identity_reset` (MOD-47; §7.2);
 *   - for a listing WITH an identity record, also its deletion — ID-40's one
 *     commit that changes an identity record without publishing. Without the
 *     voiding record beside it, the deletion alone clears nothing: the later
 *     publication records still carry the old ids, and TRUST-23 refuses
 *     `B_REPOSITORY_RECYCLED` again (B-T4.2's "why the record is needed").
 *
 * The reset binds nothing and publishes nothing, so no version record, queue
 * entry or `plugin.json` is touched. The listing reads `frozen` after it
 * (ID-25: a listing that ever had an identity record is never `grandfathered`
 * again), which `bot/lib/listing-state.mjs` reads from `identity.json`'s history.
 */
function composeIdentityReset(root, d, listing, { decidedAt, date, batch = null }) {
  const log = logEntry(root, {
    date,
    action: "reset",
    plugin: listing.id,
    reason: d.reason,
    category: VOIDING_CATEGORY,
    service_decision_id: d.service_decision_id,
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
  }, batch);

  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: listing.bound ? [{ op: "delete", file: `plugins/${listing.id}/identity.json` }] : [],
    log: [log],
    advisories: [],
    records: [composeVoidingRecord({
      service_decision_id: d.service_decision_id,
      plugin_id: listing.id,
      decided_at: decidedAt,
      moderator: d.moderator,
      ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
    })],
    alerts: [],
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/**
 * Compile an `M_IDENTITY_RESET`, and nothing else: `compileDecision` with the
 * code asserted. A leftover `reversal` hold's release (`release`) and a fresh
 * reset reach the same composer, and every refusal — MOD-10's above all — is
 * asked against the tree being written, because a leftover waited and another
 * reset may have voided the id since.
 *
 * @param {object} entry  the decision (a hold entry's `decision`, or BOT-80's).
 * @returns {{outcome: "compiled"|"refused"|"held", ...}}
 */
export function compileIdentityReset(entry, { root = REPO_ROOT, batch = null, release = null } = {}) {
  if (entry?.code !== VOIDING_CODE) {
    throw new Error(`compileIdentityReset composes an ${VOIDING_CODE} and was handed ${JSON.stringify(entry?.code)}`);
  }
  return compileDecision(entry, { root, overBound: false, batch, release });
}

function holdWhy(kind, d, listing) {
  switch (kind) {
    case "unbound_yank":
      return `${listing.id} has no identity record on \`main\`. FLOW-79 forbids an unbound listing a yank outright ` +
        "— its author asks a moderator (`M_YANK`, category `author_request`) — so one reaching the bot means the " +
        "service erred, and no confirmation makes it right (M-T3.3)";
    case "unbound_removal":
      return `${listing.id} has no bound account, so FLOW-28 sends its removal request to a moderator after ` +
        "TRUST-27's period rather than to the catalogue (MOD-9)";
    case "bound":
      return "TRUST-26's count is at or above the takedown bound, so this takedown waits: it applies by itself in the " +
        "first run whose trailing 24 hours admit it, oldest held first, or at once on an operator's MOD-52 " +
        "confirmation (MOD-9; OPEN-OWNER-45)";
    default:
      return kind;
  }
}

/** `M_YANK` and a bound `A_YANK` (§7.2; FLOW-79). */
function compileYank(root, d, listing, { decidedAt, date, reason, batch = null }) {
  const author = d.code === "A_YANK";
  const named = Array.isArray(d.versions) ? d.versions : [];
  if (named.length === 0) {
    return refuse(d, "target_changed",
      "a yank names at least one version, and this decision names none. BOT-34's CI count compares records " +
      "against the versions a commit yanks, and zero of zero passes");
  }

  const movable = [];
  const stuck = [];
  for (const version of named) {
    const record = listing.versions.find((v) => v.version === version);
    // An earlier decision in this run that delisted the listing, or yanked
    // the version, moved the target as surely as a commit would have.
    const gone = batch?.unlisted.has(listing.id) || batch?.yanked.has(`${listing.id}@${version}`);
    if (!record || record.doc?.yanked === true || !listing.listed || gone) stuck.push(version);
    else movable.push(version);
  }

  // The asymmetry the header explains: FLOW-79 makes the service pre-filter an
  // `A_YANK`, so one arriving stuck is a tree that moved; nothing pre-filters a
  // moderator's yank, so it takes what it can.
  if (author ? stuck.length > 0 : movable.length === 0) {
    return refuse(d, "target_changed",
      `${stuck.join(", ")} of ${listing.id} ${stuck.length === 1 ? "is" : "are"} not listed, or already yanked, on ` +
      "this tree. FLOW-79 makes that the service's own `plugin_not_listed` refusal at the served `Source-Commit`, " +
      "so a decision reaching the bot with one means the target moved between the service's read and this run");
  }

  const entry = {
    date,
    action: "yank",
    plugin: listing.id,
    versions: movable,
    reason,
    category: d.category ?? (author ? "author_request" : undefined),
    service_decision_id: d.service_decision_id,
    ...(isSafetyTakedown(d) ? { basis: "safety" } : {}),
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
  };
  if (entry.category === undefined) delete entry.category;

  const records = author
    ? composeAuthorActions({
      service_decision_id: d.service_decision_id,
      plugin_id: listing.id,
      versions: movable,
      repo: listing.identity.repo,
      repository_id: listing.identity.repository_id,
      repository_owner_id: listing.identity.repository_owner_id,
      decided_at: decidedAt,
    })
    : [];

  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: movable.map((v) => yankEdit(listing.id, v)),
    log: [logEntry(root, entry, batch)],
    advisories: [],
    records,
    alerts: [],
    // BOT-37: detector B row 2 matches an author-action record — which carries
    // no `submission_id` — by its commit's `Service-Decision:` trailer, so a
    // yank committed without one reads to the service as a record with no
    // service outcome.
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/**
 * `M_REVIEW` (§7.2; MOD-56; contract 3.0.0): each named version that can move
 * takes `review: "reviewed"`, and one log entry `review` names the ones that did.
 *
 * "Can move" is MOD-56's three conditions and nothing else. The listing record
 * is not `unlisted` — read off `plugin.json`, so a `grandfathered` or `frozen`
 * listing's versions are reviewable, as MOD-56 says in as many words; B.3's
 * state `listed` would exclude every legacy plugin. The version record exists
 * and is not yanked. Its mark is not already `reviewed` — a record with no
 * mark (published before 3.0.0) or with a value this registry does not write
 * is not reviewed, so it moves. And what this run's earlier decisions already
 * delisted, yanked or reviewed has moved as surely as a commit would have.
 *
 * A version named twice moves once: two identical edits would be harmless on
 * the tree and a lie in the log entry, which would name one version twice.
 *
 * **A version whose record declares Low tools moves only when the review names
 * them.** Astra (#377) runs a tool its release declares `"low"` in
 * `[tools.danger]` WITHOUT asking once the release is `reviewed`, so a review
 * that never saw the list would unlock `wipe = "low"` unseen. The record keeps
 * the list (`low_tools`, written by ingest), and a version carrying it moves
 * only when the decision's `low_tools` is that set, in any order; otherwise it
 * stays `unreviewed` — Astra then asks before every tool, which is safe — and
 * is stuck like a yanked one, with a sentence naming the version and its tools.
 * A record with `low_tools: []` (probed, none declared) moves exactly as
 * before, whatever the decision carries. So does a record with NO member
 * (published before ingest read `[tools.danger]`; records are immutable and
 * never re-probed): it stays reviewable as it always was, and the label adds
 * no Low-tool trust, because Astra honours a declared Low tool only when the
 * signed index entry carries `low_tools` and lists it — an absent member
 * grants nothing, so its `reviewed` still means "asks before every tool".
 * The log entry records, per moved version, the tools it was reviewed with.
 */
function compileReview(root, d, listing, { decidedAt, date, reason, batch = null }) {
  const named = [...new Set(Array.isArray(d.versions) ? d.versions : [])];
  if (named.length === 0) {
    return refuse(d, "target_changed",
      "a review names at least one version, and this decision names none. MOD-56's log entry names the versions " +
      "a review moved, and detector A's row 11 reads a mark by that list, so an entry naming none is a review " +
      "nobody can check");
  }

  // schema/moderation-work-v{1,2}.json declares `low_tools` only as a list of
  // strings; its finer shape is checked here, so a malformed list is refused
  // `target_changed`, as a malformed `versions` is: it names what the review
  // covers.
  if (d.low_tools !== undefined && !wellFormedLowTools(d.low_tools)) {
    return refuse(d, "target_changed",
      "low_tools, when present, must be a list of at most 64 distinct tool names, each 1 to 128 characters; this " +
      "one is not, so it cannot say which Low tools this review covered");
  }
  const reviewedWith = lowToolSet(d.low_tools);
  const movable = [];
  const stuck = [];
  const unnamed = [];
  const lowTools = {};
  for (const version of named) {
    const record = listing.versions.find((v) => v.version === version);
    const key = `${listing.id}@${version}`;
    const gone = batch?.unlisted.has(listing.id) || batch?.yanked.has(key) || batch?.reviewed.has(key);
    if (!record || !listing.listed || record.doc?.yanked === true || record.doc?.[REVIEW_MEMBER] === REVIEWED || gone) {
      stuck.push(version);
      continue;
    }
    // Absent (never probed) and `[]` (probed, none) both read as no Low tool
    // here: neither lets Astra skip a question (see the docblock above).
    const declared = lowToolSet(record.doc?.low_tools);
    if (declared.length > 0) {
      if (declared.join("\u0000") !== reviewedWith.join("\u0000")) {
        unnamed.push(
          `${version} declares Low tools [${declared.join(", ")}]; the review ` +
          (reviewedWith.length ? `named [${reviewedWith.join(", ")}]` : "did not name them"),
        );
        continue;
      }
      lowTools[version] = declared;
    }
    movable.push(version);
  }

  if (movable.length === 0) {
    const parts = [];
    if (stuck.length) {
      parts.push(`${stuck.join(", ")} of ${listing.id} ${stuck.length === 1 ? "is" : "are"} not on this tree, yanked, ` +
        "already reviewed, or of a listing whose record is `unlisted`");
    }
    if (unnamed.length) {
      parts.push(`of ${listing.id}, ${unnamed.join("; ")}. Astra runs a reviewed release's Low tools without asking, ` +
        "so a review moves such a version only when its decision's `low_tools` names exactly that set");
    }
    return refuse(d, "target_changed",
      `${parts.join("; and ")}, so this review can move no version (MOD-56). The service refuses the same at the ` +
      "served catalogue's `Index-Source-Commit` (MOD-10), so one reaching the bot means the tree moved between " +
      "the service's read and this run" + (unnamed.length ? ", or the service did not send the version's Low tools" : ""));
  }

  const entry = {
    date,
    action: "review",
    plugin: listing.id,
    versions: movable,
    reason,
    category: REVIEW_CATEGORY,
    service_decision_id: d.service_decision_id,
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
    // Per moved version, the Low tools it was reviewed with; absent when no
    // moved version declares any, so every other review entry is unchanged.
    ...(Object.keys(lowTools).length ? { low_tools: lowTools } : {}),
  };

  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: movable.map((v) => reviewEdit(listing.id, v)),
    log: [logEntry(root, entry, batch)],
    // Nothing is withdrawn, no decision record is owed (DEC-7 records
    // publications, refusals and withdrawals, and a mark is none of them), and
    // MOD-8's alerts are for holds and advisories. MOD-56: no `notice.moderated`
    // either, which is the service's to send and which it reads from the code.
    advisories: [],
    records: [],
    alerts: [],
    // The trailer is half of what detector A's row 11 reads a mark by; the log
    // entry naming the version is the other half.
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/**
 * A `low_tools` list as a set: sorted, unique, strings only. A member that is
 * not an array is the empty set — `wellFormedLowTools` refused a malformed
 * decision's before it reached here, and the record's is held by
 * tools/validate.mjs.
 */
function wellFormedLowTools(value) {
  return Array.isArray(value) && value.length <= 64 && new Set(value).size === value.length
    && value.every((t) => typeof t === "string" && t.length >= 1 && t.length <= 128);
}

function lowToolSet(value) {
  return Array.isArray(value) ? [...new Set(value.filter((t) => typeof t === "string"))].sort() : [];
}

/** `M_DELIST` and a bound `A_REMOVAL_REQUEST` (§7.2; FLOW-28). */
function compileDelist(root, d, listing, { decidedAt, date, reason, batch = null }) {
  if (!listing.listed) {
    return refuse(d, "target_changed",
      `${listing.id} is already unlisted on this tree, so there is nothing left for this decision to take away`);
  }
  if (batch?.unlisted.has(listing.id)) {
    return refuse(d, "target_changed",
      `${listing.id} is delisted by an earlier decision in this same run, so there is nothing left for this one ` +
      "to take away; compiling it again would write the same listing edit and overwrite that decision's log entry");
  }
  const author = d.code === "A_REMOVAL_REQUEST";
  const entry = {
    date,
    action: "delist",
    plugin: listing.id,
    reason,
    category: d.category ?? (author ? "author_request" : undefined),
    service_decision_id: d.service_decision_id,
    ...(isSafetyTakedown(d) ? { basis: "safety" } : {}),
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
  };
  if (entry.category === undefined) delete entry.category;

  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: [unlistEdit(listing.id)],
    log: [logEntry(root, entry, batch)],
    advisories: [],
    records: [],
    alerts: [],
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/**
 * BOT-112 (contract 6.31.0): what a `put_back` may reverse. Only a takedown that
 * could have been one: a `delist` (for `M_RELIST`) or a `revoke` (for
 * `M_UNREVOKE`) on `main` for this very plugin whose category NOW (MOD-57) is
 * `legal` or `account_sanction`. Anything else, or no `reverses`, is
 * `target_changed`. The bot is told nothing else about a put-back: no
 * counter-notice, no date, and it decides nothing by the clock.
 *
 * @returns {object|null} the refusal, or null when the category is not `put_back`
 *   or what it reverses qualifies.
 */
const PUT_BACK_REVERSES = { M_RELIST: "delist", M_UNREVOKE: "revoke" };
const PUT_BACK_REVERSIBLE = Object.freeze(["legal", "account_sanction"]);
function refusePutBackTarget(root, d, listing) {
  if (d.category !== "put_back") return null;
  const wanted = PUT_BACK_REVERSES[d.code];
  const { entries } = loadEntries({ root });
  const target = typeof d.reverses === "string" && d.reverses !== ""
    ? entries.find((e) => e.service_decision_id === d.reverses && e.action === wanted)
    : undefined;
  if (!target || target.plugin !== listing.id) {
    return refuse(d, "target_changed",
      `a put_back reverses a ${wanted} of ${listing.id} on this tree, and ${JSON.stringify(d.reverses ?? null)} is ` +
      "not one (BOT-112), so there is nothing here a put-back can be said to give back");
  }
  const current = effectiveCategories(entries).get(target.service_decision_id)?.category ?? target.category;
  if (!PUT_BACK_REVERSIBLE.includes(current)) {
    return refuse(d, "target_changed",
      `the ${wanted} it reverses is now published under ${JSON.stringify(current)}, and a put_back reverses only ` +
      `${PUT_BACK_REVERSIBLE.join(" or ")} takedowns (BOT-112)`);
  }
  return null;
}

/**
 * An `M_RELIST` (§7.2; MOD-9; MOD-47): `unlisted` removed from the listing and
 * the log entry `relist`, naming the decision it `reverses`.
 *
 * Composed in the run that compiles it since contract 6.6.0, after the three
 * relist refusals in `compileDecision` (and, for a leftover hold's release,
 * against the tree that release writes). What is left to ask is whether there
 * is anything to give back: a listing already listed on this tree (relisted by
 * a MOD-52 revert first, say) is `target_changed`, because writing the edit
 * again would log a relist that changed nothing.
 */
function compileRelist(root, d, listing, { decidedAt, date, reason, batch = null }) {
  const notPutBack = refusePutBackTarget(root, d, listing);
  if (notPutBack) return notPutBack;
  if (listing.listed) {
    return refuse(d, "target_changed",
      `${listing.id} is already listed on this tree, so there is nothing for this relist to give back`);
  }
  if (batch?.unlisted.has(listing.id) || batch?.relisted.has(listing.id)) {
    return refuse(d, "target_changed",
      `${listing.id} is ${batch.unlisted.has(listing.id) ? "delisted" : "relisted"} by another decision in this same ` +
      "run, so this relist would undo or repeat it rather than the decision it names");
  }
  const entry = {
    date,
    action: "relist",
    plugin: listing.id,
    reason,
    ...(d.category !== undefined ? { category: d.category } : {}),
    ...(d.reverses !== undefined ? { reverses: d.reverses } : {}),
    service_decision_id: d.service_decision_id,
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
  };
  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: [{ op: "unset", file: `plugins/${listing.id}/plugin.json`, member: "unlisted" }],
    log: [logEntry(root, entry, batch)],
    advisories: [],
    records: [],
    alerts: [],
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/**
 * An `M_UNREVOKE` (§7.2; MOD-9; MOD-47): the advisory the reversed
 * decision published is deleted, and the log entry `unrevoke` names it and the
 * decision it `reverses`.
 *
 * The advisory is found from git and from nothing else: the moderation log
 * entry on this tree whose `service_decision_id` is the one `reverses` names,
 * a `revoke` or a `deprecate` of THIS listing, names it. BOT-80 carries no
 * advisory id for an unrevoke, and taking one from the payload would let the
 * service name any advisory on the list. Each way there is nothing to lift is
 * `target_changed`: no such entry, an entry for another listing, an advisory
 * already gone, or one an earlier unrevoke already lifted.
 */
function compileUnrevoke(root, d, listing, { decidedAt, date, reason, batch = null }) {
  const notPutBack = refusePutBackTarget(root, d, listing);
  if (notPutBack) return notPutBack;
  if (typeof d.reverses !== "string" || d.reverses === "") {
    return refuse(d, "target_changed",
      "an M_UNREVOKE names the revoke or deprecate it reverses (`reverses`), and this one names none, so there is " +
      "no advisory on this tree it can be said to lift");
  }
  const { entries } = loadEntries({ root });
  const reversed = entries.filter((e) => e.service_decision_id === d.reverses && (e.action === "revoke" || e.action === "deprecate"));
  if (reversed.length !== 1) {
    return refuse(d, "target_changed",
      reversed.length === 0
        ? `no revoke or deprecate in the moderation log on this tree carries service_decision_id ${d.reverses}, so ` +
          "there is no advisory this unrevoke can lift"
        : `${reversed.length} log entries carry service_decision_id ${d.reverses}; lifting one of them is a guess`);
  }
  const target = reversed[0];
  if (target.plugin !== listing.id) {
    return refuse(d, "target_changed",
      `the decision ${d.reverses} published ${target.advisory} for ${target.plugin}, not for ${listing.id}`);
  }
  const advisory = target.advisory;
  if (entries.some((e) => e.action === "unrevoke" && (e.reverses === d.reverses || e.advisory === advisory))
      || batch?.unrevoked.has(advisory)) {
    return refuse(d, "target_changed", `${advisory} is already lifted by an unrevoke, so there is nothing left to lift`);
  }
  const file = `${REVOCATIONS_DIR}/${advisory}.json`;
  if (!fs.existsSync(path.join(root, ...file.split("/")))) {
    return refuse(d, "target_changed", `${file} is not on this tree, so the advisory is already gone`);
  }
  const entry = {
    date,
    action: "unrevoke",
    plugin: listing.id,
    reason,
    advisory,
    ...(d.category !== undefined ? { category: d.category } : {}),
    reverses: d.reverses,
    service_decision_id: d.service_decision_id,
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
  };
  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: [{ op: "delete", file }],
    log: [logEntry(root, entry, batch)],
    advisories: [],
    records: [],
    // MOD-8 alerts on an advisory entered; lifting one reaches every installed
    // copy too, so it is said before the push as well.
    alerts: [{ kind: "unrevoke", advisory, service_decision_id: d.service_decision_id }],
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/** `M_DEPRECATE` and `M_REVOKE` (§7.2; MOD-4; MOD-13; MOD-19). */
function compileAdvisory(root, d, listing, { decidedAt, date, reason, batch = null }) {
  // §7.2: a deprecate IS an advisory with action `warn`. The payload carries an
  // `action` only for `M_REVOKE` (MOD-10), so taking one from a deprecate would
  // be taking a field the contract says is not there.
  const action = d.code === "M_DEPRECATE" ? "warn" : d.action;
  if (!ADVISORY_ACTIONS.includes(action)) {
    return refuse(d, "kind_refused", `action ${JSON.stringify(action)} is not one a withdrawal list may carry`);
  }

  const id = nextAdvisoryId({ root, year: date.slice(0, 4), taken: batch?.advisoryIds });
  const entries = advisoryEntries(listing, Array.isArray(d.versions) ? d.versions : []);

  if (ACCOUNT_LEVEL_CATEGORIES.includes(d.category)) {
    entries.push(...identityEntries(root, listing));
  }

  const advisory = {
    id,
    published: date,
    severity: d.severity,
    action,
    reason,
    advisory_url: `${ADVISORY_URL_BASE}${id}`,
    entries,
  };
  const problems = checkAdvisory(advisory, `${REVOCATIONS_DIR}/${id}.json`);
  if (problems.length) {
    throw new Error(
      `refusing to compile an advisory the withdrawal list would refuse: ${problems.join("; ")}. MOD-3 will not ` +
      "push when the backing check fails, so this is the same refusal one step earlier and with the reason intact",
    );
  }

  const entry = {
    date,
    action: d.code === "M_DEPRECATE" ? "deprecate" : "revoke",
    plugin: listing.id,
    ...(Array.isArray(d.versions) && d.versions.length ? { versions: d.versions } : {}),
    reason,
    advisory: id,
    ...(d.category !== undefined ? { category: d.category } : {}),
    service_decision_id: d.service_decision_id,
    ...(isSafetyTakedown(d) ? { basis: "safety" } : {}),
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
  };

  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: [{ op: "add", file: `${REVOCATIONS_DIR}/${id}.json`, doc: advisory }],
    log: [logEntry(root, entry, batch)],
    advisories: [advisory],
    records: [],
    // MOD-8: every advisory is alerted before the push, `warn` included. A
    // signed `warn` reaches every installed copy.
    alerts: [{ kind: "advisory", advisory: id, action, severity: d.severity }],
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/**
 * What an `M_APPEAL` may be OF: a decision this registry has made. The service
 * sends `appeal_of` and the compile used to copy it into the public, append-only
 * log unchecked, so an appeal could be logged against an id nothing here ever
 * decided — and a `reversed` one opens FLOW-18's Recheck for it. `reverses`
 * (`refusePutBackTarget`, `compileUnrevoke`) and `corrects` have always been
 * looked up on the tree; this is the same question for the third member that
 * names a decision.
 *
 * Which tree to ask follows the id's shape, and the two shapes do not overlap:
 * a service decision id (§0.7's UUID, the withdrawal an appeal goes to the
 * moderators about) is a `service_decision_id` in the moderation log, or the
 * `Service-Decision:` trailer of a commit in this tree's history; and a bot
 * decision id (32 hex, an `M_REJECT`'s refusal, which FLOW-18 turns into a
 * Recheck) is the `decision_id` of a record in `log/decisions/`. A decision
 * compiled earlier in this run is not on the tree yet and counts
 * (`batch.decided`): a run commits a whole list at once (BOT-73).
 *
 * **Why the trailer, and not only the log.** An `M_BINDING_REVOKE` writes no
 * artefact (§7.2: "none"), so no log entry names it, and an author whose
 * binding a moderator revoked, or whose account was suspended through one
 * (MOD-17), may appeal it: MOD-31 lets an account appeal "a moderation action"
 * by its `service_decision_id`. What such a decision DOES leave is the
 * `Service-Decision:` trailer that `composeCommit` writes for every decision
 * the run's one commit carries, BOT-81's "the commit that applies it" — when
 * the run has anything else to write. Alone it writes no commit at all
 * (`paths.txt` empty, `main_commit` empty), and there is nothing on any tree
 * for an appeal to find; that is the commit job's gap and not this check's.
 * The trailer is an anchor that never admits an id nobody decided: only the
 * registry's own commits carry one, naming only ids PRIV-2 lets a trailer
 * name, and a person's account id is neither. A trailer is read as a trailer
 * (git's, from the commit's last paragraph), not as text a body quotes.
 *
 * Not an id at all is `kind_refused`, as an M_CORRECT_CATEGORY with no
 * `corrects` is. An id this tree does not show is `target_changed`, as
 * everywhere else a decision names something that is not there — final, so
 * what is not readable is not an answer: when the log, the decision records
 * or the history (a shallow checkout) cannot be read in full and the id is not
 * in what was read, this THROWS, as `resetTarget` does, instead of settling an
 * appeal on a tree this run could not see.
 *
 * @returns {object|null} the refusal, or null when `appeal_of` names a decision
 */
function refuseUnknownAppealTarget(root, d, batch) {
  const target = d.appeal_of;
  const service = typeof target === "string" && SERVICE_DECISION_ID_RE.test(target);
  const record = typeof target === "string" && DECISION_RECORD_ID_RE.test(target);
  if (!service && !record) {
    return refuse(d, "kind_refused",
      `an M_APPEAL names the decision it is of, as \`appeal_of\`: a service_decision_id or a decision_id (§0.7). ` +
      `${JSON.stringify(target ?? null)} is neither, so there is no decision here it can be said to appeal`);
  }
  if (batch?.decided?.has(target)) return null;
  let unread;
  if (service) {
    const { entries, errors } = loadEntries({ root });
    if (entries.some((e) => e.service_decision_id === target)) return null;
    if (landedUnderTrailer(root, target)) return null;
    unread = [...errors];
    if (isShallowCheckout(root)) unread.push("the checkout is shallow, so the trailers of older commits are not here to read");
  } else {
    const { decisions, errors } = loadRecords(root);
    if (decisions.some((r) => r.doc?.decision_id === target)) return null;
    unread = errors.map((e) => `${e.file}: ${e.message}`);
  }
  if (unread.length) {
    throw new Error(
      `${service ? "the moderation log or its history" : "the decision log"} cannot be read in full (${unread.join("; ")}), so ` +
      `whether ${target} names a decision this registry made has no answer, and \`target_changed\` would settle ` +
      "the appeal for good on a tree this run could not read",
    );
  }
  return refuse(d, "target_changed",
    `${service ? "no entry in the moderation log and no commit under a Service-Decision: trailer" : "no record in the decision log"} ` +
    `on this tree carries ${service ? "service_decision_id" : "decision_id"} ${target}, so there is no decision here this ` +
    "appeal is of (MOD-33)");
}

/**
 * Does a commit in `root`'s history carry exactly `id` as a `Service-Decision:`
 * trailer? The grep only narrows (a fixed string, so an id is never a pattern);
 * each candidate's trailers are then read the way git reads them — the last
 * paragraph — and compared whole, so a commit that merely quotes the line in
 * its body does not count.
 */
function landedUnderTrailer(root, id) {
  const shas = git(["log", "--format=%H", "-F", `--grep=Service-Decision: ${id}`], { cwd: root, allowFailure: true })
    .split("\n").filter(Boolean);
  return shas.some((sha) =>
    git(["log", "-1", "--format=%(trailers:key=Service-Decision,valueonly,separator=%x00)", sha], { cwd: root, allowFailure: true })
      .split("\0").some((v) => v.trim() === id));
}

/** A shallow clone cannot answer "was this ever committed"; a root that is no repository is not shallow, it has no history. */
function isShallowCheckout(root) {
  return git(["rev-parse", "--is-shallow-repository"], { cwd: root, allowFailure: true }).trim() === "true";
}

/**
 * `M_APPEAL` → log `appeal` (MOD-33), and what else follows from the outcome.
 *
 * `appeal` is the one action §7.2 gives no category, and `checkEntry` refuses
 * one — so a compile that copied `category` through would be refused by the log
 * it was written for.
 */
function compileAppeal(root, d, { decidedAt, date, reason, batch = null }) {
  const unknown = refuseUnknownAppealTarget(root, d, batch);
  if (unknown) return unknown;
  const entry = {
    date,
    action: "appeal",
    plugin: d.plugin_id,
    reason,
    appeal_of: d.appeal_of,
    outcome: d.outcome,
    service_decision_id: d.service_decision_id,
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
  };

  const reversed = d.outcome === "reversed";
  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: [],
    log: [logEntry(root, entry, batch)],
    advisories: [],
    records: [],
    alerts: [],
    // FLOW-18's one Recheck, for a reversed `M_REJECT`. The Recheck itself is
    // the service's to open; what this says is that the appeal compiled to it
    // rather than to an artefact, which is MOD-34's "a `reversed` appeal is a
    // NEW artefact and the originals are left alone".
    recheck: reversed ? { plugin_id: d.plugin_id, appeal_of: d.appeal_of } : null,
    record_owed: reversed ? appealRecordOwed(d) : null,
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/**
 * `M_CORRECT_CATEGORY` (contract 6.7.0): a new log entry that moves an
 * applied entry's category, and nothing else. The applied entry is found on
 * the tree by `corrects`, its exact `service_decision_id`; its file is never
 * rewritten (history is append-only), and the category it carries now is
 * derived by `effectiveCategories`. No advisory, listing or withdrawal list
 * changes, so no serial moves and nothing installed is touched. The public
 * category text follows from the log: the transparency log's entry and the
 * advisory page read the effective category.
 */
function compileCorrection(root, d, { decidedAt, date, reason, batch = null }) {
  if (typeof d.corrects !== "string" || !SERVICE_DECISION_ID_RE.test(d.corrects)) {
    return refuse(d, "kind_refused", "an M_CORRECT_CATEGORY names the applied decision it corrects, as `corrects`, and this one names none");
  }
  const { entries } = loadEntries({ root });
  const target = entries.find((e) => e.service_decision_id === d.corrects && CORRECTABLE_ACTIONS.includes(e.action));
  if (!target) {
    return refuse(d, "target_changed",
      `no ${CORRECTABLE_ACTIONS.join(", ")} entry on \`main\` carries service_decision_id ${d.corrects}, so there is no ` +
      "applied category to correct (6.7.0)");
  }
  if (target.plugin !== d.plugin_id) {
    return refuse(d, "target_changed", `${d.corrects} is an entry for ${target.plugin}, not ${d.plugin_id}`);
  }
  // A correction moves WHY a moderator acted, never WHO asked: `author_request`
  // would make the public log say the author asked for a takedown a moderator
  // decided, and an account-level category says something about a person's
  // account that a listing's correction has no business adding (review of
  // #480). Both are refused as a correction's target.
  if (d.category === "author_request" || ACCOUNT_LEVEL_CATEGORIES.includes(d.category)) {
    return refuse(d, "kind_refused",
      `a correction may not move an entry to ${d.category}: it would publish that the author asked, or a statement ` +
      "about an account, for a decision a moderator made about a listing (MOD-57)");
  }
  const allowed = CATEGORIES[target.action] ?? [];
  if (!allowed.includes(d.category)) {
    return refuse(d, "kind_refused",
      `category ${JSON.stringify(d.category)} is not one §7.2 allows with the corrected entry's action, ${target.action}: ${allowed.join(", ")}`);
  }
  const current = effectiveCategories(entries).get(d.corrects)?.category ?? target.category;
  // Nor AWAY from them (re-review of #480): an author's own request, or a
  // decision about an account, is not a moderator's reason to re-word, and
  // re-wording it would erase from the public log that the author asked, or
  // that an account was compromised or sanctioned.
  if (current === "author_request" || ACCOUNT_LEVEL_CATEGORIES.includes(current)) {
    return refuse(d, "kind_refused",
      `${d.corrects} carries ${current}, and a correction may not move an entry away from it: it records that the ` +
      "author asked, or a decision about an account, which a moderator's correction may not re-word (MOD-57)");
  }
  if (current === d.category) {
    return refuse(d, "target_changed", `${d.corrects} already carries category ${d.category}, so there is nothing to correct`);
  }
  const entry = {
    date,
    action: "correct",
    plugin: target.plugin,
    reason,
    category: d.category,
    corrects: d.corrects,
    previous_category: current,
    service_decision_id: d.service_decision_id,
    ...(d.declared_interest !== undefined ? { declared_interest: d.declared_interest } : {}),
  };
  return {
    outcome: "compiled",
    code: d.code,
    service_decision_id: d.service_decision_id,
    edits: [],
    log: [logEntry(root, entry, batch)],
    advisories: [],
    records: [],
    alerts: [],
    trailers: { "Service-Decision": d.service_decision_id, "Decided-At": decidedAt },
  };
}

/**
 * MOD-33's decision record for an appealed refusal, reported as owed rather
 * than composed. The header says why in full; the short version is that BOT-35
 * has four key domains and an appeal has none of them, and the only one it
 * could borrow derives the id the refusal's own record already holds.
 */
function appealRecordOwed(d) {
  return {
    what: "a decision record with `trigger: appeal`, `appeal_of` and `outcome` (MOD-33; DEC-7)",
    blocked_by:
      "BOT-35 gives an appeal record no key domain. `submission:<submission_id>` derives the id the appealed " +
      "refusal's own record already carries, so the write collides with it and BOT-36's dedupe drops it. A fifth " +
      "domain is a contract amendment (registry plan §1.3 row 6), not a choice this file makes",
    appeal_of: d.appeal_of,
    outcome: d.outcome,
  };
}

/** Every §7.2 category the log will accept for an action, for a caller's check. */
export const categoriesFor = (action) => CATEGORIES[action] ?? [];
