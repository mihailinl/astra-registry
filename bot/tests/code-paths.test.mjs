// TRUST-31's hashed code paths, and the one thing a path list cannot say about
// itself: whether the code the workflows actually reach is inside it.
//
// Contract 0.20.0 publishes the set (OPEN-OPS-5, bot half; registry plan
// B-T3.10). From R3 the plugins service diffs the tree at a bot token's
// `job_workflow_sha` against the last acknowledged one, restricted to these
// paths, and drops the bot into shadow on any difference. Two failures follow
// from a set that is wrong, and they point in opposite directions:
//
//   * a path INSIDE the set that the bot writes as it works — a decision
//     record, an advisory, a queue entry — re-shadows the bot for doing its
//     job, and every withdrawal it was carrying stops reaching installed
//     copies until an operator acknowledges a commit nobody meant to make;
//   * a path OUTSIDE the set that a bot run READS — a module, a policy file, a
//     composite action — is a change to what the registry decides that the
//     service cannot see, which is the whole substitution TRUST-31 exists to
//     refuse.
//
// The first is loud. The second is silent, and it is the one this file is
// mostly about: `(b)` walks out from the two workflow files to every module,
// composite action and spawned script a run can reach, and fails on a target
// the set does not name.
//
// **The set's definition is not here.** Since contract 6.48.0 the registry's
// copy of the contract's two fenced blocks is `tools/lib/trust31-lists.json`
// (`set` and `root`), read below and by `tools/lib/trust31-set.mjs`. Until then
// it was `ENTRIES` and `ROOT` in this file, outside the set on purpose; it
// moved because root code reads it, and a test file that root code reads
// would make every new test a root change. The JSON file is a set entry
// (through `tools/lib/`) and a root file, and the authorities stay the
// contract's blocks and the service's compiled copy: a change to the lists is
// a contract version first ("Who changes the lists"), and the token file's two
// digests hold this copy to it.
//
// The set hash this file prints is what a TRUST-42 acknowledgement names
// beside the `job_workflow_sha` (registry plan: ROLL-64, step 2). It is a
// value rather than a description of one, so two people can compare it.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cleanEnv, fixtureEnv } from "../../tools/lib/git-env.mjs";
import { ROLLOUT_MARKER_RE } from "../../tools/priv-scan.mjs";
import {
  BUILTINS, ROOT_BUILTINS, importClosure as walkImports, loadsByReading, localImports,
} from "../../tools/lib/import-closure.mjs";
import { parseLists, sortEntries } from "../../tools/lib/trust31-set.mjs";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const REPO = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..");
const git = (...args) =>
  execFileSync("git", args, { cwd: REPO, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, env: cleanEnv() });

// ── the set, exactly as the contract's TRUST-31 publishes it ────────────────
//
// Why each entry is there is the contract's TRUST-31 list of groups; the one
// exception to keep in mind here is `schema/contract-tokens-v1.json`, which is
// generated FROM the contract and is outside, or every contract version would
// be a shadow transition.

const WORKFLOWS = [
  ".github/workflows/plugins-ingest.yml",
  ".github/workflows/plugins-moderation.yml",
];

// **Literal paths, and nothing else**, to a grammar rather than a blocklist:
// segments of `A-Za-z0-9._-` joined by `/`, at most one trailing `/` marking a
// directory, never absolute and never a `.` or `..` segment. The reason is not
// tidiness, and it is not that globs are ugly.
//
// The service resolves each entry with a literal tree lookup, and compares the
// entry's id at the acknowledged commit with its id at the presented one. An
// entry that resolves to NOTHING at both compares equal, which is right for a
// path that was deleted between the two — and for a path that can never exist
// it makes the entry check nothing, for ever, in the PERMISSIVE direction,
// while the published set reads as though it covered it. `tools/selftest/**`
// was the spelling first published here, and it would have reintroduced
// exactly the hole this file had just found: a selftest edited to exit 0,
// running as the publish path's fifth gate, with the bot staying live.
//
// Two careful rules composed into it. The service's own entry check refuses an
// absolute path, a `..`, an empty entry and whitespace — each correct, and a
// glob passes all four; the `None == None` comparison is correct for a real
// path. Neither rule is wrong. The class was already named in that function's
// own doc comment — "a list entry that silently checks nothing" — and the
// spelling was not.
//
// A directory entry compares that directory's TREE id, which is already a
// recursive hash, so `.github/actions/` covers every file beneath it for ever,
// including files added later. The glob was never buying anything.
//
// Two groups are enumerated file by file, because no directory spells them:
// `bot/` also holds records, fixtures and tests that must stay OUTSIDE, and
// `schema/` holds `contract-tokens-v1.json`, which is generated from the
// contract and would make every contract version a shadow transition. Adding a
// top-level bot entry point, or a schema to that group, is a contract MINOR
// published BEFORE the file lands — which is the right cost, and which the two
// tests below make loud rather than leaving to a reader. **The cost is stated
// without an ordinal on purpose**: this comment used to say "a nineteenth … or a
// twelfth", 0.23.0 published both, and the sentence went on naming the release
// before last as the next one.
/** `tools/lib/trust31-lists.json`, the registry's copy of the contract's two fenced blocks (contract 6.48.0). */
export const LISTS_FILE = "tools/lib/trust31-lists.json";
const LISTS = JSON.parse(fs.readFileSync(path.join(REPO, LISTS_FILE), "utf8"));
export const ENTRIES = LISTS.set;

/** Is this repository-relative path inside TRUST-31's hashed set? */
export function inSet(p) {
  return ENTRIES.some((e) => (e.endsWith("/") ? p.startsWith(e) : p === e));
}

// ── the trust root, exactly as the contract's TRUST-31 fences it ───────────
//
// The part of the set whose change still waits for the owner's own word before
// it goes live. Every other change to the set from a reviewed registry pull
// request is acknowledged by the service itself (6.43.0's automatic
// acknowledgement), announced to him with a «Вернуть» stop. Since 6.48.0 the
// root is being narrowed to keys and signing (the owner, Telegram #58,
// 2026-11-28): the catalogue build and every check on the catalogue and the
// withdrawal list left the job that holds the key (the `prepare` job,
// `tools/signer/prepare.mjs`), so what runs where the key is is
// `tools/signer/run.mjs` and what it loads — signing, canonical bytes, the
// serials, the TRUST-31 verdict read, the key window, git plumbing, trailers
// and the shapes it holds the two documents to — and nothing else.
//
// Exact files, never directories: a directory entry would let a file be added
// beside the signer's code and judged as root or not by where it sits, when
// what decides is whether the signer loads it. The canary below recomputes
// what the four root entry points load, and fails naming any file that is
// loaded and not rooted, so a new import into the signer is red until a
// contract MINOR roots it. Adding an entry needs no one; removing or
// narrowing one merges only on the owner's word ("Who changes the lists"),
// and the canary fails that way too.
//
// The root is the closure of ROOT_ENTRY_POINTS plus ROOT_EXTRAS, each with
// the reason it is root although no entry point needs to import it; the five
// KEY_FILES are extras whether or not the closure also loads them. The canary
// holds that union to ROOT exactly: a file loaded and not rooted, or rooted
// for no stated reason, is red.
export const ROOT = LISTS.root;

/** The workflow whose `publish` job holds the index signing key. */
export const SIGN_WORKFLOW = ".github/workflows/sign.yml";
/** The workflow that shows the owner a new passkey's fingerprint (contract 6.48.0's fingerprint channel). */
export const PINS_WORKFLOW = ".github/workflows/passkey-pins.yml";
/** The verifier of the owner's acts (TRUST-48), split out of `operator-act.mjs` so that its closure is the verifier's alone. */
export const ACT_VERIFIER = "bot/lib/operator-act-verify.mjs";

/**
 * Where root code starts: what the key-holding job runs, the act verifier, and
 * what the fingerprint channel runs. `sign.yml`'s `publish` job and
 * `passkey-pins.yml` are held to running exactly these (the canary below).
 */
export const ROOT_ENTRY_POINTS = Object.freeze([
  "tools/signer/run.mjs",
  ACT_VERIFIER,
  "tools/passkey-pins.mjs",
  "tools/lib/passkey-pins-send.mjs",
]);

/**
 * Root files no entry point imports, each for a stated reason. A data file
 * names the module that reads it by literal path (`reader`), and the canary
 * holds that module in the closure and naming it.
 */
export const ROOT_EXTRAS = Object.freeze({
  [SIGN_WORKFLOW]: { why: "decides which job gets the key and what it runs" },
  [PINS_WORKFLOW]: { why: "the fingerprint channel's workflow, which runs main's copy on pull_request_target" },
  "tools/sign-trust.mjs": { why: "writes and signs trust.json in the operator's root ceremony" },
  "tools/lib/trust31-set.mjs": { why: "the reader of the two lists" },
  [LISTS_FILE]: { why: "the registry's copy of the two lists", reader: "tools/lib/trust31-set.mjs" },
  [ACT_VERIFIER]: { why: "the verifier of the owner's acts (TRUST-48), a key file and an entry point" },
  "bot/lib/roots.mjs": { why: "the compiled root public keys every trust.json is verified against, a key file" },
  "bot/lib/operator-passkeys.json": { why: "TRUST-48's pin", reader: ACT_VERIFIER },
  "policy/index-key-retirements.json": { why: "decides whether a dropped index key was retired or compromised", reader: "tools/signer/key-window.mjs" },
});

/**
 * The key files: root whatever the closure says, so a declared extra even when
 * an entry point loads it (the contract review's item (i)). Moving an import
 * must never be what decides whether the compiled roots, the owner's pin, the
 * act verifier, the retirement record or the trust ceremony are root.
 */
export const KEY_FILES = Object.freeze([
  "bot/lib/operator-act-verify.mjs",
  "bot/lib/operator-passkeys.json",
  "bot/lib/roots.mjs",
  "policy/index-key-retirements.json",
  "tools/sign-trust.mjs",
]);

/** Root files that may be absent from the tree, with the module that names the path and why it is absent. */
const ROOT_NOT_ON_TREE = new Map([
  ["policy/index-key-retirements.json", {
    by: "tools/signer/key-window.mjs",
    why: "the operator writes it at the first planned index-key retirement (SERVE-30); without it every dropped key reads as a compromise, so its absence can block a catalogue and never carry one",
  }],
]);

/** SHA-256 of each line followed by a newline, lines sorted by bytes: the form both token digests take. */
export function listDigest(lines) {
  const h = crypto.createHash("sha256");
  for (const l of [...lines].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))) h.update(`${l}\n`);
  return h.digest("hex");
}

const tracked = () => git("ls-tree", "-r", "--name-only", "HEAD").split("\n").filter(Boolean);

// **A grammar, not a blocklist**, and the reason is the second instance in one
// night of the shape this file already records.
//
// The first version of this test refused `*`, `?` and `[`, an absolute path, a
// `..` and whitespace — and said it closed the class. It closed six spellings.
// A control character passes all six and makes the service's loader refuse the
// WHOLE list; so would a spelling nobody has thought of. That is the same
// error as the one that put `tools/selftest/**` into the set — *the author saw
// the class and did not see the spelling* — arriving one level up, at the
// check written to hold it. Both times the fix was to stop enumerating what is
// forbidden and state what is allowed.
//
// So: an entry is one or more segments joined by `/`, each segment one or more
// of `A-Za-z0-9._-`, with an optional single trailing `/` marking a directory.
// Never absolute, never a `.` or `..` segment, never an empty one. That is a
// statement about what an entry IS, so the service's validator and this fence
// agree by construction rather than by coincidence.
//
// The character class alone would not do it: `^[A-Za-z0-9._/-]+$` admits
// `/bot/lib/`, which their loader rejects outright as absolute, and `a//b`,
// whose empty segment resolves to nothing. The segment walk below covers both.
export const ENTRY_SEGMENT = /^[A-Za-z0-9._-]+$/;

/** Why this entry is not a well-formed path, or null. */
export function entryProblem(e) {
  if (typeof e !== "string" || e === "") return "empty";
  if (e.startsWith("/")) return "absolute; their loader rejects it and refuses the whole list";
  const segs = e.split("/");
  if (segs[segs.length - 1] === "") segs.pop(); // one trailing `/` marks a directory
  if (!segs.length) return "no segments";
  for (const s of segs) {
    if (s === "") return "carries an empty segment (`//`), which resolves to nothing";
    if (s === "." || s === "..") return `carries a \`${s}\` segment`;
    if (!ENTRY_SEGMENT.test(s)) {
      return `segment ${JSON.stringify(s)} is outside the grammar ${ENTRY_SEGMENT} — a glob character, ` +
        `a space, a backtick or a control character is all the same failure here`;
    }
  }
  return null;
}

test("every entry is a well-formed path, and one bad entry refuses the whole set", () => {
  // The mirror of the service's own `TrackedPaths::new`, which refuses the
  // WHOLE list rather than dropping the offending entry — a set that silently
  // lost a member is narrower than the one an operator acknowledged. This test
  // collects every bad entry and reports them together, for the same reason.
  const bad = [];
  for (const e of ENTRIES) {
    const why = entryProblem(e);
    if (why) bad.push(`${JSON.stringify(e)} — ${why}`);
  }
  assert.deepEqual(bad, [], "TRUST-31's set would be refused whole by a party that compiles it");
  assert.equal(new Set(ENTRIES).size, ENTRIES.length, "a duplicated entry");

  // The grammar is asserted to still refuse the spellings that have actually
  // arrived, so that widening it later is a deliberate act and not a typo in a
  // regex. A glob, a control character, an absolute path, a climb, a space.
  // The control character is written as an escape on purpose: a literal one
  // in a source file is invisible, which is the property that makes this
  // whole class hard to see in the first place.
  for (const e of ["tools/selftest/**", "bot/lib/\u0007x.mjs", "/bot/lib/", "bot/../etc",
                   "bot/ lib/", "bot//lib/", "bot/./lib/", "bot/lib/`x`.mjs"]) {
    assert.ok(entryProblem(e), `${JSON.stringify(e)} must not be a well-formed entry`);
  }
  assert.equal(entryProblem("bot/lib/"), null);
  assert.equal(entryProblem("bot/alert.mjs"), null);
});

// An entry may legitimately name a path that is not on the tree yet, and the
// distinction is the whole of the finding rather than an exception to it.
// `None == None` is SAFE for a path that WILL exist: the commit that creates
// it turns `None` into a tree id, which is a difference, which is a shadow
// transition — the entry starts working at exactly the right moment.
//
// It is unsafe for an entry that can NEVER resolve. A pattern is ONE MEMBER of
// that class and contract 0.20.0 wrote it as though it were the class; 0.21.0
// strikes that. **A misspelling is the same class and is not a pattern.**
// `bot/lib/idenity.mjs` passes every check above — not absolute, no `..`, not
// empty, no whitespace, no glob character — reads as deliberate and correctly
// spelled, and compares equal for ever while `bot/lib/identity.mjs` is covered
// by nothing.
//
// The row below is what makes "not yet" distinguishable from "never", and a
// row with only a task name is not enough: a false excuse is indistinguishable
// from a real pending file and INHERITS the shelter built for a real one. So
// each row carries, beside the owning task, a landing condition observable
// from the tree — the rollout step whose exit marker must not appear before
// the file does. It is the shape the pending records already use in
// `astra-plugins-ops`'s `tools/contract-tokens.mjs` — THE OTHER ESTATE'S
// generator, not a file in this repository — where each names the contract
// version that lands it and a probe that fires when the reason closes.
//
// The estate is spelled because it was not, and the omission is the failure
// this very file exists to catch, one level out. `tools/contract-tokens.mjs`
// reads as a path here and there is no such path here; the nearest thing on
// this tree is `tools/selftest/contract-tokens.mjs`, which is a different
// program doing a different job. A reader looks, does not find it, and
// concludes the comment is stale — when it is exact, about somewhere else.
// A bare path beside no estate name is the same defect as a bare section
// number beside no document name, which cost both estates a day this month.
//
// Three checks hang off it, and they close different halves:
//
//   * the row dies when the file arrives (a real excuse cannot outlive its
//     reason and shelter the next entry that names nothing);
//   * the row dies when its step exits without the file (an excuse with no
//     expiry is permanent shelter);
//   * an unresolved entry that is one or two edits from a path that DOES
//     exist is a FAILURE when nothing claims it is pending, and a WARNING
//     naming both the row and the near path when something does. That is the
//     leg that catches a typo today, without waiting for a marker — and the
//     split is why it needs no exception list, which would be a new shelter.
//
// **It is empty, and it is empty because the one row it ever held did what a
// row is for.** `.github/workflows/plugins-moderation.yml` was excused by
// M-T3.4 until R3; M-T3.4 landed it, and the third assertion below — *the row
// dies when the file arrives* — is what turns leaving the row behind into a
// failure rather than into shelter the next entry inherits. An empty map is
// therefore the correct state and not a deleted check: every assertion in the
// test still runs, the `empty` list above it is what does the work while
// nothing is pending, and the next entry that names a path not yet on the
// tree writes its row here with a task and a step.
const UNRESOLVED_BY = new Map([
  // Contract 6.48.0: in the set (and the root) before it exists, and it may
  // never exist. Its landing condition is not a rollout step but a tree:
  // the operator writes it in the commit whose `registry/v1/trust.json`
  // drops an index key at the end of a planned overlap (SERVE-30; the root
  // ceremony's runbook). So the row expires on that, read from git, and not
  // on a marker: `landed` is true once some commit's trust.json names fewer
  // index keys than its parent's did.
  ["policy/index-key-retirements.json", {
    by: "the operator's first planned index-key retirement (SERVE-30)",
    why: "tools/signer/key-window.mjs reads it at the Source-Commit; absent, every dropped key reads as a compromise, which can block a catalogue and never carry one",
    landed: () => trustDroppedAKey(),
  }],
]);

/** Has any commit's `registry/v1/trust.json` named an index key its parent's did not keep? */
function trustDroppedAKey() {
  const shas = git("log", "--format=%H", "--", "registry/v1/trust.json").split("\n").filter(Boolean).reverse();
  let before = null;
  for (const sha of shas) {
    let keys;
    try {
      const doc = JSON.parse(git("show", `${sha}:registry/v1/trust.json`));
      keys = new Set((doc?.signed?.index_keys ?? []).map((k) => k.key_id));
    } catch { continue; } // a commit that deleted or broke the file drops nothing this probe can name
    if (before && [...before].some((k) => !keys.has(k))) return true;
    before = keys;
  }
  return false;
}

/** Edit distance, with an early exit: anything over `max` is just "far". */
function editDistance(a, b, max) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = [...Array(b.length + 1).keys()];
  for (let i = 1; i <= a.length; i += 1) {
    const cur = [i];
    let best = i;
    for (let j = 1; j <= b.length; j += 1) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (cur[j] < best) best = cur[j];
    }
    if (best > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}

/** Which rollout steps have exited, read off the tree and never declared. */
function exitedSteps(files) {
  const out = new Set();
  for (const f of files) {
    const m = /^log\/rollout\/([A-Za-z0-9]+)-exit\.json$/.exec(f);
    if (m) out.add(m[1]);
  }
  return out;
}

test("every entry resolves, or carries an excuse that expires", () => {
  // THE test that would have caught `tools/selftest/**` before it was
  // published. An entry naming nothing is not an entry that fails; it is an
  // entry that passes for ever, in the permissive direction, and a set full of
  // them looks exactly like a set that covers everything.
  const files = tracked();
  const resolves = (e) => (e.endsWith("/") ? files.some((f) => f.startsWith(e)) : files.includes(e));
  const empty = ENTRIES.filter((e) => !resolves(e) && !UNRESOLVED_BY.has(e));
  assert.deepEqual(
    empty,
    [],
    "an entry of TRUST-31's set resolves to nothing at HEAD and names nobody who will land it, so it " +
      "compares equal at every commit and checks nothing while the set reads as though it covered it",
  );

  const exited = exitedSteps(files);
  for (const [e, row] of UNRESOLVED_BY) {
    assert.ok(ENTRIES.includes(e), `${e} is excused as not-yet-landed and is not in the set at all`);
    assert.ok(row.by && row.why && (row.due || row.landed), `${e}'s excuse is missing a task, a reason, or a due step or a landing probe`);
    assert.ok(
      !resolves(e),
      `${e} is on the tree now (${row.by}: ${row.why}); delete its UNRESOLVED_BY row, or the next entry ` +
        `that names nothing hides behind a row that stopped being true`,
    );
    if (row.landed) {
      assert.ok(!row.landed(), `${e} is excused until ${row.by}, and that has happened without the file appearing; ` +
        "either the record was not written, or this entry is a misspelling wearing a real task's name");
      continue;
    }
    assert.ok(
      !exited.has(row.due),
      `${e} is excused until ${row.due} and log/rollout/${row.due}-exit.json is on the tree, so that step ` +
        `exited without the file appearing. Either ${row.by} did not land what it owed, or this entry is a ` +
        `misspelling wearing a real task's name — which is the case this expiry exists to separate`,
    );
  }

  // What `log/rollout/` may hold, asserted at every state and not only while
  // no step has exited. Two instruments, because an absence is a claim about
  // the tool: `git ls-files` over HEAD, and the working directory.
  //
  // R0 has a marker and no exit file: the plan makes `log/rollout/R0-settings.json`
  // R0's marker (ROLL-7's file), with its note beside it. ROLL-7's dated
  // amendments are `R0-settings-<YYYY-MM-DD>[-<n>].json` (log/** is
  // append-only, so a pin added later — `bot-state`, B-T5.0 — is a new file).
  // From R1's exit on, the rollout markers, in the privacy kind's grammar
  // (contract B.4, 2.11.0; `ROLLOUT_MARKER_RE` in `tools/priv-scan.mjs`), each
  // with its note beside it.
  //
  // **Until 2.11.0's kind this leg ran only while no step had exited**
  // (`if (exited.size === 0)`), so the first marker would have switched it off
  // for good. A second marker spelt wrongly — `R3-exit.json` as `R3-Exit.json`
  // — is then invisible to the expiry above, to the bot's service-path
  // decision and to every other reader that keys on presence at an exact path,
  // and nothing would have said so. It stays on, with the markers named by the
  // same grammar the privacy scan declares them by.
  const R0_RECORDS = new Set(["log/rollout/R0-settings.json", "log/rollout/R0-exit-note.md"]);
  const ROLL7_AMENDMENT = /^log\/rollout\/R0-settings-\d{4}-\d{2}-\d{2}(?:-\d+)?\.json$/;
  const MARKER_NOTE = /^(log\/rollout\/[A-Za-z0-9]+-(?:exit|open))-note\.md$/;
  const known = (f) => R0_RECORDS.has(f) || ROLL7_AMENDMENT.test(f) || ROLLOUT_MARKER_RE.test(f) ||
    (MARKER_NOTE.test(f) && ROLLOUT_MARKER_RE.test(`${MARKER_NOTE.exec(f)[1]}.json`));
  assert.deepEqual(files.filter((f) => f.startsWith("log/rollout/") && !known(f)), [],
    "log/rollout/ holds a file that is not R0's record, a ROLL-7 amendment, a rollout marker or a marker's note");
  const dir = path.join(REPO, "log", "rollout");
  const onDisk = fs.existsSync(dir) ? fs.readdirSync(dir).map((n) => `log/rollout/${n}`) : [];
  assert.deepEqual(onDisk.filter((f) => !known(f)), []);
  for (const step of exited) {
    assert.ok(ROLLOUT_MARKER_RE.test(`log/rollout/${step}-exit.json`),
      `${step} reads as exited, and log/rollout/${step}-exit.json is not a marker the privacy kind declares`);
  }
  console.log(exited.size === 0
    ? `note  no rollout exit marker is on the tree, so ${UNRESOLVED_BY.size} excuse(s) have not expired: ` +
      `${[...UNRESOLVED_BY].map(([e, r]) => `${e} until ${r.due ?? r.by}`).join(", ")}.`
    : `note  exited: ${[...exited].sort().join(", ")}; ${UNRESOLVED_BY.size} excuse(s) held against them.`);
});

// ── the operator-acts files, inside through `bot/lib/` ──────────────────────
//
// Contract 6.8.0 (TRUST-31's schema paragraph) says the operator-acts pull
// request's modules need no entry of their own, because `bot/lib/` is a
// directory entry. That is a claim about where the files ARE: a verifier or an
// apply module that landed at `bot/operator-act.mjs`, or a pin that landed at
// `bot/operator-passkeys.json`, would be outside every entry — so a registry
// writer could change what a passkey act needs, or which keys are the owner's,
// without the bot returning to shadow — and every other leg of this file would
// stay green. So the paths are asserted, each tracked and inside only through
// `bot/lib/`.
const OPERATOR_ACT_FILES = ["bot/lib/operator-act.mjs", "bot/lib/operator-acts.mjs", "bot/lib/operator-passkeys.json"];

test("the passkey verifier, its apply module and its pin are tracked inside the set through `bot/lib/`", () => {
  const files = new Set(tracked());
  for (const f of OPERATOR_ACT_FILES) {
    assert.ok(files.has(f), `${f} is not tracked at HEAD`);
    assert.ok(inSet(f), `${f} is outside TRUST-31's set`);
    assert.ok(!ENTRIES.includes(f) && ENTRIES.includes("bot/lib/"), `${f} is inside by an entry of its own, not \`bot/lib/\``);
  }
});

test("the pin loads by literal path from this checkout, never from a tree under test", async () => {
  // Design §2.2: as the schemas are (TRUST-31's schema paragraph). A pin read
  // through `--registry-dir` would let the tree being judged name the keys it
  // is judged by.
  const { PIN_FILE, loadPin } = await import("../lib/operator-act.mjs");
  assert.equal(PIN_FILE.pathname, path.join(REPO, "bot", "lib", "operator-passkeys.json"));
  assert.deepEqual(loadPin(), JSON.parse(fs.readFileSync(path.join(REPO, "bot", "lib", "operator-passkeys.json"), "utf8")));
  const validate = fs.readFileSync(path.join(REPO, "tools", "validate.mjs"), "utf8");
  assert.match(validate, /checkOperatorPasskeys\(ctx, \{ pinRoot = REPO_ROOT \} = \{\}\)/,
    "tools/validate.mjs reads the pin from somewhere other than REPO_ROOT");
});

test("an unresolved entry with no excuse is not a near-miss of a path that exists", () => {
  // The leg that catches a misspelling TODAY, without waiting for a rollout
  // marker. A pending file is normally nothing like an existing one; a typo is
  // one or two edits from it by construction.
  //
  // **It splits on whether the entry carries a row, and that split is part of
  // its correctness rather than a softening of it.** A legitimately pending
  // file can be one edit from an existing one BY CONSTRUCTION: sibling modules
  // are the normal case, and `bot/lib/decisions.mjs` exists while a pending
  // `bot/lib/decision.mjs` would be one edit away and entirely innocent. If
  // that were a failure, its only remedy would be an exception list — and an
  // exception list is a new shelter, which is the exact thing the expiry above
  // exists to prevent. A guard whose only remedy is an exemption has rebuilt
  // the hole it was closing.
  //
  // So: no row at all is a FAILURE — nothing claims the entry is pending, and
  // that is the `bot/lib/idenity.mjs` case. A valid row is a WARNING that
  // names BOTH the row and the near path, so a reader can see a typo wearing a
  // real task's name. The expiry stays the authority; this is the early
  // signal. No entry ever needs an exception to pass.
  const files = tracked();
  const resolves = (e) => (e.endsWith("/") ? files.some((f) => f.startsWith(e)) : files.includes(e));
  const fail = [];
  const warn = [];
  for (const e of ENTRIES) {
    if (resolves(e)) continue;
    let best = 3;
    const near = [];
    for (const f of files) {
      const d = editDistance(e, f, 2);
      if (d <= 2) {
        near.push(`${f} (${d})`);
        if (d < best) best = d;
      }
    }
    if (!near.length) continue;
    const row = UNRESOLVED_BY.get(e);
    if (row) {
      warn.push(
        `${e} — excused by ${row.by} until ${row.due}, and ${best} edit(s) from ${near.slice(0, 3).join(", ")}. ` +
          `If that row is wrong, this entry checks nothing until ${row.due} exits.`,
      );
    } else {
      fail.push(`${e} — names nothing, is ${best} edit(s) from ${near.slice(0, 3).join(", ")}, and nothing claims it is pending`);
    }
  }
  for (const w of warn) console.log(`warn  ${w}`);
  assert.deepEqual(
    fail,
    [],
    "an entry of TRUST-31's set names nothing, is one or two characters from a path that does exist, and " +
      "carries no row saying it is pending. That is a misspelling: it passes every structural check, reads " +
      "as deliberate, compares equal for ever, and leaves the file it meant to name covered by nothing",
  );
});

test("the two enumerated groups are exactly what is on the tree", () => {
  // `bot/*.mjs` and `schema/*.json` cannot be directory entries, so they are
  // written out. These two assertions are what stops the enumeration drifting
  // from the tree in silence: a new top-level bot entry point or a new record
  // schema goes RED here until a contract MINOR names it, which is the cost
  // the contract states rather than a surprise at a pin move.
  const files = tracked();
  const onTree = (re) => files.filter((f) => re.test(f)).sort();
  // THE COUNTS ARE COMPUTED, NOT SPELLED. Until 2026-09-21 these two messages
  // said "a nineteenth entry point" and "a twelfth schema" — the ordinals that
  // were next when 0.20.0 wrote them. 0.23.0 then published exactly those two,
  // so by the time anybody could trip these assertions the ordinals had been
  // wrong for a release, and the comment at the top of this file said one thing
  // while the comment beside `bot/moderation-run.mjs` said it WAS the
  // nineteenth. A canary that states the cost it enforces must not carry that
  // cost as a literal: the numbers below come off the tree and off the set, so
  // the failure text is right in every release without anyone maintaining it.
  // A row in `UNRESOLVED_BY` is a DECLARED, expiring exception — the other
  // test above already holds it to its own task and rollout step, and fails
  // loudly the moment its file lands without the row being deleted, or its
  // step exits without the file. So a declared row is excused here too,
  // rather than read as the undeclared drift this comparison exists to
  // catch: without the exclusion, publishing a schema or entry point before
  // its file lands — contract 6.8.0's own worked example — would go red for
  // a reason this file already has a name and an expiry for.
  const setBots = ENTRIES.filter((e) => /^bot\/[^/]+\.mjs$/.test(e) && !UNRESOLVED_BY.has(e)).sort();
  const treeBots = onTree(/^bot\/[^/]+\.mjs$/);
  assert.deepEqual(
    setBots, treeBots,
    `the bot's top-level entry points and TRUST-31's enumeration of them differ: the set enumerates ` +
      `${setBots.length}, the tree holds ${treeBots.length}. Every entry point beyond the published set is a ` +
      `contract MINOR published BEFORE the file lands (contract 0.20.0's TRUST-31)`,
  );
  const setSchemas = ENTRIES.filter((e) => /^schema\/[^/]+\.json$/.test(e) && !UNRESOLVED_BY.has(e)).sort();
  const treeSchemas = onTree(/^schema\/[^/]+\.json$/).filter((f) => f !== "schema/contract-tokens-v1.json");
  assert.deepEqual(
    setSchemas, treeSchemas,
    `the record schemas and TRUST-31's enumeration of them differ: the set enumerates ${setSchemas.length}, the ` +
      `tree holds ${treeSchemas.length} once \`schema/contract-tokens-v1.json\` — the one deliberate omission — is ` +
      `set aside. Every schema beyond the published set is a contract MINOR published BEFORE the file lands`,
  );
});

// ── (a) the commits that must leave the set alone ───────────────────────────
//
// Every one of these is a file a bot or operator run writes while doing the
// thing TRUST-31 protects. If any of them were in the set, the first
// publication after an acknowledgement would un-acknowledge the registry.
//
// The `exists` column is not decoration. A fixture list of paths nobody writes
// rots into a test that asserts something about nothing, so the paths that are
// on the tree today are asserted to be on it, and the ones that are not carry
// the task that creates them — checked below, so that a path arriving under a
// different name is a failure rather than a silently dead row.

const ROUTINE = [
  { p: "log/decisions/2026/09/abc.json", why: "a decision record (DEC-7)", exists: false, by: "B-T2.2, first written at R3" },
  { p: "log/baseline.json", why: "the migration baseline marker (MIG-20), written 2026-10-15 by B-T3.7b's dispatch (run 38741109221, commit 768cead)", exists: true },
  { p: "tools/revocations/ASTRA-2026-0001.json", why: "an advisory", exists: false, by: "the first withdrawal; `tools/revocations/` holds only its README today" },
  { p: "bot/moderation/2026-08-19-echo-stt-delist.json", why: "a moderation log entry (MOD-47)", exists: true },
  { p: "state/queue/demo@1.0.0.json", why: "a queue entry (BOT-38)", exists: false, by: "written by an ingest run" },
  { p: "state/holds/0192.json", why: "a hold (MOD-9)", exists: false, by: "M-T3.3" },
  { p: "state/moderation-settled.json", why: "the results history decided that the service settled (ops entry 100), first written by the live moderation run of 2026-10-29 (commit 12cbd18)", exists: true },
  { p: "state/deny/abc123.json", why: "an operator deny record (TRUST-33)", exists: false, by: "operator.yml's `act: deny`, M-T3.5" },
  { p: "state/ok/abc123.json", why: "an operator OK record (TRUST-32, contract 5.8.0)", exists: false, by: "operator.yml's `act: ok`, at the owner's dispatch" },
  { p: "state/alerts/abc123.json", why: "an alert record (TRUST-32); its delivery report is what the operator window counts from", exists: false, by: "the ingest run's alert job" },
  { p: "policy/binding-deadline.json", why: "the binding deadline (MIG-2), committed 2026-10-16 for the R6 cutover the owner gave GO to", exists: true },
  // Until contract 0.38.0 two rows here held the update manifest signer and
  // `tools/signer/plan.mjs` OUTSIDE, as desk and ceremony tools the bot
  // never reaches — true of the bot's closure and false of its fifth gate,
  // which loaded both (ops pending item 19). Both went into the set; the
  // manifest signer has since left the tree with the rest of the release desk
  // (RC-R3-4(b)). A row held `tools/signer/verdict.mjs` outside, the one file
  // under `tools/signer/` neither reaches, until contract 6.48.0 made
  // `tools/signer/` a directory entry: it is code `sign.yml` runs beside the
  // key's job, never a file a run writes, so it is inside now.
];

test("(a) the files a run writes as it works are outside the hashed set", () => {
  const wrong = ROUTINE.filter((r) => inSet(r.p));
  assert.deepEqual(
    wrong.map((r) => `${r.p} — ${r.why}`),
    [],
    "a path the bot writes is inside TRUST-31's set, so the first publication after an acknowledgement " +
      "puts the bot back into shadow and every withdrawal it was carrying stops reaching installed copies",
  );
});

test("(a) the fixture paths that exist are on the tree, and the rest name who writes them", () => {
  const files = new Set(tracked());
  for (const r of ROUTINE) {
    if (r.exists) {
      assert.ok(
        files.has(r.p),
        `${r.p} is listed above as a file on the tree and is not one. Either it moved — in which case this ` +
          `row must follow it, or the row is asserting nothing — or it was deleted and the row goes.`,
      );
    } else {
      assert.ok(
        r.by && !files.has(r.p),
        `${r.p} is listed as not-yet-written ("${r.by}") and is on the tree. Move the row to exists: true.`,
      );
    }
  }
});

test("`schema/contract-tokens-v1.json` is the one file under `schema/` outside the set", () => {
  const schemas = tracked().filter((p) => /^schema\/[^/]+\.json$/.test(p));
  assert.ok(schemas.length >= 8, `only ${schemas.length} schema files found; this is a broken read`);
  const outside = schemas.filter((p) => !inSet(p));
  assert.deepEqual(outside, ["schema/contract-tokens-v1.json"]);
});

test("the operator workflow is outside the set, and the two bot workflows and the signing workflow are named exactly", () => {
  assert.equal(inSet(".github/workflows/operator.yml"), false,
    "operator.yml holds no bot token and mints none; MOD-52 binds it through environment `operator`, " +
    "not through TRUST-31 (contract 0.20.0; registry plan M-T3.5)");
  // No glob. A `plugins-*.yml` rule would have quietly taken in any future
  // workflow whose name began that way, which is a widening of what the
  // service pins that no contract version published.
  assert.equal(inSet(".github/workflows/plugins-anything.yml"), false);
  for (const w of WORKFLOWS) assert.equal(inSet(w), true);
  // 6.43.0: the signing workflow is inside, as an entry of its own.
  assert.equal(inSet(SIGN_WORKFLOW), true, "sign.yml holds the index signing key and is a TRUST-31 entry since 6.43.0");
  // Every other workflow file on the tree is outside.
  // 6.48.0: the fingerprint channel's workflow is an entry of its own too.
  assert.equal(inSet(PINS_WORKFLOW), true, "passkey-pins.yml is a TRUST-31 entry since 6.48.0");
  const others = tracked().filter((p) =>
    /^\.github\/workflows\/[^/]+\.ya?ml$/.test(p) && !WORKFLOWS.includes(p) && p !== SIGN_WORKFLOW && p !== PINS_WORKFLOW);
  assert.ok(others.length >= 10, `only ${others.length} other workflows found; this is a broken read`);
  assert.deepEqual(others.filter(inSet), []);
});

// ── (b) everything a run of the two workflows can reach ─────────────────────

const present = (p) => fs.existsSync(path.join(REPO, p));
const read = (p) => fs.readFileSync(path.join(REPO, p), "utf8");

/** `node [flags] <script.mjs>` anywhere in a YAML file's run blocks. */
function nodeEntryPoints(yaml) {
  const out = new Set();
  for (const m of yaml.matchAll(/\bnode\s+((?:--[\w-]+(?:=\S+)?\s+)*)([\w./-]+\.mjs)\b/g)) out.add(m[2]);
  return out;
}

/** `uses: ./<path>` — a local composite action. */
function localUses(yaml) {
  return new Set([...yaml.matchAll(/uses:\s*\.\/(\S+)/g)].map((m) => m[1]));
}

/** Relative static imports and re-exports, followed transitively. */
function importClosure(entries) {
  return walkImports(entries, (rel) => (present(rel) ? read(rel) : null));
}

/**
 * Node scripts a reachable module hands to child_process.
 *
 * It is deliberately over-inclusive: every `.mjs` path literal in a module
 * that imports `child_process` counts as a target. A precise call-site read
 * would find nothing, and that is not a hypothetical — the one real target on
 * this tree is `tools/selftest.mjs`, and the call is
 * `execFileSync(process.execPath, step)` where `step` is a loop variable over
 * an array declared twenty lines above (`bot/publish-apply.mjs:470-481`). A
 * scanner that read the call's arguments would have come back empty and gone
 * green over a gate the publish path actually runs.
 *
 * Backticked literals are skipped, and only those: this repository writes
 * paths in prose with markdown backticks, and three comments naming
 * `bot/tests/policy.test.mjs` were the first three findings this leg reported.
 * A module that runs node scripts and carries a quoted `.mjs` path it does not
 * execute should move that path into a comment, where it belongs.
 */
function spawnedScripts(modules) {
  const out = new Set();
  for (const rel of modules) {
    if (!present(rel)) continue;
    const src = read(rel);
    if (!/child_process/.test(src)) continue;
    for (const m of src.matchAll(/["']([\w./-]*\.mjs)["']/g)) {
      const raw = m[1];
      const cand = raw.startsWith(".")
        ? path.posix.normalize(path.posix.join(path.posix.dirname(rel), raw))
        : raw;
      if (present(cand) && cand !== rel) out.add(cand);
    }
  }
  return out;
}

/** The closure of `entries`, spawned scripts followed to a fixpoint. Leg (b)'s walk, and leg (c)'s. */
function closureOf(entries) {
  let modules = [];
  let missing = [];
  const roots = new Set(entries);
  for (let pass = 0; pass < 8; pass += 1) {
    ({ modules, missing } = importClosure([...roots]));
    const before = roots.size;
    for (const s of spawnedScripts(modules)) roots.add(s);
    if (roots.size === before) break;
  }
  return { modules, roots, missing };
}

/** Every `node` entry point the two workflows and their local actions run. */
function workflowEntries() {
  const entries = new Set();
  for (const w of liveWorkflows()) {
    const yaml = read(w);
    for (const e of nodeEntryPoints(yaml)) entries.add(e);
    for (const u of localUses(yaml)) {
      const af = path.posix.join(u, "action.yml");
      if (present(af)) for (const e of nodeEntryPoints(read(af))) entries.add(e);
    }
  }
  return entries;
}

/** The workflow files of the two that are on the tree, derived, never declared. */
function liveWorkflows() {
  return WORKFLOWS.filter(present);
}

/**
 * A step whose `run:` prints `::error::` and names the task that will build it
 * is a stub. The marker is already in the tree and machine-readable, which is
 * why the floor below is derived from it rather than from a boolean here.
 */
function stubTasks(yaml) {
  const out = new Set();
  for (const m of yaml.matchAll(/not built:\s*([A-Za-z0-9 ,.\-]+?)\)/g)) {
    for (const id of m[1].split(",")) {
      const t = id.trim();
      if (/^[A-Z]+-[A-Z]?T?[0-9][0-9a-z.]*$/.test(t)) out.add(t);
    }
  }
  return out;
}

test("(b) every reachable code path of the two bot workflows is inside the set", () => {
  const live = liveWorkflows();
  assert.ok(
    live.length >= 1,
    "neither bot workflow is on the tree. TRUST-31's set would then be asserted against nothing, " +
      "which is a green run about an empty walk, not a green run about a correct set",
  );

  const entries = new Set();
  const actions = new Set();
  for (const w of live) {
    const yaml = read(w);
    for (const e of nodeEntryPoints(yaml)) entries.add(e);
    for (const u of localUses(yaml)) actions.add(u);
  }

  // Every `uses: ./…` reference, and the whole directory each names. The alert
  // action is the reason `.github/actions/**` is in the set at all: it outputs
  // the `delivered_at` TRUST-32 gates publication on, so a registry writer who
  // could edit it from outside the set could change what a run reports as
  // delivered without the bot returning to shadow.
  assert.ok(actions.size >= 1, "the workflows reference no local composite action; this is a broken read");
  for (const dir of actions) {
    assert.ok(present(dir), `the workflows run \`uses: ./${dir}\` and that directory is not on the tree`);
    assert.ok(inSet(dir + "/action.yml"), `\`uses: ./${dir}\` is outside TRUST-31's set`);
    for (const f of tracked().filter((p) => p.startsWith(dir + "/"))) {
      assert.ok(inSet(f), `${f} lives under a composite action the workflows run and is outside the set`);
    }
    // The action's own `node` entry points are entry points of the run.
    const af = path.posix.join(dir, "action.yml");
    if (present(af)) for (const e of nodeEntryPoints(read(af))) entries.add(e);
  }

  assert.ok(entries.size >= 1, "the workflows name no node entry point; this is a broken read");
  for (const e of entries) {
    assert.ok(present(e), `the workflows run \`node ${e}\` and that file is not on the tree`);
    assert.ok(inSet(e), `\`node ${e}\` runs in a bot workflow and is outside TRUST-31's set`);
  }

  // The closure, taken to a fixpoint: a spawned script is an entry point of
  // the run, so its own imports are reachable too. Without the second pass the
  // five checks `bot/publish-apply.mjs` runs would be judged and their
  // libraries would not.
  const { modules, roots, missing } = closureOf(entries);
  assert.deepEqual(missing, [], "a module is imported and is not on the tree");

  const outside = modules.filter((m) => !inSet(m));
  assert.deepEqual(
    outside,
    [],
    "a module a bot run reaches is outside TRUST-31's set, so a change to what the registry decides " +
      "would not return the bot to shadow",
  );
  for (const s of roots) {
    assert.ok(inSet(s), `${s} runs, or is spawned, in a bot run and is outside the set`);
  }

  // The floor. 20 modules, from the plan, and it is met on today's tree at 23
  // — but only once `tools/selftest.mjs` and its cases are counted, which is
  // the correction this canary forced. Written as a floor rather than an
  // equality because the closure only grows as the stub jobs are built.
  assert.ok(
    modules.length >= 20,
    `the bot workflows reach ${modules.length} modules; the floor is 20. A closure this small is a ` +
      `broken walk, not a smaller bot.`,
  );
  assert.ok(
    modules.length > roots.size,
    `${modules.length} modules from ${roots.size} entry points: no import was followed, so the closure ` +
      `is the entry-point list wearing another name`,
  );

  // What is NOT yet walked, derived from the tree and never declared, so that
  // a green run here is not read as a statement about both workflows.
  const absent = WORKFLOWS.filter((w) => !present(w));
  const stubs = new Set();
  for (const w of live) for (const t of stubTasks(read(w))) stubs.add(t);
  for (const t of stubs) assert.ok(/^[A-Z]/.test(t), `stub marker ${JSON.stringify(t)} names no task`);
  if (absent.length || stubs.size) {
    assert.ok(
      absent.length < WORKFLOWS.length,
      "both bot workflows are absent; there is nothing to walk",
    );
    console.log(
      `note  ${modules.length} modules reached, floor 20. Not yet walked: ` +
        `${absent.join(", ") || "no absent workflow"}` +
        `${stubs.size ? `; stub steps still name ${[...stubs].sort().join(", ")}` : ""}.`,
    );
  }
});

// ── (c) the data files a reachable module names ─────────────────────────────
//
// Leg (b) follows imports and spawned scripts. A module also READS files that
// are not modules — a policy, a schema, an allow-list — and a data file that
// decides what a run does is as much a gate input as the code that reads it
// (registry plan ROLL-64: "a bot run's outcome depends on it" is the test).
// Before this leg, a new `policy/*.json` read by `tools/validate.mjs` sat
// outside the set with nothing red (dev/couplings.md entry 104).
//
// **Its first run found one, and it was not excused: it was moved.**
// `bot/security-contact.json`, read by `tools/priv-scan.mjs`'s
// `roleAddresses`, which the decision writer imported: every address in that
// file was exempt from the bot's own PRIV-2 refusal, so a registry writer could
// widen what a bot run writes into a public decision record without the bot
// going back to shadow. The rules moved to `tools/lib/priv-rules.mjs`, which
// reads no file; the read stays in the canary, which no bot run imports; and
// `bot/tests/decisions.test.mjs` asserts the property from the outside. The
// file is not in `DATA_OUTSIDE` below, and the test refuses a declaration of
// it — declaring it would have been the one-line way to make this leg green
// and leave the hole open.
//
// So every path a module in leg (b)'s closure NAMES — a whole string literal
// that is a repository path, the literal and constant arguments of a
// `path.join`/`path.resolve`, a `new URL("../x", import.meta.url)`, the static
// head of a template like `plugins/${id}` — must be inside the set or declared
// outside it below, with a reason. Code files are leg (b)'s subject and are
// skipped here.
//
// **What this scan cannot see, stated so a green run is not read as more:**
// a path built from a value no module spells (a CLI argument, a run artifact);
// a walk of the whole tree (`tools/selftest.mjs` and its harness read every
// tracked file — they are the check, and the tree is its subject); files in
// the AstraPlugins checkout (outside this repository, selected by
// `bot/manifest-probe/astra-plugins.pin`, which is in the set); the selftest
// cases under `tools/selftest/`, which the directory entry covers as code and
// no static closure reaches; a path under a top-level directory that is
// neither on the tree nor named by the set or a declaration; and a path whose
// segments are separate literals put together by anything other than
// `path.join`/`path.resolve` — `["bot", "x.json"].join("/")`, a `+` — which
// no single string spells. That last one was watched: a read of the contact
// file written that way is green here, and red only in
// `bot/tests/decisions.test.mjs`, which judges what the writer DOES rather
// than what it names.

/**
 * Declared outside the set. `path` is exact, or a directory with a trailing
 * `/` that covers everything beneath it — and a directory declaration may not
 * be a prefix of a set entry, because it would shelter a new file next to a
 * hashed one (`policy/` would have sheltered exactly the file this leg exists
 * to catch). Every declaration must match something the scan found.
 */
export const DATA_OUTSIDE = [
  // Records a run writes or reads as its subject — TRUST-31's own outside
  // paragraph: hashing them would put the bot into shadow for doing its job.
  { path: "plugins/", why: "the catalogue's sources, which every run judges and a publication writes" },
  // Not a file: the service's API path for an operator act's result
  // (bot/lib/service.mjs's OPERATIONS), relative to API_BASE, which this
  // scan reads as a repository path because it starts with `bot/`.
  { path: "bot/operator-act-results", why: "an API path under https://api.minice.ai/plugins/v1/, not a file in this repository" },
  { path: "publishers/", why: "publisher records, hand-reviewed and withdrawn by the daily re-check; TRUST-31 lists them outside" },
  { path: "log/", why: "decision records, the baseline marker, the cutover marker and migration notices: records, not rules" },
  // Named before `state/`, which would also cover it, because this record is
  // READ to decide something — whether a result from history is posted again —
  // and that trade is stated here rather than inherited (ops entry 100).
  {
    path: "state/moderation-settled.json",
    why: "the moderation run's record of results the service answered accepted or duplicate (ops entry 100). A record " +
      "the commit job writes as it works, so hashing it would put the bot into shadow for doing its job; the rule that " +
      "reads it is bot/lib/settled.mjs, inside the set. A forged well-formed row withholds one result a commit in " +
      "history decided — changing nothing in git, only keeping a hold's end from the service's record — and every " +
      "other fault in the file degrades to posting again",
  },
  { path: "state/", why: "queue, holds, alerts and watch state a run writes as it works" },
  { path: "bot/moderation/", why: "MOD-47 moderation log entries, the moderation run's subject" },
  { path: "tools/revocations/", why: "advisories, compiled into the served list" },
  { path: "registry/v1/", why: "the served index and revocation list (outputs), and root.json, which bot/check-roots.mjs holds to the roots compiled into the code — the file is the subject of that comparison, not its rule" },
  { path: "policy/binding-deadline.json", why: "committed by the owner by hand (MIG-2); TRUST-31 lists it outside" },
  // Deliberate, and each is TRUST-31's own words.
  { path: "schema/contract-tokens-v1.json", why: "generated from the contract, so hashing it would make every contract version a shadow transition (TRUST-31). It IS read at run time: fixedReason decides a moderation compile's reason_refused" },
  // Not files at all: operation paths relative to the plugins service's API
  // base (contract §4.2), in bot/lib/service.mjs's OPERATIONS.
  ...["gates", "leases", "moderation-work", "notice-status", "results", "service-decision-results", "submissions", "verdicts"]
    .map((op) => ({ path: `bot/${op}`, why: "not a file: an operation path relative to the plugins service's API base (§4.2)" })),
];

const lex = (src) => {
  let code = ""; const strs = []; let i = 0; const n = src.length;
  while (i < n) {
    const c = src[i], d = src[i + 1];
    if (c === "/" && d === "/") { while (i < n && src[i] !== "\n") i += 1; continue; }
    if (c === "/" && d === "*") { i += 2; while (i < n && !(src[i] === "*" && src[i + 1] === "/")) { if (src[i] === "\n") code += "\n"; i += 1; } i += 2; continue; }
    if (c === '"' || c === "'" || c === "`") {
      const at = code.length; let body = ""; let depth = 0; let interp = false; code += c; i += 1;
      while (i < n && !(src[i] === c && depth === 0)) {
        if (src[i] === "\\") { body += src[i] + src[i + 1]; code += src[i] + src[i + 1]; i += 2; continue; }
        if (c === "`" && src[i] === "$" && src[i + 1] === "{") { interp = true; depth += 1; } else if (c === "`" && depth && src[i] === "}") depth -= 1;
        body += src[i]; code += src[i]; i += 1;
      }
      code += c; i += 1; strs.push({ at, body, interp });
      if (interp) for (const m of body.matchAll(/\$\{/g)) {
        let j = m.index + 2; let dd = 1; for (; j < body.length && dd; j += 1) { if (body[j] === "{") dd += 1; else if (body[j] === "}") dd -= 1; }
        for (const s of lex(body.slice(m.index + 2, j - 1)).strs) strs.push({ ...s, at: at + m.index + 2 + s.at });
      }
      continue;
    }
    if (c === "/" && /[=(,:;!&|?{}[\n]\s*$/.test(code.slice(-3))) {
      code += c; i += 1; let cls = false;
      while (i < n && (src[i] !== "/" || cls) && src[i] !== "\n") { if (src[i] === "\\") { code += src[i] + src[i + 1]; i += 2; continue; } if (src[i] === "[") cls = true; if (src[i] === "]") cls = false; code += src[i]; i += 1; }
      code += "/"; i += 1; continue;
    }
    code += c; i += 1;
  }
  return { code, strs };
};

/** Every repository path the given modules name, as `path -> ["module:line", …]`. */
export function namedDataPaths(modules, roots) {
  const norm = (p) => { const r = path.posix.normalize(p).replace(/\/+$/, ""); return r === "." ? "" : r; };
  const isCode = (p) => /\.(?:m?js|cjs)$/.test(p);
  const pathLike = (s) => /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*\/?$/.test(s) && roots.has(s.split("/")[0]);
  const splitArgs = (s) => { const out = []; let depth = 0; let cur = ""; let q = null; for (const ch of s) { if (q) { cur += ch; if (ch === q) q = null; continue; } if (ch === '"' || ch === "'" || ch === "`") { q = ch; cur += ch; continue; } if ("([{".includes(ch)) depth += 1; if (")]}".includes(ch)) depth -= 1; if (ch === "," && depth === 0) { out.push(cur.trim()); cur = ""; continue; } cur += ch; } if (cur.trim()) out.push(cur.trim()); return out; };
  const lexed = new Map(modules.filter(present).map((m) => [m, lex(read(m))]));
  const consts = new Map();
  const evalExpr = (m, expr, local) => {
    expr = expr.trim();
    let mm = /^(["'])([^"'\\]*)\1$|^`([^`$\\]*)`$/.exec(expr); if (mm) return { kind: "str", p: mm[2] ?? mm[3] };
    mm = /^(?:path\.resolve\()?\s*fileURLToPath\(\s*new URL\(\s*["']([^"']+)["']\s*,\s*import\.meta\.url\s*\)\s*\)\s*\)?$/.exec(expr);
    if (mm) return { kind: "dir", p: norm(path.posix.join(path.posix.dirname(m), mm[1])) };
    if (/^path\.dirname\(\s*fileURLToPath\(\s*import\.meta\.url\s*\)\s*\)$|^import\.meta\.dirname$/.test(expr)) return { kind: "dir", p: path.posix.dirname(m) };
    mm = /^path(?:\.posix)?\.(?:join|resolve)\(([\s\S]*)\)$/.exec(expr);
    if (mm) { const a = splitArgs(mm[1]).map((x) => evalExpr(m, x, local)); if (a.length && a.every(Boolean) && a.slice(1).every((r) => r.kind === "str")) return { kind: a[0].kind, p: norm(a.map((r) => r.p).filter(Boolean).join("/")) }; return null; }
    if (/^[A-Za-z_$][\w$]*$/.test(expr)) return local.get(expr) ?? null;
    return null;
  };
  const exprAfter = (src, i) => { let depth = 0; let q = null; const st = i; for (; i < src.length; i += 1) { const ch = src[i]; if (q) { if (ch === "\\") { i += 1; continue; } if (ch === q) q = null; continue; } if (ch === '"' || ch === "'" || ch === "`") q = ch; else if ("([{".includes(ch)) depth += 1; else if (")]}".includes(ch)) { if (depth === 0) break; depth -= 1; } else if ((ch === ";" || ch === "\n" || ch === ",") && depth === 0) break; } return src.slice(st, i); };
  const rel = (m, spec) => norm(path.posix.join(path.posix.dirname(m), spec));
  for (let pass = 0; pass < 4; pass += 1) {
    for (const [m, { code }] of lexed) {
      const local = consts.get(m) ?? new Map();
      for (const x of code.matchAll(/(import|export)\s*\{([^}]*)\}\s*from\s*["'](\.[^"']+)["']/g)) {
        for (const spec of x[2].split(",")) { const s = spec.trim(); if (!s) continue; const [a, b] = s.split(/\s+as\s+/); const v = consts.get(rel(m, x[3]))?.get(a.trim()); if (v) local.set((b ?? a).trim(), v); }
      }
      for (const x of code.matchAll(/export\s*\*\s*from\s*["'](\.[^"']+)["']/g)) for (const [k, v] of consts.get(rel(m, x[1])) ?? []) if (!k.startsWith("param:")) local.set(k, v);
      for (const x of code.matchAll(/^(?:export\s+)?const\s+([A-Z_][A-Z0-9_]*)\s*=\s*/gm)) { const v = evalExpr(m, exprAfter(code, x.index + x[0].length), local); if (v) local.set(x[1], v); }
      for (const x of code.matchAll(/[(,]\s*([A-Za-z_$][\w$]*)\s*=\s*([A-Z_][A-Z0-9_]*)\s*[,)]/g)) { const v = local.get(x[2]); if (v?.kind === "dir") local.set(`param:${x[1]}`, v); }
      consts.set(m, local);
    }
  }
  const out = new Map();
  for (const [m, { code, strs }] of lexed) {
    const local = consts.get(m);
    const lineOf = (i) => code.slice(0, i).split("\n").length;
    const add = (p, i) => { p = norm(p); if (!p || isCode(p) || !roots.has(p.split("/")[0])) return; if (!out.has(p)) out.set(p, []); out.get(p).push(`${m}:${lineOf(i)}`); };
    for (const s of strs) {
      if (!s.interp) {
        if (s.body.includes("/") && pathLike(s.body)) add(s.body, s.at);
        if (/^\.{1,2}\//.test(s.body) && !isCode(s.body)) add(path.posix.join(path.posix.dirname(m), s.body), s.at);
      } else {
        const head = s.body.slice(0, s.body.indexOf("${"));
        if (head.endsWith("/") && pathLike(head)) add(head, s.at);
      }
    }
    for (const x of code.matchAll(/path(?:\.posix)?\.(?:join|resolve)\(/g)) {
      let i = x.index + x[0].length; let depth = 1; let q = null; const start = i;
      for (; i < code.length && depth; i += 1) { const ch = code[i]; if (q) { if (ch === "\\") { i += 1; continue; } if (ch === q) q = null; continue; } if (ch === '"' || ch === "'" || ch === "`") q = ch; else if (ch === "(") depth += 1; else if (ch === ")") depth -= 1; }
      const args = splitArgs(code.slice(start, i - 1));
      const vals = args.map((a) => evalExpr(m, a, local) ?? local.get(`param:${a}`) ?? null);
      let k = vals.length; while (k > 0 && vals[k - 1]?.kind === "str") k -= 1;
      const tail = vals.slice(k).map((v) => v.p).join("/");
      if (!tail) continue;
      const base = k === 0 ? { kind: "dir", p: "" } : vals[k - 1];
      if (base?.kind === "dir") add([base.p, tail].filter(Boolean).join("/"), x.index);
      else add(tail, x.index); // a root identifier, or a base this scan cannot resolve: judged as repository-relative
    }
  }
  return out;
}

/** Is `p` covered by the declaration `d`? */
const declares = (d, p) => (d.endsWith("/") ? (p + "/").startsWith(d) : p === d);

test("(c) every data file a reachable module names is in the set, or declared outside it with a reason", () => {
  const { modules } = closureOf(workflowEntries());
  const tracked_ = tracked();
  const roots = new Set([
    ...tracked_.map((f) => f.split("/")[0]),
    ...ENTRIES.map((e) => e.split("/")[0]),
    ...DATA_OUTSIDE.map((d) => d.path.split("/")[0]),
  ]);
  const named = namedDataPaths(modules, roots);

  // The declarations themselves: a grammar, a reason, no shelter over the set.
  const bad = [];
  for (const d of DATA_OUTSIDE) {
    const why = entryProblem(d.path);
    if (why) bad.push(`${d.path} — ${why}`);
    if (typeof d.why !== "string" || d.why.trim().length < 10) bad.push(`${d.path} — declared outside with no reason`);
    if (inSet(d.path) || inSet(d.path + "/")) bad.push(`${d.path} — is inside the set, so declaring it outside says two things`);
    if (d.path.endsWith("/") && ENTRIES.some((e) => e.startsWith(d.path))) {
      bad.push(`${d.path} — a directory declaration over a set entry would shelter a new file beside a hashed one`);
    }
  }
  assert.deepEqual(bad, [], "a declaration in DATA_OUTSIDE is itself malformed");
  assert.deepEqual(
    DATA_OUTSIDE.filter((d) => declares(d.path, "bot/security-contact.json")).map((d) => d.path), [],
    "bot/security-contact.json is declared outside the set. Entry 104 took it off the bot's path instead: a " +
    "decision record's PRIV-2 refusal must not depend on it. If a bot run reads it again, move the read, or put " +
    "the file in the set by a contract MINOR — do not excuse it here",
  );

  const outside = [];
  const matched = new Set();
  let inside = 0;
  for (const [p, at] of named) {
    if (inSet(p) || inSet(p + "/")) { inside += 1; continue; }
    const d = DATA_OUTSIDE.find((x) => declares(x.path, p));
    if (d) { matched.add(d.path); continue; }
    outside.push(`${p} — named by ${at.slice(0, 4).join(", ")}${at.length > 4 ? ` and ${at.length - 4} more` : ""}`);
  }
  assert.deepEqual(outside, [],
    "a module a bot run reaches names a data file that is neither in TRUST-31's set nor declared outside it. " +
    "If the run's outcome depends on it, adding it to the set is a contract MINOR (TRUST-31) published before " +
    "this lands; if it is a record, an output or not a file, declare it in DATA_OUTSIDE with the reason");
  const stale = DATA_OUTSIDE.filter((d) => !matched.has(d.path)).map((d) => d.path);
  assert.deepEqual(stale, [],
    "a DATA_OUTSIDE declaration matches nothing any reachable module names, so it excuses nothing today and " +
    "would shelter the next path that happens to match it");

  // The floor: the gate inputs this leg is for are found, so an empty scan is red.
  assert.ok(inside >= 15, `only ${inside} named data path(s) are inside the set; the scan has stopped finding the policy and schema reads`);
  console.log(`note  (c) ${named.size} data path(s) named by ${modules.length} modules: ${inside} inside the set, ` +
    `${named.size - inside} declared outside by ${DATA_OUTSIDE.length} declaration(s).`);
});

// ── (d) every module a set entry imports is in the set ──────────────────────
//
// Ops couplings entry 126. Leg (b) walks out from the two bot workflows, so it
// asks "is the set closed under import" only for the entries the bot's own
// closure reaches. An entry nothing in that closure reaches — `bot/sign-index.mjs`,
// which a signer process and the selftest's cases import — could import a
// module outside the set and no leg would look, and it did: it imported
// `tools/testkeys/regenerate.mjs`, outside until contract 0.38.0. An entry is
// what a reader takes to be closed, so the set now says it is, of every code
// file it covers, and this is what holds it.
//
// One level of static import from every code file the set covers is enough:
// every target must itself be in the set, so the closure follows by induction.
// It sees what leg (b)'s pattern sees — relative static imports and re-exports
// — and nothing a dynamic `import()` computes; that is what `--loads`
// (tools/selftest/loads.mjs) measures at runtime, for the selftest's cases.

test("(d) every module a set entry statically imports is in the set", () => {
  const code = tracked().filter((f) => /\.(?:m?js|cjs)$/.test(f) && inSet(f));
  const re = /(?:^|[\s;{}])(?:import\s[^;]*?from\s*|import\s*|export\s[^;]*?from\s*)["'](\.[^"']+)["']/g;
  const outside = [];
  const missing = [];
  let edges = 0;
  for (const f of code) {
    for (const m of read(f).matchAll(re)) {
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(f), m[1]));
      edges += 1;
      if (!present(target)) missing.push(`${target} — imported by ${f}`);
      else if (!inSet(target)) outside.push(`${target} — imported by ${f}`);
    }
  }
  // Floors: 147 code files and 532 static imports among them, measured on
  // 2026-09-23 at contract 0.38.0's set; half of each, so an honest deletion
  // is not red and an empty walk is.
  assert.ok(code.length >= 73, `only ${code.length} code file(s) in the set; this is a broken read`);
  assert.ok(edges >= 266, `only ${edges} import(s) among them; the pattern has stopped matching`);
  assert.deepEqual(missing, [], "a set entry imports a module that is not on the tree");
  assert.deepEqual(outside, [],
    "a module inside TRUST-31's set imports one outside it, so a change to the outside module changes what the " +
    "entry does without the bot returning to shadow (ops couplings entry 126). Put the module in the set by a " +
    "contract MINOR, or take the import out");
  console.log(`note  (d) ${code.length} code file(s) in the set, ${edges} static import(s) among them, all inside.`);
});

// ── what may sit at or under an entry (contract 2.21.0) ─────────────────────
//
// TRUST-31: every path at or beneath an entry is a regular file or a
// directory. A tree id covers a symlink's target PATH, never the file it points
// to, and a checkout and Node both follow links. So
// `bot/lib/x.mjs -> ../../log/x.mjs` runs code from outside the set while the
// set sees only the link. Measured on a throwaway clone of 99d1768:
//   * an edit to the link's target moved neither `bot/lib/`'s tree id nor the
//     set hash below;
//   * `node` loaded the edited file;
//   * all 12 tests in this file passed.
// A submodule (`160000`) is the same hole: its content is not in the tree.
// The plugins service refuses such a commit as a version. This test is what
// makes an accidental one red before it merges. It does not bind a writer, who
// can push to `main` past every check (ROLL-5); the service's refusal does.

const FILE_MODES = new Set(["100644", "100755"]);

/**
 * Every path at or under `entries` at `treeish` whose mode is not a regular
 * file's, as `{path, mode}`, and how many paths were listed. `-r` enters every
 * directory and lists a symlink as `120000` and a submodule as `160000`
 * without entering it, and `-z` keeps a path with a newline or a tab one row.
 */
function notFilesUnder(run, treeish, entries) {
  const listed = run("ls-tree", "-r", "-z", "--full-tree", treeish, "--", ...entries.map((e) => e.replace(/\/$/, "")))
    .split("\0").filter(Boolean).map((row) => {
      const tab = row.indexOf("\t");
      return { path: row.slice(tab + 1), mode: row.slice(0, tab).split(" ")[0] };
    });
  return { rows: listed.length, bad: listed.filter((r) => !FILE_MODES.has(r.mode)) };
}

/**
 * Every directory on the path TO an entry at `treeish` that is not a tree, as
 * `{path, mode}`. `notFilesUnder` cannot see these: when `tools` is a link,
 * the pathspec `tools/validate.mjs` matches nothing, so the entry silently
 * leaves the listing instead of showing up as a bad row. The link takes the
 * entry with it, since the tree id then covers the link's target path and not
 * the file (TRUST-31 (f): "at, beneath, or on the path to" a tracked entry).
 */
function ancestorsNotTrees(run, treeish, entries) {
  const prefixes = new Set();
  for (const e of entries) {
    const parts = e.replace(/\/$/, "").split("/");
    for (let i = 1; i < parts.length; i++) prefixes.add(parts.slice(0, i).join("/"));
  }
  const bad = [];
  for (const prefix of [...prefixes].sort()) {
    const row = run("ls-tree", "-z", "--full-tree", treeish, "--", prefix).split("\0").filter(Boolean)
      .map((r) => ({ path: r.slice(r.indexOf("\t") + 1), mode: r.slice(0, r.indexOf("\t")).split(" ")[0] }))
      .find((r) => r.path === prefix);
    if (row && row.mode !== "040000") bad.push(row);
  }
  return bad;
}

test("no path at or under a TRUST-31 entry is a symlink or a submodule (contract 2.21.0)", () => {
  const { rows, bad } = notFilesUnder(git, "HEAD", ENTRIES);
  assert.ok(rows >= 100,
    `git ls-tree listed ${rows} path(s) under the set's ${ENTRIES.length} entries, and there were 192 at 99d1768. ` +
    "A listing of nothing refuses nothing, so this is a broken read, not a smaller set");
  assert.deepEqual(bad, [],
    "TRUST-31 (contract 2.21.0): every path at or beneath an entry is a regular file or a directory. " +
    `${bad.map((b) => `${b.path} (${b.mode})`).join(", ")} is not, so the plugins service will refuse this commit as ` +
    "a version and bot calls stay in shadow. Commit the file itself, not a link or a submodule");
  const above = ancestorsNotTrees(git, "HEAD", ENTRIES);
  assert.deepEqual(above, [],
    "TRUST-31 (f): a directory on the path to an entry is a tree. " +
    `${above.map((b) => `${b.path} (${b.mode})`).join(", ")} is not, so every entry beneath it is hashed as a link ` +
    "target, not as the file, and the listing above never sees it. Commit the directory itself");
});

test("the rule sees a link under a directory entry, a link that is an entry, and a submodule, and nothing outside", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-trust31-modes-"));
  try {
    const g = (...args) =>
      execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", env: fixtureEnv(dir), stdio: ["ignore", "pipe", "pipe"] });
    g("init", "-q", "-b", "main");
    g("config", "user.name", "Fixture");
    g("config", "user.email", "fixture@example.invalid");
    g("config", "commit.gpgsign", "false");
    g("config", "core.symlinks", "true");
    const write = (rel, text) => {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), text);
    };
    write("bot/lib/ok.mjs", "export const ok = 1;\n");
    write("bot/lib/tool.sh", "#!/bin/sh\n");
    fs.chmodSync(path.join(dir, "bot/lib/tool.sh"), 0o755);
    write("log/x.mjs", "export const x = 1;\n");
    write("tools/real.mjs", "export const real = 1;\n");
    // Inside the set: a link under a directory entry, and a file entry that is itself a link.
    fs.symlinkSync("../../log/x.mjs", path.join(dir, "bot/lib/link.mjs"));
    fs.symlinkSync("real.mjs", path.join(dir, "tools/validate.mjs"));
    // Outside the set: a link nobody hashes, which the rule must not name.
    fs.symlinkSync("x.mjs", path.join(dir, "log/y.mjs"));
    g("add", "-A");
    g("update-index", "--add", "--cacheinfo", `160000,${"1".repeat(40)},bot/lib/sub`);
    g("commit", "-q", "-m", "fixture");

    const entries = ["bot/lib/", "tools/validate.mjs"];
    const { rows, bad } = notFilesUnder(g, "HEAD", entries);
    assert.deepEqual(bad.map((b) => `${b.path} ${b.mode}`).sort(),
      ["bot/lib/link.mjs 120000", "bot/lib/sub 160000", "tools/validate.mjs 120000"],
      "the rule must name each link and the submodule at or under the entries, and nothing else");
    assert.equal(rows, 5, "bot/lib/ holds ok.mjs, tool.sh, link.mjs and sub, and tools/validate.mjs is one more");

    assert.deepEqual(ancestorsNotTrees(g, "HEAD", entries), [], "no directory above these entries is a link yet");
    // The control: the same entries once the three are gone read clean, an
    // executable file included.
    g("rm", "-q", "--cached", "bot/lib/link.mjs", "bot/lib/sub", "tools/validate.mjs");
    g("commit", "-q", "-m", "control");
    assert.deepEqual(notFilesUnder(g, "HEAD", entries).bad, [], "a tree of regular files, one executable, is clean");

    // An ancestor link: `policy` becomes a link to a real directory, so the
    // entry `policy/rules.json` is reached through it. The listing below the
    // entry reads nothing at all, and only the ancestor check names the link.
    write("real-policy/rules.json", "{}\n");
    fs.symlinkSync("real-policy", path.join(dir, "policy"));
    g("add", "-A");
    g("commit", "-q", "-m", "ancestor link");
    const deep = ["bot/lib/", "policy/rules.json"];
    assert.deepEqual(notFilesUnder(g, "HEAD", ["policy/rules.json"]), { rows: 0, bad: [] },
      "the entry under a linked directory is invisible to the listing, which is why the ancestor check exists");
    assert.deepEqual(ancestorsNotTrees(g, "HEAD", deep).map((b) => `${b.path} ${b.mode}`), ["policy 120000"],
      "the ancestor check names the linked directory and nothing else");

    // A non-canonical mode: `bot` spelled 140000. git's canon_mode reads any
    // mode that is not a file, a link or a directory as a gitlink, so
    // ls-tree shows it as `160000 commit` and a clone checks it out EMPTY,
    // while a reader that classifies by type bits (gix 0.64, minice-e4's 0050
    // review, 2026-09-27) sees a tree. GitHub's push-side fsck accepts this
    // shape (measured 2026-09-27 on a scratch repository: `badFilemode` was
    // pushed, `duplicateEntries` was refused), so it is reachable on origin.
    const ok = g("rev-parse", "HEAD:bot/lib/ok.mjs").trim();
    const raw = (entries) => {
      const body = Buffer.concat(entries.map(([mode, name, sha]) =>
        Buffer.concat([Buffer.from(`${mode} ${name}\0`), Buffer.from(sha, "hex")])));
      return execFileSync("git", ["-C", dir, "hash-object", "-t", "tree", "-w", "--literally", "--stdin"],
        { input: body, encoding: "utf8", env: fixtureEnv(dir) }).trim();
    };
    const lib = raw([["100644", "ok.mjs", ok]]);
    const botTree = raw([["40000", "lib", lib]]);
    const top = raw([["140000", "bot", botTree]]);
    const commit = g("commit-tree", top, "-m", "non-canonical bot").trim();
    assert.deepEqual(notFilesUnder(g, commit, ["bot/lib/"]), { rows: 0, bad: [] },
      "under a gitlink-spelled `bot` the listing sees nothing, which is why the ancestor check must hold");
    assert.deepEqual(ancestorsNotTrees(g, commit, ["bot/lib/"]).map((b) => `${b.path} ${b.mode}`), ["bot 160000"],
      "a directory spelled 140000 is read the way git reads it, as a gitlink, and named");
    assert.deepEqual(notFilesUnder(g, commit, ["bot/"]).bad.map((b) => `${b.path} ${b.mode}`), ["bot 160000"],
      "and an entry that IS the non-canonical directory is named by the listing itself");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ── the value an acknowledgement names ──────────────────────────────────────

test("the set hash, which a TRUST-42 acknowledgement names", () => {
  const rows = git("ls-tree", "-r", "HEAD")
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const [meta, p] = l.split("\t");
      const [, , blob] = meta.split(/\s+/);
      return { p, blob };
    })
    .filter((r) => inSet(r.p))
    .sort((a, b) => (a.p < b.p ? -1 : 1));

  assert.ok(rows.length >= 40, `only ${rows.length} files are in the set; this is a broken read`);
  const h = crypto.createHash("sha256");
  for (const r of rows) h.update(`${r.blob} ${r.p}\n`);
  const digest = h.digest("hex");
  assert.match(digest, /^[0-9a-f]{64}$/);
  console.log(`set   TRUST-31 hashed set: ${rows.length} files, sha256 ${digest}`);
  console.log(`set   at ${git("rev-parse", "HEAD").trim()}`);
});

// ── the trust root (contract 6.43.0) ────────────────────────────────────────

const TOKENS = () => JSON.parse(read("schema/contract-tokens-v1.json"));

/** The body of one top-level job of a workflow file, by indentation. */
function jobBody(yaml, job) {
  const start = yaml.search(new RegExp(`^ {2}${job}:\\s*$`, "m"));
  if (start < 0) return null;
  const rest = yaml.slice(start + 1);
  const end = rest.search(/^ {2}[A-Za-z0-9_-]+:\s*$/m);
  return end < 0 ? rest : rest.slice(0, end);
}

/** The node scripts a workflow's jobs run, every job of the file. */
const workflowScripts = (file) => [...nodeEntryPoints(read(file))].sort();

/**
 * What the root has to be, derived from the tree: the closure of the four
 * entry points, after holding the two workflows to running exactly those.
 */
function derivedRoot() {
  const publish = jobBody(read(SIGN_WORKFLOW), "publish");
  assert.ok(publish, `${SIGN_WORKFLOW} has no \`publish\` job, so the canary would derive a root from nothing`);
  const runs = [...nodeEntryPoints(publish)];
  assert.deepEqual(runs, ["tools/signer/run.mjs"],
    `the publish job runs ${runs.join(", ") || "no node script"}; a script the key-holding job starts is a root entry ` +
    "point, and adding one is a contract MINOR that roots its closure");
  const pins = workflowScripts(PINS_WORKFLOW);
  assert.deepEqual(pins, ["tools/lib/passkey-pins-send.mjs", "tools/passkey-pins.mjs"],
    `${PINS_WORKFLOW} runs ${pins.join(", ") || "no node script"}; the fingerprint channel runs root code alone`);
  const { modules, missing, unfollowable, foreign, runs: hidden } = importClosure([...ROOT_ENTRY_POINTS]);
  assert.deepEqual(missing, [], `root code imports files that are not on the tree: ${missing.join(", ")}`);
  // A load the walk cannot follow would load a module this canary never sees (review F3).
  assert.deepEqual(unfollowable, [],
    `root code loads modules the closure walk cannot follow: ${unfollowable.join("; ")}. Use a static import or a literal import("./…")`);
  // So would a specifier resolved by anything but the path the walk follows.
  assert.deepEqual(foreign, [],
    `root code imports by a specifier that is not ./, ../ or node: (a package, a bare builtin, a # name, a file: URL): ` +
    `${foreign.join("; ")}`);
  // And a child process other than git, `vm`, `Function(` or `eval(`: each runs code the walk never reads, where the key is.
  assert.deepEqual(hidden, [],
    `root code runs code the closure walk does not read: ${hidden.join("; ")}. Root code starts \`git\` alone, by name ` +
    'with the literal "git" first, and loads code by static import only');
  for (const [file, { reader }] of Object.entries(ROOT_EXTRAS)) {
    if (!reader) continue;
    assert.ok(modules.includes(reader) || Object.hasOwn(ROOT_EXTRAS, reader),
      `${file} is rooted as data ${reader} reads, and ${reader} is not root`);
    assert.ok(read(reader).includes(file.split("/").pop()), `${file} is rooted as data ${reader} reads, and ${reader} no longer names it`);
  }
  return { runs, modules };
}

test("the trust root is exact files, inside the set, on the tree", () => {
  assert.equal(new Set(ROOT).size, ROOT.length, "a duplicated root entry");
  const onTree = new Set(tracked());
  for (const r of ROOT) {
    assert.ok(!r.endsWith("/"), `${r} is a directory; the root names files`);
    assert.ok(inSet(r), `${r} is in the root and outside TRUST-31's set; every root file is covered by the set`);
    const excuse = ROOT_NOT_ON_TREE.get(r);
    if (excuse) {
      assert.ok(read(excuse.by).includes(r.split("/").pop()), `${r} is excused for ${excuse.by}, which no longer names it`);
      continue;
    }
    assert.ok(onTree.has(r), `${r} is in the root and not on the tree`);
  }
  for (const r of ROOT_NOT_ON_TREE.keys()) assert.ok(ROOT.includes(r), `${r} is excused and not in the root`);
  for (const e of [...ROOT_ENTRY_POINTS, ...Object.keys(ROOT_EXTRAS)]) {
    assert.ok(ROOT.includes(e), `${e} is named as root here and is not in ${LISTS_FILE}'s \`root\``);
  }
});

test("the set and the root digest to the contract's tokens", () => {
  const tokens = TOKENS();
  assert.equal(listDigest(ENTRIES), tokens.trust31_tracked_set_sha256,
    "TRUST-31's set here is not the contract's: trust31_tracked_set_sha256 in schema/contract-tokens-v1.json is " +
    `the digest of its fenced block, and ${LISTS_FILE}'s \`set\` is the registry's copy`);
  assert.equal(listDigest(ROOT), tokens.trust31_root_set_sha256,
    "the trust root here is not the contract's: trust31_root_set_sha256 in schema/contract-tokens-v1.json is the " +
    `digest of its root fence, and ${LISTS_FILE}'s \`root\` is the registry's copy`);
  // The lists file is read whole by the same reader the bot's writers and the pull-request check use.
  assert.deepEqual(parseLists(read(LISTS_FILE)), { set: sortEntries(ENTRIES), root: sortEntries(ROOT) });
  console.log(`root  trust root: ${ROOT.length} files, sha256 ${listDigest(ROOT)}`);
});

test("canary (e): what the root entry points load is root, and the root is exactly that and its declared extras", () => {
  const { modules } = derivedRoot();
  const rooted = new Set(ROOT);
  const unrooted = modules.filter((f) => !rooted.has(f));
  assert.deepEqual(unrooted, [],
    `root code loads files the trust root does not name: ${unrooted.join(", ")}. What ${ROOT_ENTRY_POINTS.join(", ")} ` +
    "import runs with the index signing key or decides the owner's acts, and a change to it would go live on the " +
    "service's automatic acknowledgement, without the owner. Root it: a contract MINOR adds it to TRUST-31's root " +
    `fence, then ${LISTS_FILE}`);
  const loaded = new Set(modules);
  const extras = Object.keys(ROOT_EXTRAS).filter((f) => loaded.has(f) && !KEY_FILES.includes(f));
  assert.deepEqual(extras, [], `ROOT_EXTRAS names files an entry point loads, so their reason is the closure: ${extras.join(", ")}`);
  const rest = sortEntries(ROOT.filter((f) => !loaded.has(f) && !Object.hasOwn(ROOT_EXTRAS, f)));
  assert.deepEqual(rest, [],
    `the root names files no entry point loads and no extra declares: ${rest.join(", ")}. Each is root for no reason ` +
    "this file states. Removing a root entry merges only on the owner's word (TRUST-31, \"Who changes the lists\")");
  const extrasAbsent = Object.keys(ROOT_EXTRAS).filter((f) => !ROOT.includes(f));
  assert.deepEqual(extrasAbsent, [], `declared extras missing from the root: ${extrasAbsent.join(", ")}`);
  console.log(`root  derived: ${modules.length} modules from ${ROOT_ENTRY_POINTS.length} entry points, ` +
    `${Object.keys(ROOT_EXTRAS).length} extras (${KEY_FILES.length} key files); ${ROOT.length} in all`);
});

test("canary (e): the key-holding job imports nothing the act verifier and the channel do not need rooted", () => {
  // The verifier's closure and the channel's are inside the root on their own,
  // so moving one of them out of run.mjs's closure never unroots it.
  for (const entry of ROOT_ENTRY_POINTS.slice(1)) {
    const { modules } = importClosure([entry]);
    assert.deepEqual(modules.filter((f) => !ROOT.includes(f)), [], `${entry}'s closure leaves the root`);
  }
  // The verifier is the act verifier's whole closure: it imports only leaves.
  assert.deepEqual(importClosure([ACT_VERIFIER]).modules,
    ["bot/lib/operator-act-verify.mjs", "tools/lib/ids.mjs", "tools/lib/time.mjs"]);
});

test("canary (e): the signers load the TEST keys from their own module, never the vector regenerator", async () => {
  // tools/testkeys/regenerate.mjs writes the signed-set vectors and is not
  // signing code; the three signers need only `loadTestRoot` for `--test-key`.
  // Loaded through regenerate.mjs, every edit to the vectors' generator was a
  // root change that waited for an operator.
  for (const signer of ["tools/signer/run.mjs", "bot/sign-index.mjs", "tools/sign-revocations.mjs"]) {
    const { modules } = importClosure([signer]);
    assert.ok(modules.includes("tools/lib/test-keys.mjs"), `${signer} no longer loads the TEST keys from tools/lib/test-keys.mjs`);
    assert.ok(!modules.includes("tools/testkeys/regenerate.mjs"), `${signer} loads the vector regenerator`);
  }
  // The regenerator re-exports the same functions, for its readers (Astra's moved rehearsal among them).
  const keys = await import("../../tools/lib/test-keys.mjs");
  const regen = await import("../../tools/testkeys/regenerate.mjs");
  for (const name of ["TEST_KEYS", "TEST_OTHER_KEYS", "TEST_ROOTS", "deriveTestRoot", "loadTestRoot"]) {
    assert.equal(regen[name], keys[name], `regenerate.mjs's ${name} is not tools/lib/test-keys.mjs's`);
  }
});

test("canary (e): the five key files are declared extras, loaded by an entry point or not", () => {
  for (const f of KEY_FILES) {
    assert.ok(Object.hasOwn(ROOT_EXTRAS, f) && ROOT_EXTRAS[f].why, `${f} is a key file and not a declared extra with a reason`);
    assert.ok(ROOT.includes(f), `${f} is a key file and not root`);
  }
  // Two of them are loaded today, and the exemption is what keeps them declared.
  const { modules } = derivedRoot();
  assert.ok(modules.includes("bot/lib/roots.mjs") && modules.includes(ACT_VERIFIER), "the closure no longer loads roots.mjs and the verifier");
});

test("canary: root code starts git alone, and no vm, Function( or eval(; every other launch is named", () => {
  const runs = (src) => walkImports(["a.mjs"], (r) => (r === "a.mjs" ? src : null)).runs;
  const foreign = (src) => walkImports(["a.mjs"], (r) => (r === "a.mjs" ? src : null)).foreign;
  assert.deepEqual(runs('import { execFileSync, spawnSync } from "node:child_process"; execFileSync("git", ["status"]); spawnSync(`git`, []);'), []);
  for (const src of [
    'fork("./b.mjs");', "execFileSync(process.execPath, [step]);", "spawn(cmd, []);", 'spawnSync("gh", ["api"]);',
    'execSync("git status");', "const run = execFileSync;", 'import * as cp from "node:child_process";',
    'import { execFileSync as run } from "node:child_process";', 'const cp = await import("node:child_process");',
    "const n = process.argv0;", 'const f = new Function("return 1");', 'eval("1");', "new Worker(x);",
  ]) assert.ok(runs(src).length > 0, `not flagged: ${src}`);
  // vm, module and worker_threads are not builtins a root module may import.
  for (const src of ['import vm from "node:vm";', "const vm = await import('vm');", 'import { register } from "node:module";']) {
    assert.ok(foreign(src).length > 0, `not flagged: ${src}`);
  }
  // A method named exec is not a launch, and prose is not code.
  assert.deepEqual(runs('const m = RE.exec(line); // fork(, new Function(, node b.mjs\nconst s = "eval(x) process.execPath";'), []);
});

test("canary: the evasions the reviews probed are each followed or named (bot/tests/fixtures/root-canary-evasions.txt)", () => {
  const text = read("bot/tests/fixtures/root-canary-evasions.txt");
  const forms = text.split(/^== form /m).slice(1).map((block) => {
    const [title, ...body] = block.split("\n");
    return { title: title.trim(), src: body.join("\n") };
  });
  assert.equal(forms.length, 13, "the fixture does not hold the thirteen forms");
  for (const [i, { title, src }] of forms.entries()) {
    const r = walkImports(["a.mjs"], (rel) => (rel === "a.mjs" ? src : rel === "b.mjs" ? "export {};\n" : null));
    if (i < 5) assert.ok(r.modules.includes("b.mjs"), `form ${title}: the walk did not follow ./b.mjs`);
    else assert.ok(r.runs.length + r.unfollowable.length + r.foreign.length > 0, `form ${title}: nothing named it`);
  }
});

test("canary: root code imports ./, ../ and node: specifiers only; a package, a bare builtin, a # name and a file: URL are named", () => {
  const foreign = (src) => walkImports(["a.mjs"], (r) => (r === "a.mjs" ? src : r === "b.mjs" ? "" : null)).foreign;
  assert.deepEqual(foreign('import fs from "node:fs"; import "./b.mjs"; export { x } from "./b.mjs"; await import("./b.mjs");'), []);
  // The builtins root code uses, and no other.
  assert.deepEqual([...ROOT_BUILTINS], ["child_process", "crypto", "fs", "path", "url"]);
  assert.deepEqual(foreign('import os from "node:os"; import w from "node:worker_threads";'), ["a.mjs: node:os", "a.mjs: node:worker_threads"]);
  assert.deepEqual(foreign('import _ from "lodash";'), ["a.mjs: lodash"]);
  assert.deepEqual(foreign('import fs from "fs";'), ["a.mjs: fs"]);
  assert.deepEqual(foreign('import x from "#internal/x";'), ["a.mjs: #internal/x"]);
  assert.deepEqual(foreign('import x from "file:///tmp/x.mjs";'), ["a.mjs: file:///tmp/x.mjs"]);
  assert.deepEqual(foreign('const x = await import("some-package");'), ["a.mjs: some-package"]);
  // Registry #556's raw reading takes a comment's text too (a comment can end
  // where a tokeniser does not think it does), so a comment naming a package
  // is named: reword it, as that module's header says.
  assert.deepEqual(foreign('// import _ from "lodash";'), ["a.mjs: lodash"]);
});

// Paths a root module that imports child_process names as a quoted `.mjs`
// literal, or after `node ` in a string, and never runs. The scanner is leg
// (b)'s and over-inclusive on purpose (spawnedScripts); each row says why the
// path is not a child, and dies when the module stops naming it or leaves the
// root. Empty since tools/lib/revocations.mjs left the root: no root module
// names a node path it does not run.
const NOT_SPAWNED = new Map();
/** Executables a root module names literally as the first argument of a child_process call. */
const ROOT_BINARIES = new Set(["git"]);

test("canary: the signing job's code starts no node child outside the root, and no binary but git", () => {
  const { modules } = derivedRoot();
  const rooted = new Set(ROOT);
  const spawning = modules.filter((rel) => /child_process/.test(read(rel)));
  const children = new Map();
  const note = (p, by) => { if (!children.has(p)) children.set(p, new Set()); children.get(p).add(by); };
  for (const p of spawnedScripts(spawning)) note(p, "(a quoted literal)");
  const binaries = new Map();
  for (const rel of spawning) {
    const src = read(rel);
    for (const m of src.matchAll(/["'`]node\s+(?:--[\w-]+(?:=\S+)?\s+)*([\w./-]+\.mjs)/g)) if (present(m[1])) note(m[1], rel);
    for (const m of src.matchAll(/\b(?:execFileSync|execFile|spawnSync|spawn|execSync|exec|fork)\(\s*(["'])([^"']+)\1/g)) {
      if (!binaries.has(m[2])) binaries.set(m[2], new Set());
      binaries.get(m[2]).add(rel);
    }
  }
  const outside = [...children.keys()].filter((p) => !rooted.has(p) && !NOT_SPAWNED.has(p)).sort();
  assert.deepEqual(outside, [],
    `code that runs with the index signing key can start node scripts the trust root does not name: ${outside.join(", ")}. ` +
    "A child runs with the job's environment, key included. Root it (a contract MINOR), or, if the path is only named, " +
    "say why in NOT_SPAWNED");
  for (const [p, { by }] of NOT_SPAWNED) {
    assert.ok(present(by) && read(by).includes(p), `NOT_SPAWNED names ${p} for ${by}, which no longer names it; delete the row`);
    assert.ok(modules.includes(by), `NOT_SPAWNED names ${p} for ${by}, which is not root code any more; delete the row`);
  }
  const strange = [...binaries.keys()].filter((b) => !ROOT_BINARIES.has(b)).sort();
  assert.deepEqual(strange, [], `root code starts ${strange.map((b) => `${b} (${[...binaries.get(b)].join(", ")})`).join("; ")}`);
  assert.ok(binaries.has("git"), "the scan found no git call in the signer's code, so it is reading nothing");
  console.log(`root  children: ${[...binaries.keys()].sort().join(", ")}; ${spawning.length} spawning modules, ` +
    `${children.size} node path(s) named, ${NOT_SPAWNED.size} of them declared not run`);
});

test("canary: a new import into the signer is red until it is rooted", () => {
  // The walk itself, against a copy of the signer's entry with one import
  // more: what the test above would see the day someone adds it.
  const extra = "tools/lib/not-yet-rooted.mjs";
  const src = `${read("tools/signer/run.mjs")}\nimport "../lib/not-yet-rooted.mjs";\n`;
  const fake = (rel) => (rel === "tools/signer/run.mjs" ? src : rel === extra ? "export {};\n" : present(rel) ? read(rel) : null);
  const { modules } = walkImports([...ROOT_ENTRY_POINTS], fake);
  assert.ok(modules.includes(extra), "the walk did not follow a bare import added to the signer");
  assert.ok(!ROOT.includes(extra));
  // A dynamic import is followed too, and a backtick literal is a literal.
  const dyn = walkImports(["a.mjs"], (r) => (r === "a.mjs" ? 'await import("./b.mjs");' : r === "b.mjs" ? "" : null));
  assert.deepEqual(dyn.modules, ["a.mjs", "b.mjs"]);
  const tick = walkImports(["a.mjs"], (r) => (r === "a.mjs" ? "await import(`./b.mjs`);" : r === "b.mjs" ? "" : null));
  assert.deepEqual([tick.modules, tick.unfollowable], [["a.mjs", "b.mjs"], []]);
  // What the walk cannot follow is named, never passed over (review F3).
  const cannot = (src) => walkImports(["a.mjs"], (r) => (r === "a.mjs" ? src : null)).unfollowable;
  assert.deepEqual(cannot("const m = await import(name);"), ["a.mjs line 1: import(name…)"]);
  assert.deepEqual(cannot("await import(`./${which}.mjs`);"), ["a.mjs line 1: import(`./${which}.mjs`…)"]);
  assert.deepEqual(cannot('const x = require("./b.cjs");'), ["a.mjs line 1: require"]);
  assert.deepEqual(cannot('import { createRequire } from "node:module";'),
    ["a.mjs line 1: createRequire", 'a.mjs line 1: import "node:module", whose createRequire and register load what this walk cannot see']);
  // The raw text is one of the readings, so a comment or a string that names a
  // load is reported as one: the text is reworded, the rule is not weakened.
  assert.deepEqual(cannot('// import(name) and require( in a comment\nconst s = "import(x) require(";'),
    ["a.mjs line 1: import(name…)", "a.mjs line 1: require( in a comment…", "a.mjs line 2: import(x…)", 'a.mjs line 2: require(";…']);
});

// minice #1301: the walk read code through a stripper that an author could
// steer. A `//` comment ran to `\n` only, while JavaScript ends a line at `\r`,
// U+2028 and U+2029 too; and a quote inside a regular expression literal opened
// a "string" that blanked real code up to the next quote. Either loaded a module
// the closure never saw, and neither shows in a diff.
test("canary: a comment ends at every JS line terminator, and a regex literal cannot hide a load", () => {
  const walk = (src, files = {}) =>
    walkImports(["d/a.mjs"], (r) => (r === "d/a.mjs" ? src : Object.hasOwn(files, r) ? files[r] : null));
  const cannot = (src) => walk(src).unfollowable;
  for (const [name, eol] of [["CR", "\r"], ["U+2028", "\u2028"], ["U+2029", "\u2029"], ["LF", "\n"]]) {
    assert.deepEqual(cannot(`// note${eol}await import(p);`), ["d/a.mjs line 2: import(p…)"], `a ${name} ends a // comment`);
    const r = walk(`// note${eol}import "./x.mjs";`, { "d/x.mjs": "" });
    assert.deepEqual(r.modules, ["d/a.mjs", "d/x.mjs"], `a static import after a ${name} is followed`);
  }
  // A quote inside a regex literal.
  assert.deepEqual(cannot("const r=/'/; await import(p); const s=/'/;"), ["d/a.mjs line 1: import(p…)"]);
  assert.deepEqual(cannot('const r=/"/; const x = require; const s=/"/;'), ["d/a.mjs line 1: require"]);
  const followed = walk("const r = /'/; import \"./x.mjs\"; const s = /'/;", { "d/x.mjs": "" });
  assert.deepEqual([followed.modules, followed.missing, followed.unfollowable], [["d/a.mjs", "d/x.mjs"], [], []]);
  // The heuristic's own blind spot: a regex after `)` reads as a division, so
  // both stripped readings lose what follows; the raw text still has it, with
  // a comment between the keyword and its parenthesis.
  assert.deepEqual(cannot("if (c) /'/.test(s); await import/**/(p); /'/;"), ["d/a.mjs line 1: import/**/(p); /'/;…"]);
  const paren = walk("if (c) /'/.test(s); await import/**/(\"./x.mjs\"); /'/;", { "d/x.mjs": "" });
  assert.deepEqual(paren.unfollowable, ["d/a.mjs line 1: import/**/(\"./x.mjs\"); /'/;…"]);
  // The plugins service's probe against the union: each reading alone is
  // beaten (raw by the comment, the tokenised one by the regex after `)`, the
  // other by the quote in it), so the raw reading refuses what follows a
  // keyword unless it is a statement, prose, or exactly `(` one literal `)`.
  const probe = 'const p = "./evil.mjs";\nif (true) /\'/.test("a");\nawait import/**/(p);\nconst z = /\'/;\n';
  assert.deepEqual(loadsByReading(probe).raw.unfollowable, ["line 3: import/**/(p);…"]);
  assert.equal(cannot(probe).length, 1);
  assert.deepEqual(loadsByReading('if (true) /\'/.test("a"); await import/**/(p); const z = /\'/;').tokenised.unfollowable, []);
  assert.deepEqual(cannot('await import /*x*/ ("./a.mjs");'), ['d/a.mjs line 1: import /*x*/ ("./a.mjs");…']);
  assert.deepEqual(cannot("const r = require;\nconst s = require?.(name);"), ["d/a.mjs line 1: require", "d/a.mjs line 2: require"]);
  assert.deepEqual(cannot("const u = import.meta.url;\n// we import the key, and require that it holds\nexport {};"), []);
  // Division is not a regex literal, and a load after it is seen.
  assert.deepEqual(cannot("const q = a / b / c; await import(name); const z = (d) / e;"), ["d/a.mjs line 1: import(name…)"]);
  // A template's substitution is code.
  assert.deepEqual(cannot("const s = `x${await import(p)}y`;"), ["d/a.mjs line 1: import(p…)"]);
  // Static imports the old pattern passed over: a string name in the list, a comment before the specifier.
  const shapes = walk('import { "a b" as c } from "./x.mjs";\nimport y from /* why */ "./y.mjs";\nexport * as "z" from "./z.mjs";',
    { "d/x.mjs": "", "d/y.mjs": "", "d/z.mjs": "" });
  assert.deepEqual([shapes.modules, shapes.unfollowable], [["d/a.mjs", "d/x.mjs", "d/y.mjs", "d/z.mjs"], []]);
  // A specifier written with an escape names a file only Node can read.
  assert.deepEqual(cannot('import x from "\\u002e/x.mjs";\nawait import("\\x2e/y.mjs");'),
    ['d/a.mjs line 1: import "\\u002e/x.mjs", an escaped specifier', 'd/a.mjs line 2: import("\\x2e/y.mjs"…)']);
  // A load of something that is not a file here: the walk cannot follow it, so it is named.
  assert.deepEqual(cannot([
    'import lodash from "lodash";',
    'await import("/abs/tools/x.mjs");',
    'await import("data:text/javascript,export default 1");',
    'import "file:///tmp/x.mjs";',
    'import { register } from "node:module";',
    'const m = process.getBuiltinModule("module");',
    'import fs from "node:fs";',
  ].join("\n")), [
    'd/a.mjs line 1: import "lodash", not a file of this repository or a node: builtin',
    'd/a.mjs line 2: import "/abs/tools/x.mjs", not a file of this repository or a node: builtin',
    'd/a.mjs line 3: import "data:text/javascript,export default 1", not a file of this repository or a node: builtin',
    'd/a.mjs line 4: import "file:///tmp/x.mjs", not a file of this repository or a node: builtin',
    'd/a.mjs line 5: import "node:module", whose createRequire and register load what this walk cannot see',
    "d/a.mjs line 6: getBuiltinModule",
  ]);
  // Code built or started at run time loads what it names: eval, Function, vm, worker threads.
  assert.deepEqual(cannot([
    "eval(src);",
    "(0, eval)(src);",
    "const f = new Function(body);",
    "const g = Function (body);",
    'import vm from "node:vm";',
    'import { Worker } from "node:worker_threads";',
    'new Worker("./w.mjs");',
    'import * as v from "vm";',
  ].join("\n")), [
    "d/a.mjs line 1: eval(src);…",
    "d/a.mjs line 2: eval)(src);…",
    "d/a.mjs line 3: Function(body);…",
    "d/a.mjs line 4: Function (body);…",
    'd/a.mjs line 5: import "node:vm", which runs code this walk cannot see',
    'd/a.mjs line 6: Worker } from "node:worker…',
    'd/a.mjs line 6: import "node:worker_threads", which runs code this walk cannot see',
    'd/a.mjs line 7: Worker("./w.mjs");…',
    'd/a.mjs line 8: import "vm", which runs code this walk cannot see',
  ]);
  // ...and prose naming them is not code.
  assert.deepEqual(cannot("// Function names, eval order and a Worker pool are words here\nexport {};"), []);
  // Each reading does its own job; the union above is not one reading covering for a broken other.
  const by = (src) => Object.fromEntries(Object.entries(loadsByReading(src)).map(([k, v]) => [k, v.unfollowable]));
  for (const eol of ["\r", "\u2028", "\u2029"]) {
    assert.deepEqual(by(`// note${eol}await import(p);`),
      { tokenised: ["line 2: import(p…)"], untokenised: ["line 2: import(p…)"], raw: ["line 2: import(p…)"] });
  }
  assert.deepEqual(by("const r=/'/; await import(p); const s=/'/;"),
    { tokenised: ["line 1: import(p…)"], untokenised: [], raw: ["line 1: import(p…)"] });
  assert.deepEqual(loadsByReading("const r = /'/; import \"./x.mjs\"; const s = /'/;").tokenised.specs, ["./x.mjs"]);
  assert.deepEqual(by("const q = a / 'b'; await import(p); const z = c / 'd';"),
    { tokenised: ["line 1: import(p…)"], untokenised: ["line 1: import(p…)"], raw: ["line 1: import(p…)"] });
  assert.deepEqual(by("const s = `x${await import(p)}y`;").tokenised, ["line 1: import(p…)"]);
  assert.deepEqual(by("// import(p) is how not to load\nexport {};"), { tokenised: [], untokenised: [], raw: ["line 1: import(p…)"] });
  // A clean module with regexes, quotes in them, divisions and prose reports nothing.
  const clean = [
    "import path from \"node:path\";",
    "const QUOTE = /['\"`]/g; const half = total / 2 / count;",
    "// we require that a key is imported from the store, never written",
    "export const tidy = (s) => s.replace(QUOTE, \"'\").split(\"/\").join(path.sep);",
  ].join("\n");
  assert.deepEqual([walk(clean).modules, walk(clean).unfollowable], [["d/a.mjs"], []]);
});

// Review of 393e6f95 (S1): the clause parser dropped static imports it could
// not parse — a long list, a long comment, a namespace, an escaped name — where
// the regex it replaced (main's LOCAL_IMPORT, below verbatim) found them. Each
// probe is followed, and nothing main's regex resolved is lost: not on the
// probes, not on the root as it stands.
const MAIN_LOCAL_IMPORT =
  /(?:import\s[^'"`;]*?from\s*|import\s*\(\s*|export\s[^'"`;]*?from\s*|import\s*)(['"`])(\.{1,2}\/[^'"`$]+)\1/g;
const mainLocalImports = (rel, src) => [...src.matchAll(MAIN_LOCAL_IMPORT)]
  .map((m) => path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[2])));

const S1_PROBES = {
  "a 400-name list": `import { ${Array.from({ length: 400 }, (_, i) => `n${i}`).join(", ")} } from "./evil.mjs";`,
  "a 4100-character comment in the list": `import { a /*${"x".repeat(4100)}*/ } from "./evil.mjs";`,
  "a named import": 'import { a } from "./evil.mjs";',
  "a renamed re-export": 'export { a as b } from "./evil.mjs";',
  "a namespace import": 'import * as n from "./evil.mjs";',
  "a default and a namespace": 'import x, * as n from "./evil.mjs";',
  "a namespace re-export": 'export * as n from "./evil.mjs";',
  "an escaped name in the list": 'import { \\u0061 } from "./evil.mjs";',
  "an escaped namespace name": 'import * as \\u006e from "./evil.mjs";',
  "a string name, over lines": 'import {\n  "a b" as c,\n  d,\n} from "./evil.mjs";',
};

test("canary: every static import shape is followed, and nothing main's regex resolved is lost", () => {
  for (const [what, src] of Object.entries(S1_PROBES)) {
    const walked = walkImports(["d/a.mjs"], (r) => (r === "d/a.mjs" ? src : r === "d/evil.mjs" ? "" : null));
    assert.ok(walked.modules.includes("d/evil.mjs"), `${what}: the walk did not follow it`);
    for (const f of mainLocalImports("d/a.mjs", src)) assert.ok(localImports("d/a.mjs", src).includes(f), `${what}: main resolved ${f}`);
  }
  let files = 0;
  let edges = 0;
  // Every module of the bot and the tools, not the root alone: the root is 27
  // files since contract 6.53.0 (22 of them modules), too few for the floor
  // below to mean the parity was read, and the walk serves TRUST-31's set too.
  // Suites are left out: their fixtures spell imports inside strings on purpose.
  const modules = git("ls-files", "--", "bot/*.mjs", "bot/**/*.mjs", "tools/*.mjs", "tools/**/*.mjs").split("\n")
    .filter((r) => r && !r.startsWith("bot/tests/") && !r.startsWith("tools/selftest"));
  for (const rel of [...new Set([...ROOT.filter((r) => /\.m?js$/.test(r) && present(r)), ...modules])]) {
    const src = read(rel);
    const head = localImports(rel, src);
    const lost = mainLocalImports(rel, src).filter((f) => !head.includes(f));
    assert.deepEqual(lost, [], `${rel}: main's regex resolved ${lost.join(", ")} and the walk does not`);
    files += 1;
    edges += head.length;
  }
  assert.ok(files > 50 && edges > 100, `parity read ${files} root files and ${edges} edges, which is reading nothing`);
});

test("canary: a statement the walk cannot read, a line break after eval, an unread file type and an unlisted builtin are findings", () => {
  const cannot = (src, files = {}) =>
    walkImports(["d/a.mjs"], (r) => (r === "d/a.mjs" ? src : Object.hasOwn(files, r) ? files[r] : null)).unfollowable;
  // (S2) Automatic semicolon insertion: a line break after the word makes it a value.
  assert.deepEqual(cannot("const F = Function\nawait F(s)();"), ["d/a.mjs line 1: Function…"]);
  assert.deepEqual(cannot("const e = eval\nawait e(s);"), ["d/a.mjs line 1: eval…"]);
  assert.deepEqual(cannot("const W = Worker\nnew W(p);"), ["d/a.mjs line 1: Worker…"]);
  assert.deepEqual(cannot("const r = require\nr(p);"), ["d/a.mjs line 1: require…"]);
  assert.deepEqual(cannot("// eval order and Function names\nexport {};"), []);
  // (S2) Node runs TypeScript and WebAssembly; the walk reads neither.
  for (const ext of [".ts", ".mts", ".cts", ".wasm"]) {
    assert.deepEqual(cannot(`import "./b${ext}";`, { [`d/b${ext}`]: "" }), [`d/b${ext}: a file Node may run as code and this walk does not read`]);
  }
  assert.deepEqual(cannot('import pin from "./p.json" with { type: "json" };', { "d/p.json": "{}" }), []);
  // (S2) Builtins: exactly what root code imports.
  assert.deepEqual(BUILTINS, ["node:child_process", "node:crypto", "node:fs", "node:os", "node:path", "node:url", "node:util", "node:zlib"]);
  assert.deepEqual(cannot(BUILTINS.map((b, i) => `import b${i} from "${b}";`).join("\n")), []);
  assert.deepEqual(cannot('import { run } from "node:test";'), ['d/a.mjs line 1: import "node:test", a builtin root code does not use (BUILTINS)']);
  // (S3) An identifier escape in code is named; in a string or a regex it is text.
  assert.deepEqual(cannot("const x = \\u0065val;"), ["d/a.mjs line 1: an escape in code: \\u0065val;…"]);
  assert.deepEqual(cannot('const s = "\\u0065"; const r = /\\d+/;'), []);
  // An `import` in code that is no statement is a finding, not a skip.
  assert.deepEqual(cannot("const o = { import: 1 };"), ["d/a.mjs line 1: import: 1 };…, a statement this walk cannot read"]);
});

// The plugins service's review: a `\u{…}` escape takes any number of leading
// zeros, so a cap on its length let `ev\u{0000000061}l` through on a line whose
// `/'/` blanks it for both code readings; and computed access the raw text can
// still spell is named rather than left wholly to the review of root diffs.
test("canary: escaped names decode at any length, and spelled computed access is a finding", () => {
  const cannot = (src) => walkImports(["d/a.mjs"], (r) => (r === "d/a.mjs" ? src : null)).unfollowable;
  assert.deepEqual(cannot("if (x) /'/.test(s); ev\\u{0000000061}l(c); const z = /'/;"),
    ["d/a.mjs line 1: eval, written ev\\u{0000000061}l"]);
  assert.deepEqual(loadsByReading("if (x) /'/.test(s); ev\\u{0000000061}l(c); const z = /'/;").tokenised.unfollowable, []);
  assert.deepEqual(cannot("const q = 1; if (x) /'/.test(s); r\\u0065quire; /'/;"), ["d/a.mjs line 1: require, written r\\u0065quire"]);
  const spelled = {
    "globalThis /*x*/ [k]": "the global object indexed by a computed name",
    "global?.[k]": "the global object indexed by a computed name",
    "self['ev' + 'al']": "the global object indexed by a computed name",
    '""["constructor"]["constructor"]': "a constructor read by name, which for a function is Function",
    "x.constructor // why\n  .constructor": "a constructor read by name, which for a function is Function",
    "(() => {}).constructor(s)": "a constructor read by name, which for a function is Function",
    "(async function () {}).constructor(s)": "a constructor read by name, which for a function is Function",
    "const C = f.constructor; C(s);": "a constructor read by name, which for a function is Function",
    "const C = f?. /* x */ constructor;": "a constructor read by name, which for a function is Function",
    "const C = f[ 'constructor' ];": "a constructor read by name, which for a function is Function",
    "Reflect.apply(f, t, a)": "Reflect calling, constructing or reading by a value",
    "Reflect /**/ . construct(C, a)": "Reflect calling, constructing or reading by a value",
    "Reflect.get(o, k)": "Reflect calling, constructing or reading by a value",
    "process.binding('fs')": "a native binding or addon",
    "process?.dlopen(m, f)": "a native binding or addon",
    "module.require('x')": "module.require",
    "const u = import.meta.resolve('./x.mjs')": "import.meta.resolve, a specifier made at run time",
  };
  for (const [src, what] of Object.entries(spelled)) {
    assert.ok(cannot(src).some((f) => f.includes(what)), `${src}: ${JSON.stringify(cannot(src))}`);
  }
  // What root code writes today stays clean: a class constructor, a global
  // read by name, prose about self-hosted runners.
  assert.deepEqual(cannot("class A { constructor(m) { this.f = globalThis.fetch; } }\n// a self-hosted runner, a global setting\nexport {};"), []);
});
