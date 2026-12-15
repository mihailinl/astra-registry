// The coverage canary's own canaries (registry plan M-T1.5).
//
// Every case here is a real git repository built in a temp directory, because
// both rules under test read HISTORY and nothing about history can be faked in
// process: the walk's start is the commit that added the tool, the trigger for
// a delist is the difference between a file's parent and its child, and the
// clearing trailer is on a later commit than the one it clears. A fixture that
// stubbed git would be a fixture that tested the stub.
//
// Two kinds of assertion, and the second kind is the point:
//
//   - that a clean repository is GREEN. Three of these, and they are the ones
//     that catch a rule which has become a rule about nothing: an author
//     README with an e-mail in it, a listing created unlisted, a commit that
//     carries its own exemption;
//   - that a dirty one is RED, with the code named. A rule nobody has watched
//     say no is a rule nobody knows works.
//
// The PRIV-2 block is the one to read if you are here to change
// `tools/priv-scan.mjs`. It holds the pair that is the whole argument for an
// allowlist: the SAME string, `usr_a1b2c3`, in a member nobody declared and in
// `plugin_id`. The first is red and the second is green, and no pattern over
// the value can tell them apart — which is why there is no pattern over the
// value.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cleanEnv, fixtureEnv } from "../../tools/lib/git-env.mjs";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test, { after } from "node:test";
import { isDeepStrictEqual } from "node:util";

import {
  BADGE_RULE_TOKEN, HISTORY_FLOOR as MOD_HISTORY_FLOOR, UNLISTED_FLOOR, badgeNarrowing, parseExempt,
  run as coverage,
} from "../../tools/moderation-coverage.mjs";
import {
  DOCUMENT_MEMBERS, HISTORY_FLOOR as PRIV_HISTORY_FLOOR, ROLLOUT_MARKER_RE, classify as privClassify, run as privScan,
  scanDocument, shapeFindings, withoutAuthorship, withoutUuidTrailers,
} from "../../tools/priv-scan.mjs";
import { TRAILERS, UUID_OK_TRAILERS, trailerLine } from "../lib/decisions.mjs";
import { isTime } from "../../tools/lib/time.mjs";
import { ADVISORY_BASE, DOC as DOCS_DOC, run as docsRule } from "../../tools/coverage/docs-advisory-url.mjs";
import { NAMED as ROLL47_NAMED, PROMISES as ROLL47_PROMISES, run as roll47Rule } from "../../tools/coverage/roll47-promises.mjs";
import { KEEPALIVE, run as keepaliveRule } from "../../tools/coverage/keepalive-age.mjs";
import {
  AP7_LANDED, ASTRAPLUGINS_URL, astraPluginsRemote, loadPolicyReserved,
  parseReservedIdsYaml, repoSlug, run as mirrorRule,
} from "../../tools/coverage/reserved-id-mirror.mjs";
import {
  EXAMPLE_RE, pluginId, run as examplesRule,
} from "../../tools/coverage/examples-staging-id.mjs";
import { stagingListingId } from "../../tools/lib/reserved.mjs";
import { compareTree, expectationProblems, workflowJobs } from "../../tools/lib/settings.mjs";
import { githubGetter, localWorkflows, run as settingsRun } from "../../tools/coverage/settings.mjs";
import { mergeOwnChanges } from "../../tools/coverage/git.mjs";
import { RULES, outstandingActs, ruleNames } from "../../tools/coverage/rules.mjs";
import {
  CUTOVER as NIC_CUTOVER, ISSUE_TRIGGERS, WORKFLOW_FLOOR as NIC_FLOOR, cutoverStamp, run as noIssueChannel, triggersOf as nicTriggers,
} from "../../tools/coverage/no-issue-channel.mjs";
import { run as drainAge, SEEN as DRAIN_SEEN } from "../../tools/coverage/drain-age.mjs";
import { compose } from "../../tools/coverage-verdict.mjs";
import { CHECKS } from "../lib/alert-checks.mjs";

const REPO = path.resolve(import.meta.dirname, "..", "..");
const tmpRoots = [];

after(() => {
  for (const dir of tmpRoots) fs.rmSync(dir, { recursive: true, force: true });
});

// ── the fixture builder ─────────────────────────────────────────────────────

function fixture(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `astra-coverage-${name}-`));
  tmpRoots.push(dir);
  const g = (...args) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", env: fixtureEnv(dir) });
  g("init", "-q", "-b", "main");
  g("config", "user.name", "Fixture");
  g("config", "user.email", "fixture@example.invalid");
  g("config", "commit.gpgsign", "false");
  const api = {
    dir,
    git: g,
    write(rel, content) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, typeof content === "string" ? content : `${JSON.stringify(content, null, 2)}\n`);
      return api;
    },
    remove(rel) { fs.rmSync(path.join(dir, rel), { force: true }); return api; },
    commit(message) { g("add", "-A"); g("commit", "-q", "--allow-empty", "-m", message); return api; },
    branch(name) { g("checkout", "-q", "-b", name); return api; },
    checkout(ref) { g("checkout", "-q", ref); return api; },
    /**
     * `git merge --no-ff --no-commit`, conflicts and all: the caller writes
     * the resolution and `commit()`s it, which is how a merge gets changes of
     * its own. Exit 1 is a conflict, which is the point; anything else throws.
     */
    startMerge(ref) {
      try {
        execFileSync("git", ["-C", dir, "merge", "--no-ff", "--no-commit", ref], { stdio: "pipe", env: fixtureEnv(dir) });
      } catch (e) {
        if (e.status !== 1) throw e;
      }
      return api;
    },
    head: () => g("rev-parse", "HEAD").trim(),
    /**
     * The commit that introduces both tools, so both walks have a start — and
     * M-T5.8's badge rule too, whose start is the first commit in which the
     * walk's file carries `BADGE_RULE_TOKEN`.
     */
    landTools() {
      api.write("tools/moderation-coverage.mjs", `// the real one lives in the repository\n// ${BADGE_RULE_TOKEN}\n`);
      api.write("tools/priv-scan.mjs", "// the real one lives in the repository\n");
      api.commit("land the coverage tools");
      return api;
    },
  };
  return api;
}

const listing = (id, extra = {}) => ({
  schema: "astra.registry.plugin/1", id, name: id, summary: `${id} does a thing`,
  license: "MIT", source: { kind: "github", repo: `someone/${id}` }, added_at: "2026-09-01", ...extra,
});

const entry = (date, plugin, action, extra = {}) => ({
  date, action, plugin,
  reason: "A reason long enough to be a reason and short enough to be read by a person.",
  ...extra,
});

const mod = (repoDir, opts = {}) => coverage(repoDir, { historyFloor: 0, unlistedFloor: 0, ...opts });
const priv = (repoDir, opts = {}) => privScan(repoDir, { historyFloor: 0, ...opts });

const codesOf = (r) => r.codes.join(" ");

// ── the floors, first, because every case below is a loop over a set ────────

test("the floors are the numbers measured on the real repository, not zero", () => {
  // These two constants are what stops a truncated checkout and a moved
  // `plugins/` directory from reading as a clean bill of health, and they are
  // exactly the kind of number that gets lowered to make a red run go away.
  assert.ok(UNLISTED_FLOOR >= 6, `the unlisted floor is ${UNLISTED_FLOOR}; six listings were unlisted on 2026-09-19`);
  assert.ok(MOD_HISTORY_FLOOR >= 228, `the coverage history floor is ${MOD_HISTORY_FLOOR}; there were 228 commits on 2026-09-19`);
  assert.ok(PRIV_HISTORY_FLOOR >= 228, `the priv-scan history floor is ${PRIV_HISTORY_FLOOR}; there were 228 commits on 2026-09-19`);
});

test("the real repository still holds the six unlisted listings the floor counts", () => {
  const dir = path.join(REPO, "plugins");
  const unlisted = fs.readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .filter((e) => {
      const f = path.join(dir, e.name, "plugin.json");
      return fs.existsSync(f) && JSON.parse(fs.readFileSync(f, "utf8")).unlisted === true;
    });
  assert.ok(unlisted.length >= UNLISTED_FLOOR,
    `${unlisted.length} unlisted listing(s) in plugins/, and the floor is ${UNLISTED_FLOOR}`);
});

test("a shallow or truncated checkout is red, and never green about what it did not see", () => {
  const f = fixture("shallow").write("plugins/a/plugin.json", listing("a")).commit("one").landTools();
  const r = coverage(f.dir, { mode: "commits" });     // the real floor, 228, against a 2-commit fixture
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /MOD_HISTORY_FLOOR/);
});

// ── state mode ──────────────────────────────────────────────────────────────

test("an unlisted listing with no delist entry is red, and with one is green", () => {
  const f = fixture("state-delist")
    .write("plugins/a/plugin.json", listing("a", { unlisted: true }))
    .commit("delist a")
    .landTools();
  const red = mod(f.dir, { mode: "state" });
  assert.equal(red.status, "red");
  assert.match(codesOf(red), /MOD_UNLISTED_UNLOGGED/);
  assert.deepEqual(red.ids, ["a"]);

  f.write("bot/moderation/2026-09-01-a-delist.json", entry("2026-09-01", "a", "delist")).commit("log it");
  assert.equal(mod(f.dir, { mode: "state" }).status, "green");
});

test("a relist after the delist makes the listing's unlisted flag unaccounted for again", () => {
  // MOD-39's own wording: "a `delist` entry with no later `relist`". Without
  // the ordering, a plugin delisted, relisted and delisted again is covered by
  // the first entry for ever.
  const f = fixture("state-relist")
    .write("plugins/a/plugin.json", listing("a", { unlisted: true }))
    .write("bot/moderation/2026-09-01-a-delist.json", entry("2026-09-01", "a", "delist"))
    .commit("delist and log")
    .landTools();
  assert.equal(mod(f.dir, { mode: "state" }).status, "green");

  f.write("bot/moderation/2026-09-05-a-relist.json", entry("2026-09-05", "a", "relist")).commit("relist, on paper only");
  const r = mod(f.dir, { mode: "state" });
  assert.equal(r.status, "red", "the log says relisted and the listing is still unlisted");
  assert.match(codesOf(r), /MOD_UNLISTED_UNLOGGED/);
});

test("(f) the staging listing created unlisted is green", () => {
  // MOD-16's reserved id is created unlisted on purpose and is never a
  // takedown. Without the exemption, M-T2.1's own task turns this canary red
  // on the day it lands.
  const f = fixture("state-staging")
    .write("policy/reserved-ids.json", { staging_listing_id: "astra-path-test" })
    .write("plugins/astra-path-test/plugin.json", listing("astra-path-test", { unlisted: true }))
    .commit("the staging listing")
    .landTools();
  assert.equal(mod(f.dir, { mode: "state" }).status, "green");
});

test("a yanked version is covered by a yank entry or by an author-action record, and by nothing else", () => {
  const f = fixture("state-yank")
    .write("plugins/a/plugin.json", listing("a"))
    .write("plugins/a/versions/1.0.0.json", { version: "1.0.0", yanked: true })
    .commit("yank 1.0.0")
    .landTools();
  const red = mod(f.dir, { mode: "state" });
  assert.equal(red.status, "red");
  assert.match(codesOf(red), /MOD_YANKED_UNLOGGED/);

  // FLOW-79's `A_YANK`, compiled to an author-action record.
  f.write("log/decisions/2026/09/abc.json", {
    schema: "astra.registry.decision/1", decision_id: "abc", decided_at: "2026-09-02T00:00:00Z",
    actor: "author", trigger: "moderation", plugin_id: "a", version: "1.0.0",
    repo: "someone/a", state: "yanked", reasons: ["A_YANK"], category: "author_request",
  }).commit("the author yanked it from the panel");
  assert.equal(mod(f.dir, { mode: "state" }).status, "green");
});

// ── commit mode ─────────────────────────────────────────────────────────────

test("(b) an uncovered yanked commit is red, and a later Moderation-Exempt naming its SHA clears it", () => {
  const f = fixture("walk-yank")
    .write("plugins/a/plugin.json", listing("a"))
    .write("plugins/a/versions/1.0.0.json", { version: "1.0.0" })
    .commit("list a")
    .landTools();

  f.write("plugins/a/versions/1.0.0.json", { version: "1.0.0", yanked: true }).commit("yank it, quietly");
  const bad = f.head();
  const red = mod(f.dir, { mode: "commits" });
  assert.equal(red.status, "red");
  assert.match(codesOf(red), /MOD_COMMIT_UNCOVERED/);
  assert.ok(red.hexes.includes(bad), "the verdict names the commit, which is what an operator needs to clear it");

  f.commit(`unrelated work\n\nModeration-Exempt: ${bad}: operator: a release script error, reverted, no user was served it`);
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");
});

test("(c) a commit that carries its own trailer is green", () => {
  const f = fixture("walk-selfexempt")
    .write("plugins/a/plugin.json", listing("a"))
    .commit("list a")
    .landTools();
  f.write("plugins/a/plugin.json", listing("a", { unlisted: true }))
    .commit("delist a\n\nModeration-Exempt: operator: taken down by hand during an incident, logged in the runbook");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");
});

test("a delist in the same commit as its log entry is green, and without it red", () => {
  const f = fixture("walk-delist")
    .write("plugins/a/plugin.json", listing("a"))
    .commit("list a")
    .landTools();
  f.write("plugins/a/plugin.json", listing("a", { unlisted: true })).commit("delist a");
  assert.match(codesOf(mod(f.dir, { mode: "commits" })), /MOD_COMMIT_UNCOVERED/);

  // The honest repair: write the entry that was owed. It clears the walk too,
  // because MOD-46's second path is a matching retro log entry.
  f.write("bot/moderation/2026-09-02-a-delist.json", entry("2026-09-02", "a", "delist")).commit("the entry that was owed");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");
});

test("a relist without a relist entry is red, and a moderation commit that writes one is green (review of #521)", () => {
  // A publication never removes `unlisted` (publicationUnlisted); a commit
  // that does without the entry is a defect or a hand edit, and leaves the
  // transparency log calling a listed plugin withdrawn.
  const f = fixture("walk-relist")
    .write("plugins/a/plugin.json", listing("a", { unlisted: true }))
    .write("bot/moderation/2026-09-01-a-delist.json", entry("2026-09-01", "a", "delist"))
    .commit("a, delisted with its entry")
    .landTools();
  f.write("plugins/a/plugin.json", listing("a")).commit("registry: publish (plugins ingest)");
  const red = mod(f.dir, { mode: "commits" });
  assert.match(codesOf(red), /MOD_COMMIT_UNCOVERED/);
  assert.match(JSON.stringify(red), /relisted a/);

  const g = fixture("walk-relist-logged")
    .write("plugins/a/plugin.json", listing("a", { unlisted: true }))
    .write("bot/moderation/2026-09-01-a-delist.json", entry("2026-09-01", "a", "delist"))
    .commit("a, delisted with its entry")
    .landTools();
  g.write("plugins/a/plugin.json", listing("a"))
    .write("bot/moderation/2026-09-03-a-relist.json", entry("2026-09-03", "a", "relist", { category: "error" }))
    .commit("registry: moderation (M_RELIST)");
  assert.equal(mod(g.dir, { mode: "commits" }).status, "green");
});

test("a listing CREATED unlisted is not a delist", () => {
  // Reading only the child would make every new unlisted listing look like an
  // unlogged takedown, which is what an operator does when they land a plugin
  // they are not ready to serve.
  const f = fixture("walk-created-unlisted").write("plugins/a/plugin.json", listing("a")).commit("seed").landTools();
  f.write("plugins/b/plugin.json", listing("b", { unlisted: true })).commit("land b, not ready to serve it");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");
});

test("(d) an edited existing log entry is red, and (a) a deleted one is too", () => {
  const f = fixture("walk-log-edit")
    .write("bot/moderation/2026-09-01-a-delist.json", entry("2026-09-01", "a", "delist"))
    .commit("the entry")
    .landTools();

  f.write("bot/moderation/2026-09-01-a-delist.json", entry("2026-09-01", "a", "delist", { reason: "A different reason entirely, written afterwards." }))
    .commit("tidy the wording");
  const edited = mod(f.dir, { mode: "commits" });
  assert.equal(edited.status, "red");
  assert.match(codesOf(edited), /MOD_LOG_ENTRY_EDITED/);

  const g = fixture("walk-log-delete")
    .write("bot/moderation/2026-09-01-a-delist.json", entry("2026-09-01", "a", "delist"))
    .commit("the entry")
    .landTools();
  g.remove("bot/moderation/2026-09-01-a-delist.json").commit("remove the retro entry");
  const deleted = mod(g.dir, { mode: "commits" });
  assert.equal(deleted.status, "red");
  assert.match(codesOf(deleted), /MOD_LOG_ENTRY_EDITED/);
});

test("log/** is append-only too, so a decision record cannot be rewritten after the fact", () => {
  const f = fixture("walk-log-tree")
    .write("log/decisions/2026/09/abc.json", { schema: "astra.registry.decision/1", state: "refused" })
    .commit("a decision")
    .landTools();
  f.write("log/decisions/2026/09/abc.json", { schema: "astra.registry.decision/1", state: "approved" })
    .commit("change our mind, silently");
  const r = mod(f.dir, { mode: "commits" });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /MOD_LOG_APPEND_ONLY/);
});

test("(e) a hand advisory added and deleted under trailers is green; deleted with neither is red", () => {
  const f = fixture("walk-advisory").write("plugins/a/plugin.json", listing("a")).commit("seed").landTools();

  f.write("tools/revocations/ASTRA-2026-0009.json", { id: "ASTRA-2026-0009", action: "warn" })
    .commit("the RC-R1-10(e) advisory\n\nModeration-Exempt: operator: ROLL-14's withdrawal drill, approved by the owner");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");

  f.remove("tools/revocations/ASTRA-2026-0009.json")
    .commit("lift it\n\nModeration-Exempt: operator: ROLL-14's withdrawal drill, the lift half");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");

  const g = fixture("walk-advisory-bare").write("plugins/a/plugin.json", listing("a")).commit("seed").landTools();
  g.write("tools/revocations/ASTRA-2026-0009.json", { id: "ASTRA-2026-0009", action: "warn" })
    .commit("an advisory, with nothing recording it");
  const red = mod(g.dir, { mode: "commits" });
  assert.equal(red.status, "red");
  assert.match(codesOf(red), /MOD_COMMIT_UNCOVERED/);
});

test("an advisory is deleted only under a log entry whose `reverses` names it", () => {
  const f = fixture("walk-unrevoke").write("plugins/a/plugin.json", listing("a")).commit("seed").landTools();
  f.write("tools/revocations/ASTRA-2026-0010.json", { id: "ASTRA-2026-0010", action: "block_install" })
    .write("bot/moderation/2026-09-03-a-revoke.json", entry("2026-09-03", "a", "revoke", { advisory: "ASTRA-2026-0010" }))
    .commit("revoke a");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");

  // A log entry in the deleting commit is not enough: it has to say what it
  // reverses, or the transparency log records a revocation that is no longer
  // in force with nothing saying so.
  f.remove("tools/revocations/ASTRA-2026-0010.json")
    .write("bot/moderation/2026-09-04-a-delist.json", entry("2026-09-04", "a", "delist"))
    .commit("drop the advisory and log something else");
  assert.match(codesOf(mod(f.dir, { mode: "commits" })), /MOD_COMMIT_UNCOVERED/);

  const g = fixture("walk-unrevoke-ok").write("plugins/a/plugin.json", listing("a")).commit("seed").landTools();
  g.write("tools/revocations/ASTRA-2026-0010.json", { id: "ASTRA-2026-0010", action: "block_install" })
    .write("bot/moderation/2026-09-03-a-revoke.json", entry("2026-09-03", "a", "revoke", { advisory: "ASTRA-2026-0010" }))
    .commit("revoke a");
  g.remove("tools/revocations/ASTRA-2026-0010.json")
    .write("bot/moderation/2026-09-04-a-unrevoke.json", entry("2026-09-04", "a", "unrevoke", { reverses: "ASTRA-2026-0010" }))
    .commit("lift it, and say what is lifted");
  assert.equal(mod(g.dir, { mode: "commits" }).status, "green");
});

test("the walk starts at the commit that added the tool, and judges nothing before it", () => {
  const f = fixture("walk-start")
    .write("plugins/a/plugin.json", listing("a"))
    .commit("list a");
  f.write("plugins/a/plugin.json", listing("a", { unlisted: true })).commit("an unlogged delist, before the rule existed");
  f.landTools();
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green",
    "history before the introducing commit is not re-judged; that is what state mode is for");

  f.write("plugins/a/plugin.json", listing("a", { unlisted: true, deprecated: true })).commit("touch it again");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green",
    "an already-unlisted listing changed for another reason is not a second delist");
});

test("`Moderation-Exempt:` is read in two grammars and not in three", () => {
  assert.deepEqual(parseExempt("publisher-recheck: evidence lapsed past the confirmation window"),
    { sha: null, actor: "publisher-recheck", reason: "evidence lapsed past the confirmation window" });
  assert.deepEqual(parseExempt("deadbeef1234567: operator: cleared after review"),
    { sha: "deadbeef1234567", actor: "operator", reason: "cleared after review" });
  assert.equal(parseExempt("operator"), null, "an actor with no reason exempts nothing");
  assert.equal(parseExempt("operator: "), null, "an empty reason exempts nothing");
});

// ── PRIV-2 ──────────────────────────────────────────────────────────────────

const decision = (extra = {}) => ({
  schema: "astra.registry.decision/1", decision_id: "d1", decided_at: "2026-09-02T00:00:00Z",
  actor: "bot", trigger: "poll", plugin_id: "astra-chess", version: "1.0.0",
  repo: "MINICE-AI/astra-chess", state: "published", ...extra,
});

test("PRIV-2: an e-mail address in a composed decision record is red", () => {
  const f = fixture("priv-email").commit("seed").landTools();
  f.write("log/decisions/2026/09/d1.json", decision({ moderator: "someone.real@gmail.com" })).commit("a decision");
  const r = priv(f.dir);
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /E_PRIV_EMAIL/);
});

test("PRIV-2: an `@handle` in a commit body is red, and in DEC-7's `moderator` member is not", () => {
  const f = fixture("priv-handle").commit("seed").landTools();
  f.commit("approve it\n\nDecided with @astra-maintainer-7 on the call");
  const r = priv(f.dir);
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /E_PRIV_HANDLE/);

  const g = fixture("priv-handle-ok").commit("seed").landTools();
  g.write("log/decisions/2026/09/d1.json", decision({ actor: "moderator", moderator: "@knice" })).commit("a moderator decision");
  assert.equal(priv(g.dir).status, "green",
    "DEC-7 carries a moderator handle, and PRIV-2 permits it in that member and in no other");
});

test("PRIV-2: a Telegram chat id is red, and so is a member whose NAME says Telegram", () => {
  const f = fixture("priv-tg").commit("seed").landTools();
  f.commit("wire the alarm\n\nDelivered to -1001234567890 at 09:23");
  assert.match(codesOf(priv(f.dir)), /E_PRIV_TELEGRAM/);

  const g = fixture("priv-tg-member").commit("seed").landTools();
  g.write("state/alerts/abc.json", { schema: "x", fingerprint: "a", event: "e", chat_id: "1234567" }).commit("an alert record");
  const r = priv(g.dir);
  assert.equal(r.status, "red");
  // A bare integer has no shape that separates it from a run number, so the
  // rule that catches this one is the member's NAME and, before that, the fact
  // that `chat_id` is not a member TRUST-14 declares.
  assert.match(codesOf(r), /E_PRIV_UNDECLARED_MEMBER|E_PRIV_TELEGRAM/);
});

test("PRIV-2: a UUID is red outside `submission_id` and `service_decision_id`, and green inside", () => {
  const u = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"; // §0.7: a v4 or v7, which is all a `uuidOk` member takes
  const f = fixture("priv-uuid").commit("seed").landTools();
  f.write("log/decisions/2026/09/d1.json", decision({ fingerprint: u })).commit("a decision with a UUID in the wrong member");
  assert.match(codesOf(priv(f.dir)), /E_PRIV_UUID/);

  const g = fixture("priv-uuid-ok").commit("seed").landTools();
  g.write("log/decisions/2026/09/d1.json", decision({ submission_id: u })).commit("a decision with a UUID where DEC-7 puts one");
  assert.equal(priv(g.dir).status, "green");
});

test("PRIV-2: a moderation entry's `reverses` and `appeal_of` may hold a service_decision_id, and its `reason` may not hold a UUID", () => {
  // bot/moderation/README.md defines both members as the service_decision_id
  // being undone or appealed, and bot/lib/moderation.mjs takes a UUID in both.
  // The first relist the service produced (2026-12-12) carried one, and the
  // table that says where a UUID may sit did not list the member: the coverage
  // canary was red on a valid record.
  const u = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
  const f = fixture("priv-uuid-reverses").commit("seed").landTools();
  f.write("bot/moderation/2026-12-12-a-relist.json", entry("2026-12-12", "a", "relist", { category: "error", reverses: u })).commit("a relist naming what it undoes");
  f.write("bot/moderation/2026-12-13-a-appeal.json", entry("2026-12-13", "a", "appeal", { appeal_of: u, outcome: "stands" })).commit("an appeal naming what it appeals");
  assert.equal(priv(f.dir).status, "green", "a member the README defines as a service_decision_id may hold one");

  const g = fixture("priv-uuid-reason").commit("seed").landTools();
  g.write("bot/moderation/2026-12-12-a-relist.json", entry("2026-12-12", "a", "relist", { category: "error", reason: `Relisted: the account ${u} appealed and was right.` })).commit("a UUID in prose");
  const r = priv(g.dir);
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /E_PRIV_UUID/);
});

// The exemption a `uuidOk` member holds is for ONE value that is a service decision id, not for every
// UUID the member's value contains. Reviewed 2026-12-14 (#546): `"reverses": "<decision id> requested by
// account <account id>"` and `"reverses": {"account": "<id>"}` both passed, because walkValue handed the
// member's exemption to the whole string and to everything nested under it. What a member may hold is
// `UUID_V47_PATTERN` (tools/lib/ids.mjs), the pattern `bot/lib/moderation.mjs` validates it with.
const DECISION = "0192f3a4-5b6c-7d8e-9f01-234567890abc";
const ACCOUNT = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
const UUID_OK_MEMBERS = ["service_decision_id", "corrects", "reverses", "appeal_of"];
const uuidFindings = (member, value, kind = "moderation-entry") =>
  scanDocument({ [member]: value }, kind, new Set()).filter((f) => f.code === "E_PRIV_UUID");

test("PRIV-2: a `uuidOk` member holding exactly one service decision id is green, padding included", () => {
  for (const member of UUID_OK_MEMBERS) {
    assert.deepEqual(uuidFindings(member, DECISION), [], `${member}: its one id was refused`);
    assert.deepEqual(uuidFindings(member, `  ${DECISION}\n`), [], `${member}: its one id, padded, was refused`);
  }
  assert.deepEqual(uuidFindings("submission_id", ACCOUNT, "decision"), [], "DEC-7's submission_id is a UUID by definition");
});

test("PRIV-2: DEC-7's `appeal_of` holds a service decision id as the log's does, and `service_decision_id` is no member of a decision", () => {
  // The record an appeal of a refusal will be written as (MOD-33; `appealRecordOwed`) carries `appeal_of`, and
  // the moderation log's own appeal names a service decision id there. `service_decision_id` was in this kind's
  // `uuidOk` and in no member list: refused as undeclared before the exemption was ever read.
  assert.deepEqual(uuidFindings("appeal_of", DECISION, "decision"), []);
  assert.ok(uuidFindings("appeal_of", `${DECISION} by ${ACCOUNT}`, "decision").length > 0, "prose in a decision's appeal_of was exempted");
  assert.deepEqual(scanDocument({ appeal_of: "a".repeat(32) }, "decision", new Set()), [], "a bot decision id (32 hex) is no UUID");
  assert.deepEqual(scanDocument({ service_decision_id: DECISION }, "decision", new Set()).map((f) => f.code), ["E_PRIV_UNDECLARED_MEMBER"]);
});

test("PRIV-2: a UUID with anything else in the same `uuidOk` member is red, whatever else the string says", () => {
  for (const member of UUID_OK_MEMBERS) {
    const found = uuidFindings(member, `${DECISION} requested by account ${ACCOUNT}`);
    assert.ok(found.some((f) => f.what.includes(ACCOUNT)), `${member}: an account id after a decision id was exempted with it`);
    assert.ok(uuidFindings(member, `account ${ACCOUNT}`).length > 0, `${member}: prose around a UUID was exempted`);
  }
  assert.ok(uuidFindings("submission_id", `${ACCOUNT} and ${DECISION}`, "decision").length > 0);
});

test("PRIV-2: a UUID nested under a `uuidOk` member is red, in an object and in a list", () => {
  for (const member of UUID_OK_MEMBERS) {
    const inObject = uuidFindings(member, { account: ACCOUNT });
    assert.ok(inObject.some((f) => f.what.startsWith(`${member}.account`)), `${member}: {"account": <uuid>} was exempted`);
    assert.ok(uuidFindings(member, { deeper: { by: [ACCOUNT] } }).length > 0, `${member}: a UUID three levels down was exempted`);
    // Even a real decision id: the table says ONE id, and a list of them is not one.
    assert.ok(uuidFindings(member, [DECISION]).length > 0, `${member}: a list was exempted`);
  }
});

test("PRIV-2: a `uuidOk` member takes §0.7's lowercase v4 or v7 and no other UUID", () => {
  for (const member of UUID_OK_MEMBERS) {
    assert.ok(uuidFindings(member, DECISION.toUpperCase()).length > 0, `${member}: the validator takes lowercase only`);
    assert.ok(uuidFindings(member, "3f2504e0-4f89-11d3-9a0c-0305e82c3301").length > 0, `${member}: a v1 UUID is not a decision id`);
  }
});

test("PRIV-2: the subject-id shape is caught by POSITION, and the same string in a declared member is green", () => {
  // The pair that is the entire argument for an allowlist. `usr_a1b2c3`
  // matches `^[A-Za-z0-9_-]{1,64}$`, and so does `astra-chess`, and so does
  // 80% of the tokens in this repository's commit messages. No rule over the
  // VALUE can separate them. The rule over the POSITION can.
  const subject = "usr_a1b2c3";
  const f = fixture("priv-subject").commit("seed").landTools();
  f.write("log/decisions/2026/09/d1.json", decision({ subject })).commit("a decision naming an account");
  const r = priv(f.dir);
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /E_PRIV_UNDECLARED_MEMBER/);
  assert.match(r.detail.join("\n"), /`subject` is not a member decision may carry/);

  const g = fixture("priv-subject-ok").commit("seed").landTools();
  g.write("log/decisions/2026/09/d1.json", decision({ plugin_id: subject })).commit("a decision about a plugin");
  assert.equal(priv(g.dir).status, "green",
    "the same string in a member that may only hold a repository coordinate is a repository coordinate");
});

test("PRIV-2: an author README with a contact address in it is never scanned", () => {
  // MOD-46 v3. Author bundle content reaches `main` verbatim (BOT-33), PRIV-2
  // exempts it by name, and the version of this rule that scanned it would
  // have let any author's README stall the revoke of that author's plugin.
  const f = fixture("priv-author-readme").commit("seed").landTools();
  f.write("plugins/a/readme/README.md", "# a\n\nWrite to me at someone.real@gmail.com\n")
    .write("plugins/a/plugin.json", listing("a"))
    .commit("publish a, README and all");
  assert.equal(priv(f.dir).status, "green");
});

test("PRIV-2: a composed document nobody declared is red, naming what to do", () => {
  // Until contract 2.11.0's rollout kind this example was `R3-exit.json`
  // itself, which is now a declared marker. A misspelt marker is the case
  // that stays undeclared, and the one worth watching: every reader keys on
  // presence at an exact path, so a marker spelt any other way is one no
  // reader sees, and the scan is where it is refused.
  const f = fixture("priv-undeclared").commit("seed").landTools();
  f.write("log/rollout/R3-walked.json", { walked: true }).commit("record the R3 exit");
  const r = priv(f.dir);
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /E_PRIV_UNDECLARED_DOCUMENT/);
  assert.match(r.detail.join("\n"), /declare it there/);
});

// ── the rollout markers (contract B.4, 2.11.0; registry plan RC-R1-12) ──────
//
// `log/rollout/<step>-exit.json` for each step whose exit walk is recorded,
// and `log/rollout/R4b-open.json` for R4b (`astra.registry.rollout/1`).
// Every reader reads a marker's PRESENCE at a commit and none reads its
// content, so the content is the registry's: one JSON object whose `schema`
// is the name, with members that are dated and name-free — SHAs, §0.7 times
// and counts, never a login and never the flag's `armed_at`. There is no
// `R0-exit.json`: R0's marker is ROLL-7's record. Until the first marker the
// privacy scan refused any `log/**` JSON of no declared kind, so the kind
// lands before `R1-exit.json` does.

/** A marker as RC-R1-12 writes one: every member the kind declares, each well-formed. */
function sampleMarker() {
  return {
    schema: "astra.registry.rollout/1",
    $comment: ["R1's exit marker. Name-free: SHAs, §0.7 times and counts. The walk is the note beside it."],
    step: "R1",
    marker: "exit",
    walked_from: "2026-09-24T17:00:00Z",
    walked_to: "2026-09-24T18:00:00Z",
    registry_commit: "a".repeat(40),
    ops_commit: "b".repeat(40),
    astraplugins_commit: "c".repeat(40),
    contract_version: "2.12.0",
    note: "log/rollout/R1-exit-note.md",
    exit_needs: { total: 5, met: 5 },
    service_checks: { total: 4, armed: 1, waiting: 3 },
    roll14: { equal_serial_resigns: 1, needed: 3, armed: false },
  };
}

/**
 * Why a marker file is not one this estate can read, as sentences. `rel` is
 * its path, `text` its bytes as a string, `files` the tree's paths.
 */
function rolloutMarkerProblems(rel, text, files) {
  const out = [];
  const m = ROLLOUT_MARKER_RE.exec(rel);
  if (!m) return [`${rel} is not a rollout marker's path (log/rollout/R<n>[ab]-exit.json, or R4b-open.json)`];
  const step = m[1] ?? m[2];
  const kind = m[1] ? "exit" : "open";
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    return [`${rel} is not readable JSON (${e.message}); the cutover preflight parses R4b-open.json and would stop`];
  }
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) return [`${rel} is not one JSON object`];
  if (doc.schema !== "astra.registry.rollout/1") {
    out.push(`${rel} carries schema ${JSON.stringify(doc.schema)}, not astra.registry.rollout/1 (contract B.4)`);
  }
  if (doc.step !== step) out.push(`${rel} says step ${JSON.stringify(doc.step)} and its name says ${step}`);
  if (doc.marker !== kind) out.push(`${rel} says marker ${JSON.stringify(doc.marker)} and its name says ${kind}`);
  for (const k of ["walked_from", "walked_to"]) {
    if (!isTime(doc[k])) out.push(`${rel}'s ${k} is ${JSON.stringify(doc[k])}, not a §0.7 time`);
  }
  if (isTime(doc.walked_from) && isTime(doc.walked_to) && doc.walked_from > doc.walked_to) {
    out.push(`${rel} was walked from ${doc.walked_from} to ${doc.walked_to}, which ends before it starts`);
  }
  if (!/^[0-9a-f]{40}$/.test(doc.registry_commit ?? "")) {
    out.push(`${rel}'s registry_commit is ${JSON.stringify(doc.registry_commit)}, not a 40-hex commit`);
  }
  for (const k of ["ops_commit", "astraplugins_commit"]) {
    if (k in doc && !/^[0-9a-f]{40}$/.test(doc[k] ?? "")) out.push(`${rel}'s ${k} is ${JSON.stringify(doc[k])}, not a 40-hex commit`);
  }
  if ("contract_version" in doc && !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(doc.contract_version ?? "")) {
    out.push(`${rel}'s contract_version is ${JSON.stringify(doc.contract_version)}, not a version`);
  }
  const note = `log/rollout/${step}-${kind}-note.md`;
  if (doc.note !== note) out.push(`${rel}'s note is ${JSON.stringify(doc.note)}, and the note beside it is ${note}`);
  else if (!files.includes(note)) out.push(`${rel} names its note ${note}, which is not on the tree`);
  const count = (v) => Number.isInteger(v) && v >= 0;
  if ("exit_needs" in doc) {
    const n = doc.exit_needs;
    if (!count(n?.total) || !count(n?.met)) out.push(`${rel}'s exit_needs are not two counts`);
    else if (kind === "exit" && n.met !== n.total) {
      out.push(`${rel} records ${n.met} of ${n.total} exit needs met; a step whose needs are not met has no marker (RC-R1-12)`);
    }
  }
  if ("service_checks" in doc) {
    const s = doc.service_checks;
    if (![s?.total, s?.armed, s?.waiting].every(count)) out.push(`${rel}'s service_checks are not three counts`);
    else if (s.armed + s.waiting !== s.total) out.push(`${rel}'s service_checks: ${s.armed} armed and ${s.waiting} waiting are not ${s.total}`);
  }
  if ("roll14" in doc) {
    const r = doc.roll14;
    if (!count(r?.equal_serial_resigns) || !count(r?.needed) || typeof r?.armed !== "boolean") {
      out.push(`${rel}'s roll14 is not two counts and a boolean`);
    }
  }
  return out;
}

test("PRIV-2: a rollout marker is its own kind, positional at every depth, and name-free", () => {
  for (const rel of ["log/rollout/R1-exit.json", "log/rollout/R4b-open.json", "log/rollout/R9b-exit.json", "log/rollout/R10-exit.json"]) {
    assert.equal(privClassify(rel).kind, "rollout", `${rel} is not scanned as a rollout marker`);
  }
  // Not markers, so not this kind: R0 has none (its marker is ROLL-7's
  // record), only R4b opens, and a misspelling is not a marker.
  for (const rel of ["log/rollout/R0-exit.json", "log/rollout/R1-open.json", "log/rollout/r1-exit.json",
    "log/rollout/R1-exit.json.bak", "log/rollout/R01-exit.json"]) {
    assert.notEqual(privClassify(rel).kind, "rollout", `${rel} is scanned as a rollout marker and is not one`);
  }
  assert.ok(DOCUMENT_MEMBERS.rollout?.nested, "the rollout kind declares no nested tables");
  const good = sampleMarker();
  assert.deepEqual(scanDocument(good, "rollout", new Set()), [], "a well-formed marker is not clean");
  const f = fixture("priv-rollout").commit("seed").landTools();
  f.write("log/rollout/R1-exit.json", good).commit("R1's exit marker");
  assert.equal(priv(f.dir).status, "green", "a well-formed marker is red inside the walk");

  const breaks = [
    ["a login beside the step", (d) => { d.walked_by = "usr_a1b2c3"; }, "E_PRIV_UNDECLARED_MEMBER", "walked_by"],
    ["the flag's armed_at repeated", (d) => { d.armed_at = "2026-09-24T12:00:00Z"; }, "E_PRIV_UNDECLARED_MEMBER", "armed_at"],
    ["a member inside the needs", (d) => { d.exit_needs.walker = "usr_a1b2c3"; }, "E_PRIV_UNDECLARED_MEMBER", "exit_needs.walker"],
    ["a list where the counts belong", (d) => { d.service_checks = [{ name: "x" }]; }, "E_PRIV_UNDECLARED_MEMBER", "service_checks"],
    ["an address in the comment", (d) => { d.$comment.push("walked by someone.real@gmail.com"); }, "E_PRIV_EMAIL", "someone.real@gmail.com"],
  ];
  for (const [how, edit, code, words] of breaks) {
    const d = structuredClone(good);
    edit(d);
    assert.notDeepEqual(d, good, `the break "${how}" changed nothing`);
    const found = scanDocument(d, "rollout", new Set());
    const said = found.map((x) => `${x.code} ${x.what}`).join("\n");
    assert.ok(found.some((x) => x.code === code), `${how}: expected ${code}, got ${said || "nothing"}`);
    assert.ok(said.includes(words), `${how}: red, but not naming ${JSON.stringify(words)}: ${said}`);
  }
});

test("rollout markers: each committed marker is one object of astra.registry.rollout/1 whose members hold their grammar", () => {
  const tree = execFileSync("git", ["-C", REPO, "ls-files", "log/rollout"], { encoding: "utf8", env: fixtureEnv(REPO) })
    .split("\n").filter(Boolean);
  // The proof's tree: this one, with the built marker's note beside it.
  const files = [...new Set([...tree, "log/rollout/R1-exit-note.md"])];
  const rel = "log/rollout/R1-exit.json";
  const good = JSON.stringify(sampleMarker());
  assert.deepEqual(rolloutMarkerProblems(rel, good, files), [], "a well-formed marker is refused");
  const breaks = [
    ["not JSON", () => "{ schema: rollout }", "not readable JSON"],
    ["another schema", (d) => { d.schema = "astra.registry.settings/1"; }, "not astra.registry.rollout/1"],
    ["the wrong step", (d) => { d.step = "R2"; }, "its name says R1"],
    ["an open marker's word on an exit", (d) => { d.marker = "open"; }, "its name says exit"],
    ["an offset time", (d) => { d.walked_to = "2026-09-24T18:00:00+00:00"; }, "walked_to"],
    ["a walk that ends first", (d) => { d.walked_from = "2026-09-25T00:00:00Z"; }, "ends before it starts"],
    ["a short SHA", (d) => { d.registry_commit = "abc1234"; }, "registry_commit"],
    ["an uppercase SHA", (d) => { d.ops_commit = "B".repeat(40); }, "ops_commit"],
    ["a version with a v", (d) => { d.contract_version = "v2.12.0"; }, "contract_version"],
    ["another step's note", (d) => { d.note = "log/rollout/R0-exit-note.md"; }, "the note beside it"],
    ["a need unmet", (d) => { d.exit_needs.met = 4; }, "has no marker"],
    ["checks that do not add up", (d) => { d.service_checks.waiting = 2; }, "are not 4"],
    ["a count that is a string", (d) => { d.roll14.equal_serial_resigns = "1"; }, "roll14"],
  ];
  for (const [how, edit, words] of breaks) {
    let text;
    if (edit.length === 0) text = edit();
    else { const d = JSON.parse(good); edit(d); text = JSON.stringify(d); }
    assert.notEqual(text, good, `the break "${how}" changed nothing`);
    const said = rolloutMarkerProblems(rel, text, files).join("\n");
    assert.ok(said.includes(words), `${how}: expected a problem naming ${JSON.stringify(words)}, got ${said || "none"}`);
  }
  // A note that is not on the tree.
  assert.match(rolloutMarkerProblems(rel, good, files.filter((f) => !f.endsWith("R1-exit-note.md"))).join("\n"), /not on the tree/);

  // Every marker on the tree, from git's index, held to this tree's files.
  const markers = tree.filter((f) => ROLLOUT_MARKER_RE.test(f));
  for (const m of markers) {
    assert.deepEqual(rolloutMarkerProblems(m, fs.readFileSync(path.join(REPO, m), "utf8"), tree), [], `${m} is not a marker this estate can read`);
    assert.deepEqual(scanDocument(JSON.parse(fs.readFileSync(path.join(REPO, m), "utf8")), "rollout", new Set()), [], `${m} is not clean`);
  }
  if (markers.length === 0) {
    console.log("# no rollout marker is committed yet; the grammar was proven on a built marker and " +
      `${breaks.length + 1} breaks of it, and holds each marker from the commit that adds the first`);
  }
});

test("rollout markers: every reader that keys on one spells it in the kind's grammar", () => {
  // Each reader spells its marker itself (B.4 lists them), and a marker
  // spelt differently by writer and reader is invisible to that reader: the
  // bot would stay on the legacy path at R3, the site would never show a
  // successor. So each reader's literal is held to the privacy kind's path
  // grammar, the one the writer's marker must also match to be committed.
  const readers = {
    "bot/lib/service-decide.mjs": ["log/rollout/R3-exit.json"],
    // `bot/triage.mjs` read R3's exit marker too, until cutover commit D
    // deleted it with the issue path it routed (B-T5.2).
    "site/successors.mjs": ["log/rollout/R5-exit.json", "log/rollout/R4b-open.json", "log/rollout/R9b-exit.json"],
    "tools/cutover-preflight.mjs": ["log/rollout/R4b-open.json"],
  };
  for (const [file, expected] of Object.entries(readers)) {
    const src = fs.readFileSync(path.join(REPO, file), "utf8");
    const spelt = new Set();
    for (const m of src.matchAll(/"log\/rollout\/([^"]+\.json)"/g)) spelt.add(`log/rollout/${m[1]}`);
    for (const m of src.matchAll(/"log",\s*"rollout",\s*"([^"]+\.json)"/g)) spelt.add(`log/rollout/${m[1]}`);
    assert.deepEqual([...spelt].sort(), [...expected].sort(),
      `${file} spells its rollout markers as ${JSON.stringify([...spelt])}; this test expected ${JSON.stringify(expected)}. ` +
      "A reader that moved is a reader this canary no longer holds, so update the table here in the same commit");
    for (const p of spelt) assert.match(p, ROLLOUT_MARKER_RE, `${file} keys on ${p}, which no committed marker can be spelt as`);
  }
});

test("PRIV-2: ROLL-7's settings file is declared, positional at every depth, and the committed one is clean", () => {
  // The first composed kind that nests (tools/lib/priv-rules.mjs). With only
  // its top level declared, a subject id at `environments.alerts.subject`
  // passed green, measured 2026-09-20 (ops dev/couplings.md, ROLL-7's entry).
  const rel = "log/rollout/R0-settings.json";
  assert.equal(privClassify(rel).kind, "settings", `${rel} is not scanned as the settings kind`);
  assert.ok(DOCUMENT_MEMBERS.settings?.nested, "the settings kind declares no nested tables");
  const committed = JSON.parse(fs.readFileSync(path.join(REPO, rel), "utf8"));
  assert.deepEqual(scanDocument(committed, "settings", new Set()), [], `the committed ${rel} is not clean`);

  // The walk reaches it by path: a fixture holding the committed bytes is green.
  const f = fixture("priv-settings").commit("seed").landTools();
  f.write(rel, committed).commit("ROLL-7's file");
  assert.equal(priv(f.dir).status, "green", "the committed settings file is red inside the walk");

  const env = Object.keys(committed.environments)[0];
  const withApps = structuredClone(committed);
  withApps.environments[env].custom_apps = ["astra-trust-31-gate"];
  assert.deepEqual(scanDocument(withApps, "settings", new Set()), [], "a row recording its custom Apps is not clean");
  const breaks = [
    ["an object among the custom Apps", (d) => { d.environments[env].custom_apps = [{ slug: "x", by: "usr_a1b2c3" }]; },
      "E_PRIV_UNDECLARED_MEMBER", "only a list of plain values"],
    ["a subject id beside an environment's policy", (d) => { d.environments[env].subject = "usr_a1b2c3"; },
      "E_PRIV_UNDECLARED_MEMBER", `environments.${env}.subject`],
    ["a member inside a branch policy", (d) => { d.environments[env].branch_policies[0].owner = "usr_a1b2c3"; },
      "E_PRIV_UNDECLARED_MEMBER", `environments.${env}.branch_policies.0.owner`],
    ["logins under the collaborator counts", (d) => { d.collaborators.logins = ["usr_a1b2c3"]; },
      "E_PRIV_UNDECLARED_MEMBER", "collaborators.logins"],
    ["an object where a list of plain values belongs", (d) => { d.pending_environments = [{ name: "bot-state", by: "usr_a1b2c3" }]; },
      "E_PRIV_UNDECLARED_MEMBER", "only a list of plain values"],
    ["a table-less object under a declared member", (d) => { d.read_with.no_write_token = { holder: "usr_a1b2c3" }; },
      "E_PRIV_UNDECLARED_MEMBER", "declares no table"],
    ["an address used as an environment's name", (d) => { d.environments["someone.real@gmail.com"] = structuredClone(d.environments[env]); },
      "E_PRIV_EMAIL", "someone.real@gmail.com"],
  ];
  for (const [how, edit, code, words] of breaks) {
    const d = structuredClone(committed);
    edit(d);
    assert.notDeepEqual(d, committed, `the break "${how}" changed nothing`);
    const found = scanDocument(d, "settings", new Set());
    const said = found.map((x) => `${x.code} ${x.what}`).join("\n");
    assert.ok(found.some((x) => x.code === code), `${how}: expected ${code}, got ${said || "nothing"}`);
    assert.ok(said.includes(words), `${how}: red, but not naming ${JSON.stringify(words)}: ${said}`);
  }
});

test("PRIV-2: git's authorship trailers and reserved TLDs are exempt, and a real address is not", () => {
  const f = fixture("priv-trailers").commit("seed").landTools();
  f.commit([
    "a change",
    "",
    "It mentions 1@evil.example, a test vector, and security@minice.ai, a role address.",
    "",
    "Co-authored-by: Miha <mishasamil32@gmail.com>",
    "Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>",
  ].join("\n"));
  assert.equal(priv(f.dir).status, "green");

  // The same message with the personal address moved OUT of the trailer.
  const g = fixture("priv-trailers-moved").commit("seed").landTools();
  g.commit("a change\n\nAsk mishasamil32@gmail.com about it.");
  assert.match(codesOf(priv(g.dir)), /E_PRIV_EMAIL/);
});

// ── PRIV-2: the bot's own UUID trailers (68053dab) ──────────────────────────
//
// The first real panel publish, registry commit `68053dab`, carries exactly
// this message — `Run:`, `Submission:` and `Decision:` trailers rendered by
// `renderTrailers` — and went red as `E_PRIV_UUID` on its `Submission:` line,
// because nothing before it had ever given this scan a bot publish commit to
// read. `withoutUuidTrailers` is the fix, scoped to the two trailers
// `bot/lib/decisions.mjs`'s `TRAILER_GRAMMAR` marks `uuidOk: true`.

const REAL_PUBLISH_MESSAGE = [
  "registry: publish (plugins ingest)",
  "",
  "Run: 38512117070/1",
  "Submission: 40a99ccf-3656-4963-817f-ce9cd841671d",
  "Decision: 3e93a222f8f9a3463ca7ad56cb848a73",
].join("\n");
const A_SUBMISSION_UUID = "40a99ccf-3656-4963-817f-ce9cd841671d";
const A_UUID_V1 = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"; // valid UUID shape, wrong version for BOT-37's grammar

test("PRIV-2: 68053dab's own message — exactly the real one — is green", () => {
  const f = fixture("priv-trailer-uuid-real").commit("seed").landTools();
  f.commit(REAL_PUBLISH_MESSAGE);
  const r = priv(f.dir);
  assert.equal(r.status, "green", r.detail.join("\n"));
});

test("PRIV-2: the same UUID in the subject or body is still a finding", () => {
  const subj = fixture("priv-trailer-uuid-subject").commit("seed").landTools();
  subj.commit([`registry: publish ${A_SUBMISSION_UUID}`, "", "Run: 1", `Submission: ${A_SUBMISSION_UUID}`].join("\n"));
  assert.match(codesOf(priv(subj.dir)), /E_PRIV_UUID/);

  const body = fixture("priv-trailer-uuid-body").commit("seed").landTools();
  body.commit(["registry: publish", "", `Mentions ${A_SUBMISSION_UUID} in prose.`, "", "Run: 1",
    `Submission: ${A_SUBMISSION_UUID}`].join("\n"));
  assert.match(codesOf(priv(body.dir)), /E_PRIV_UUID/);
});

test("PRIV-2: a malformed trailer value, an unknown trailer name, and a Submission: outside the " +
  "final paragraph are each still a finding", () => {
  // (c)1: BOT-37's own grammar is a UUID v4/v7; a v1 UUID is still a UUID
  // shape and still not what `Submission:` renders, so it is not exempted.
  const badGrammar = fixture("priv-trailer-uuid-wrong-version").commit("seed").landTools();
  badGrammar.commit(["a change", "", "Run: 1", `Submission: ${A_UUID_V1}`].join("\n"));
  assert.match(codesOf(priv(badGrammar.dir)), /E_PRIV_UUID/);

  // (c)2: a UUID under a trailer name `UUID_OK_TRAILERS` does not list.
  const unknownName = fixture("priv-trailer-uuid-unknown-name").commit("seed").landTools();
  unknownName.commit(["a change", "", "Run: 1", `Correlation: ${A_SUBMISSION_UUID}`].join("\n"));
  assert.match(codesOf(priv(unknownName.dir)), /E_PRIV_UUID/);

  // (c)3: a `Submission:`-shaped line that is its own paragraph, one blank
  // line above the real trailer block, is not BOT-37's trailer block.
  const outside = fixture("priv-trailer-uuid-outside-block").commit("seed").landTools();
  outside.commit(["a change", "", `Submission: ${A_SUBMISSION_UUID}`, "", "Run: 1",
    "Decision: 3e93a222f8f9a3463ca7ad56cb848a73"].join("\n"));
  assert.match(codesOf(priv(outside.dir)), /E_PRIV_UUID/);
});

test("PRIV-2: the mutation this rule fixes — without the trailer exemption, 68053dab's own " +
  "message is red", () => {
  // Watched from the other direction, as `bot/tests/decisions.test.mjs`
  // (~722-730) does for the member-name exemption: this suite does not get
  // to delete the `withoutUuidTrailers` call inside `run`, so the proof is
  // the same shape scan `run` makes on this exact message, with that one
  // step left out.
  const withoutTheFix = shapeFindings(withoutAuthorship(`${REAL_PUBLISH_MESSAGE}\n`), { roles: new Set() });
  assert.deepEqual(withoutTheFix.map((f) => f.code), ["E_PRIV_UUID"],
    "if this is empty, the trailer exemption is doing nothing and the green case above proves nothing");

  // And the fix itself, applied directly, clears exactly that finding.
  const withTheFix = shapeFindings(withoutUuidTrailers(withoutAuthorship(`${REAL_PUBLISH_MESSAGE}\n`)), { roles: new Set() });
  assert.deepEqual(withTheFix, []);
});

test("PRIV-2: the trailers this scan strips a UUID from are exactly TRAILER_GRAMMAR's " +
  "`uuidOk: true` names, not a hand-kept copy of them", () => {
  assert.deepEqual(Object.keys(UUID_OK_TRAILERS).sort(), ["Service-Decision", "Submission"]);

  // Proved against EVERY declared trailer, not just the two: a trailer whose
  // own grammar accepts a bare UUID v4/v7 value is in `UUID_OK_TRAILERS`, and
  // one whose grammar refuses that value is not — which is what would drift
  // if `tools/priv-scan.mjs` ever named the two trailers itself instead of
  // reading this set.
  for (const name of TRAILERS) {
    if (name in UUID_OK_TRAILERS) {
      assert.equal(trailerLine(name, A_SUBMISSION_UUID), `${name}: ${A_SUBMISSION_UUID}`,
        `${name} is in UUID_OK_TRAILERS but its own grammar refused a UUID`);
    } else {
      assert.throws(() => trailerLine(name, A_SUBMISSION_UUID), /is not/,
        `${name} is not in UUID_OK_TRAILERS but its own grammar accepted a UUID`);
    }
  }
});

test("PRIV-2: the canary exempts the address the contact file publishes, and needs the file to", () => {
  // MOD-45's "read rather than typed", which this walk keeps and the decision
  // writer gave up (dev/couplings.md entry 104; `bot/tests/decisions.test.mjs`
  // holds the writer to it). No test here exercised it until then — every
  // role address in this file is a role LOCAL PART, which needs no file — so
  // the address below has a local part that is not one and a domain that is
  // not reserved: only the file can exempt it.
  const published = "disclosures@astra-registry-fixture.net";
  const f = fixture("priv-contact-file").commit("seed").landTools();
  f.write("bot/security-contact.json", { email: published }).commit("publish the contact");
  f.write("log/decisions/2026/09/d1.json", decision({ reasons: [`E_X, write to ${published}`] }))
    .commit("a decision naming the published contact");
  const green = priv(f.dir);
  assert.equal(green.status, "green", green.detail.join("\n"));
  assert.match(green.detail.join("\n"), /, 1 exempt role address\(es\),/);

  // The file is read from the working tree the walk runs in. Without it the
  // same history is red, which is what makes the green above the file's doing.
  f.remove("bot/security-contact.json");
  const red = priv(f.dir);
  assert.match(codesOf(red), /E_PRIV_EMAIL/);
  assert.match(red.detail.join("\n"), /, 0 exempt role address\(es\),/);
});

test("PRIV-2: this repository's own queue filenames are not addresses", () => {
  // The one finding the naive pattern produced over all 228 commits, and it
  // was `state/queue/dice-roller@0.1.2.json`.
  const f = fixture("priv-filename").commit("seed").landTools();
  f.commit("queue it\n\nWrote state/queue/dice-roller@0.1.2.json, publish_after 24h");
  assert.equal(priv(f.dir).status, "green");
});

test("PRIV-2: an exemption that matches nothing fails", () => {
  const f = fixture("priv-stale-exemption").commit("seed").landTools();
  f.write("tools/coverage/priv-scan-exempt.json", {
    exemptions: [{ commit: "0123456", where: "commit-message", code: "E_PRIV_EMAIL", reason: "it was fine" }],
  }).commit("an exemption for a finding that does not exist");
  const r = priv(f.dir);
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /PRIV_EXEMPTION_MATCHES_NOTHING/);
});

test("PRIV-2: an exemption that matches is honoured exactly once and for one place", () => {
  const f = fixture("priv-live-exemption").commit("seed").landTools();
  f.commit("a change\n\nAsk mishasamil32@gmail.com about it.");
  const bad = f.head();
  assert.match(codesOf(priv(f.dir)), /E_PRIV_EMAIL/);

  f.write("tools/coverage/priv-scan-exempt.json", {
    exemptions: [{ commit: bad, where: "commit-message", code: "E_PRIV_EMAIL", reason: "the owner's own address, quoted by him" }],
  }).commit("clear it");
  assert.equal(priv(f.dir).status, "green");
});

test("withoutAuthorship strips the block and nothing else", () => {
  const msg = "Subject\n\nBody mentioning Co-authored-by in a sentence.\n\nCo-authored-by: X <x@y.z>\n";
  const out = withoutAuthorship(msg);
  assert.match(out, /Body mentioning Co-authored-by in a sentence/);
  assert.doesNotMatch(out, /<x@y\.z>/);
});

test("every declared document kind lists members, a source and its exempt sets", () => {
  // The table is the position rule. A kind added with an empty member list
  // would accept everything and read as declared.
  const kinds = Object.entries(DOCUMENT_MEMBERS);
  assert.ok(kinds.length >= 7, `${kinds.length} document kinds declared; there were 7 on 2026-09-19`);
  for (const [name, t] of kinds) {
    assert.ok(Array.isArray(t.members) && t.members.length >= 2, `${name} declares ${t.members?.length} member(s)`);
    assert.ok(Array.isArray(t.uuidOk), `${name} has no uuidOk set`);
    assert.ok(Array.isArray(t.handleOk), `${name} has no handleOk set`);
    assert.ok(t.source && t.source.length > 10, `${name} names no requirement that fixes its members`);
  }
});

// ── MIG-13's markers, which land under `log/` (registry plan M-T5.3) ────────
//
// Both canaries walk `log/`, and neither had met a migration-notice marker:
// none has ever been committed. Measured on the tree before this: the privacy
// scan refused the first marker as E_PRIV_UNDECLARED_DOCUMENT, and the
// coverage walk refused every re-commit a MIG-13 re-send makes as an edit
// under `log/` (MOD-34). The first was a declaration nobody had written; the
// second is the rule working, and the re-send clears it on its own commit
// with the trailer the desk command prints.

test("M-T5.3: a migration-notice marker is a declared composed document, and a member B.4 does not list is red", async () => {
  const { markerText } = await import("../../tools/lib/migration-notice.mjs");
  const f = fixture("notice-marker").landTools();
  f.write("log/migration-notice-1.json", markerText({ round: 1, sent_at: "2026-09-24T00:00:00Z" })).commit("round 1 sent");
  assert.equal(priv(f.dir).status, "green", codesOf(priv(f.dir)));
  f.write("log/migration-notice-2.json", { schema: "x", round: 2, sent_at: "2026-09-25T00:00:00Z", cutover_planned_at: "2026-10-30T00:00:00Z", accounts: ["someone"] })
    .commit("round 2 sent, with a member no marker has");
  const r = priv(f.dir);
  assert.deepEqual([r.status, r.codes], ["red", ["E_PRIV_UNDECLARED_MEMBER"]],
    `a marker carrying \`accounts\` was not refused for that member: ${codesOf(r)}`);
});

test("M-T5.3: a re-committed migration-notice marker passes with no trailer, and every other log/ edit is still refused (contract 2.3.0)", async () => {
  // MOD-34's Check, as 2.3.0 words it: "CI refuses edits to existing
  // `bot/moderation/*.json` and `log/**`, except `log/migration-notice-<n>.json`,
  // which contract MIG-13's re-send re-commits". Before that version a re-send
  // needed a self-exemption, and `Moderation-Exempt:` on a commit clears EVERY
  // trigger in it — a delist typed into the same commit included.
  const { markerText } = await import("../../tools/lib/migration-notice.mjs");
  const r2 = (cutover) => markerText({ round: 2, sent_at: "2026-09-25T00:00:00Z", cutover_planned_at: cutover });
  const seed = (name) => fixture(name).landTools()
    .write("log/migration-notice-1.json", markerText({ round: 1, sent_at: "2026-09-24T00:00:00Z" }))
    .write("log/migration-notice-2.json", r2("2026-10-30T00:00:00Z"))
    .write("log/decisions/2026/09/d1.json", { schema: "astra.registry.decision/1", decision_id: "d1" })
    .write("log/rollout/R3-exit.json", { walked: true })
    .commit("round 2 sent");

  const resend = seed("notice-recommit");
  resend.write("log/migration-notice-2.json", r2("2026-11-15T00:00:00Z")).commit("re-send: cutover moved later");
  const ok = mod(resend.dir, { mode: "commits" });
  assert.equal(ok.status, "green", `a marker re-commit with no trailer was refused: ${ok.detail.join(" | ")}`);

  // Everything else under log/ is exactly as append-only as before.
  for (const [what, act] of [
    ["a deleted marker", (f) => f.remove("log/migration-notice-2.json")],
    ["a decision record edited", (f) => f.write("log/decisions/2026/09/d1.json", { schema: "astra.registry.decision/1", decision_id: "d2" })],
    ["a rollout record edited", (f) => f.write("log/rollout/R3-exit.json", { walked: false })],
    ["a file that only looks like a marker", (f) => f.write("log/migration-notice-2.json.bak", "x").commit("seed a look-alike").write("log/migration-notice-2.json.bak", "y")],
    ["a marker with no round number", (f) => f.write("log/migration-notice-x.json", "{}").commit("seed").write("log/migration-notice-x.json", "{ }")],
  ]) {
    const f = seed(`notice-recommit-${what.replace(/\W+/g, "-")}`);
    act(f);
    f.commit(what);
    const r = mod(f.dir, { mode: "commits" });
    assert.match(codesOf(r), /MOD_LOG_APPEND_ONLY/, `${what} was not refused`);
  }
});

// ── gap 93: what a merge's own resolution wrote ────────────────────────────
//
// Both walks took `rev-list --no-merges`, which is right for "who wrote this
// change" and cannot see a change made inside a merge's resolution: before
// this block, every red case below was green. The pairs are the point — each
// "the merge's own change is judged" has a "and the branch's change is judged
// ONCE", because the obvious repair (walk the merges' first-parent diffs)
// reports every branch commit a second time under the merge's SHA, where the
// exemption or trailer that cleared the branch commit does not reach.

const FAKE_ADDRESS = "someone.real@gmail.com";
const count = (r, code) => r.codes.filter((c) => c === code).length;
const D1 = "log/decisions/2026/09/d1.json";

test("gap 93: an address a merge's resolution writes into a document neither side touched is red, at the merge", () => {
  const f = fixture("merge-evil-clean").write(D1, decision()).commit("seed").landTools();
  f.branch("side").write("README", "side\n").commit("side work");
  f.checkout("main").write("OTHER", "main\n").commit("main work");
  f.startMerge("side").write(D1, decision({ moderator: FAKE_ADDRESS })).commit("Merge branch 'side'");
  const merge = f.head();
  const r = priv(f.dir);
  assert.equal(r.status, "red");
  assert.equal(count(r, "E_PRIV_EMAIL"), 1);
  assert.deepEqual(r.hexes, [merge], "the finding is the merge's, because no side commit wrote it");
});

test("gap 93: an address typed while resolving a conflict, merging main into a branch, is red at that merge", () => {
  const f = fixture("merge-evil-conflict").write(D1, decision()).commit("seed").landTools();
  f.branch("side").write(D1, decision({ run: "side" })).commit("side edits d1");
  f.checkout("main").write(D1, decision({ run: "main" })).commit("main edits d1");
  f.checkout("side").startMerge("main").write(D1, decision({ run: "both", moderator: FAKE_ADDRESS }))
    .commit("Merge branch 'main' into side");
  const merge = f.head();
  // And the pull request's merge back into main, which carries the branch
  // tree as it is: no change of its own, so nothing a second time.
  f.checkout("main").startMerge("side").commit("Merge pull request #1 from someone/side");
  const r = priv(f.dir);
  assert.equal(r.status, "red");
  assert.equal(count(r, "E_PRIV_EMAIL"), 1);
  assert.deepEqual(r.hexes, [merge]);
});

test("gap 93: a merge's own message is scanned like any commit's", () => {
  const f = fixture("merge-message").commit("seed").landTools();
  f.branch("side").write("README", "side\n").commit("side work");
  f.checkout("main").write("OTHER", "main\n").commit("main work");
  f.startMerge("side").commit(`Merge branch 'side'\n\nAsk ${FAKE_ADDRESS} about the conflict.`);
  const r = priv(f.dir);
  assert.equal(r.status, "red");
  assert.deepEqual(r.hexes, [f.head()]);
  assert.match(r.detail.join("\n"), /commit-message/);
});

test("gap 93: a branch's address merged cleanly, or through a conflict kept whole, is one finding at the branch commit", () => {
  // Clean: the merge has no change of its own.
  const f = fixture("merge-dup-clean").write(D1, decision()).commit("seed").landTools();
  f.branch("side").write("log/decisions/2026/09/d2.json", decision({ decision_id: "d2", moderator: FAKE_ADDRESS }))
    .commit("side adds d2");
  const side = f.head();
  f.checkout("main").write("OTHER", "main\n").commit("main work");
  f.startMerge("side").commit("Merge branch 'side'");
  const clean = priv(f.dir);
  assert.equal(count(clean, "E_PRIV_EMAIL"), 1, "a clean merge adds no finding");
  assert.deepEqual(clean.hexes, [side]);

  // Conflicted, and resolved by keeping both sides: the document is among the
  // merge's own changes (it differs from the conflicted remerge), and the
  // address in it is the side's, so it is not reported again under the merge.
  const g = fixture("merge-dup-conflict").write(D1, decision()).commit("seed").landTools();
  g.branch("side").write(D1, decision({ run: "side", moderator: FAKE_ADDRESS })).commit("side edits d1");
  const side2 = g.head();
  g.checkout("main").write(D1, decision({ run: "main" })).commit("main edits d1");
  g.startMerge("side").write(D1, decision({ run: "main and side", moderator: FAKE_ADDRESS })).commit("Merge branch 'side'");
  const merge = g.head();
  assert.ok(mergeOwnChanges(merge, g.dir).changes.some((c) => c.path === D1),
    "the fixture has not built what it says: the resolution must be a change of the merge's own");
  const conflicted = priv(g.dir);
  assert.equal(count(conflicted, "E_PRIV_EMAIL"), 1);
  assert.deepEqual(conflicted.hexes, [side2]);

  // And the side's exemption still clears it: nothing new appeared at the
  // merge for the entry to fail to reach.
  g.write("tools/coverage/priv-scan-exempt.json", {
    exemptions: [{ commit: side2, where: D1, code: "E_PRIV_EMAIL", reason: "a fixture address" }],
  }).commit("clear it");
  assert.equal(priv(g.dir).status, "green");
});

test("gap 93: a merge's own changes are remerge-diff's, and a resolution that drops one side's file is one of them", () => {
  // The claim tools/coverage/git.mjs makes for merge-tree, held to git's own
  // remerge-diff on the shapes that tell the mechanisms apart. `--cc` gives
  // nothing for the last one: its whole content is a deletion.
  const nameStatus = (dir, sha) => {
    const f = execFileSync("git", ["-C", dir, "show", "--remerge-diff", "--format=", "--name-status", "-z", "--no-renames", sha],
      { encoding: "utf8", env: fixtureEnv(dir) }).split("\0").filter(Boolean);
    const out = [];
    for (let i = 0; i < f.length; i += 2) out.push(`${f[i][0]} ${f[i + 1]}`);
    return out.sort();
  };
  const mine = (dir, sha) => mergeOwnChanges(sha, dir).changes.map((c) => `${c.status} ${c.path}`).sort();
  const lines = (sub = {}) => `${Array.from({ length: 20 }, (_, i) => sub[i] ?? `line ${i}`).join("\n")}\n`;
  const seen = {};

  const a = fixture("mech-auto").write("a", lines()).commit("seed");
  a.branch("s").write("a", lines({ 1: "S" })).commit("s");
  a.checkout("main").write("a", lines({ 15: "M" })).commit("m");
  a.startMerge("s").commit("merge");
  seen.auto = [mine(a.dir, a.head()), nameStatus(a.dir, a.head())];

  const b = fixture("mech-union").write("a", lines()).commit("seed");
  b.branch("s").write("a", lines({ 5: "S" })).commit("s");
  b.checkout("main").write("a", lines({ 5: "M" })).commit("m");
  b.startMerge("s").write("a", lines({ 5: "M\nS" })).commit("merge");
  seen.union = [mine(b.dir, b.head()), nameStatus(b.dir, b.head())];

  const c = fixture("mech-drop").write("a", lines()).commit("seed");
  c.branch("s").write("x", "s\n").commit("s");
  c.checkout("main").write("z", "added on main\n").commit("m");
  c.checkout("s").startMerge("main").remove("z").commit("merge main into s");
  seen.drop = [mine(c.dir, c.head()), nameStatus(c.dir, c.head())];

  for (const [shape, [ours, git]] of Object.entries(seen)) assert.deepEqual(ours, git, `${shape}: merge-tree and remerge-diff disagree`);
  assert.deepEqual(seen.auto[0], [], "a clean auto-merge of one file both sides edited is no change of the merge's own");
  assert.deepEqual(seen.union[0], ["M a"]);
  assert.deepEqual(seen.drop[0], ["D z"]);
});

test("gap 93: an octopus merge is reported as not judged by both walks, never passed", () => {
  const f = fixture("merge-octopus").commit("seed").landTools();
  for (const n of ["x", "y"]) f.checkout("main").branch(n).write(n, `${n}\n`).commit(n);
  f.checkout("main");
  f.git("merge", "-q", "--no-ff", "-m", "octopus", "x", "y");
  assert.match(codesOf(priv(f.dir)), /E_PRIV_MERGE_NOT_JUDGED/);
  assert.match(codesOf(mod(f.dir, { mode: "commits" })), /MOD_MERGE_NOT_JUDGED/);
});

test("gap 93: a delist a merge's resolution makes is uncovered at the merge, and its own trailer clears it", () => {
  const build = (name, message) => {
    const f = fixture(name).write("plugins/a/plugin.json", listing("a")).commit("list a").landTools();
    f.branch("side").write("README", "side\n").commit("side work");
    f.checkout("main").write("OTHER", "main\n").commit("main work");
    f.startMerge("side").write("plugins/a/plugin.json", listing("a", { unlisted: true })).commit(message);
    return f;
  };
  const f = build("merge-delist", "Merge branch 'side'");
  const r = mod(f.dir, { mode: "commits" });
  assert.equal(count(r, "MOD_COMMIT_UNCOVERED"), 1);
  assert.deepEqual(r.hexes, [f.head()]);

  const g = build("merge-delist-exempt",
    "Merge branch 'side'\n\nModeration-Exempt: operator: taken down by hand while resolving, logged in the runbook");
  assert.equal(mod(g.dir, { mode: "commits" }).status, "green");
});

test("gap 93: a resolution that undoes main's relist is a delist, judged against what git would have written", () => {
  // Neither parent's bytes answer this one: the branch still has the listing
  // unlisted from before the relist, so "some parent was unlisted" would call
  // it inherited. What git would have written is main's relist.
  const f = fixture("merge-undo-relist").write("plugins/a/plugin.json", listing("a", { unlisted: true }))
    .commit("seed").landTools();
  f.branch("side").write("README", "side\n").commit("side work");
  f.checkout("main").write("plugins/a/plugin.json", listing("a"))
    .write("bot/moderation/2026-09-03-a-relist.json", entry("2026-09-03", "a", "relist")).commit("relist a");
  f.checkout("side").startMerge("main").write("plugins/a/plugin.json", listing("a", { unlisted: true }))
    .commit("Merge branch 'main' into side");
  const r = mod(f.dir, { mode: "commits" });
  assert.equal(count(r, "MOD_COMMIT_UNCOVERED"), 1);
  assert.deepEqual(r.hexes, [f.head()]);
});

test("gap 93: a branch's delist merged cleanly, or through a conflict kept whole, is one finding at the branch commit", () => {
  const f = fixture("merge-delist-dup").write("plugins/a/plugin.json", listing("a")).commit("list a").landTools();
  f.branch("side").write("plugins/a/plugin.json", listing("a", { unlisted: true })).commit("side delists a");
  const side = f.head();
  f.checkout("main").write("OTHER", "main\n").commit("main work");
  f.startMerge("side").commit("Merge branch 'side'");
  const clean = mod(f.dir, { mode: "commits" });
  assert.equal(count(clean, "MOD_COMMIT_UNCOVERED"), 1);
  assert.deepEqual(clean.hexes, [side]);

  // Conflicted: main rewrote the summary on the same line region, and the
  // resolution keeps both. The remerged file is conflict markers, so the
  // parents answer, and the branch's flag is the branch's act.
  const g = fixture("merge-delist-dup-conflict").write("plugins/a/plugin.json", listing("a")).commit("list a").landTools();
  g.branch("side").write("plugins/a/plugin.json", listing("a", { summary: "side's summary", unlisted: true }))
    .commit("side delists a");
  const side2 = g.head();
  g.checkout("main").write("plugins/a/plugin.json", listing("a", { summary: "main's summary" })).commit("main edits a");
  g.startMerge("side").write("plugins/a/plugin.json", listing("a", { summary: "main's summary", unlisted: true }))
    .commit("Merge branch 'side'");
  assert.ok(mergeOwnChanges(g.head(), g.dir).conflicted.has("plugins/a/plugin.json"),
    "the fixture has not built a conflict, so it is not testing the parents' answer");
  const conflicted = mod(g.dir, { mode: "commits" });
  assert.equal(count(conflicted, "MOD_COMMIT_UNCOVERED"), 1);
  assert.deepEqual(conflicted.hexes, [side2]);
});

test("gap 93: merging main into a branch and dropping a log entry main added is an edited log, at that merge only", () => {
  // Invisible to state mode as well: nothing is unlisted without a record,
  // the record is simply gone from main once the pull request merges.
  const e = "bot/moderation/2026-09-02-b-delist.json";
  const f = fixture("merge-drop-entry").write("plugins/a/plugin.json", listing("a")).commit("seed").landTools();
  f.branch("side").write("README", "side\n").commit("side work");
  f.checkout("main").write(e, entry("2026-09-02", "b", "delist")).commit("log an entry");
  f.checkout("side").startMerge("main").remove(e).commit("Merge branch 'main' into side");
  const merge = f.head();
  f.checkout("main").startMerge("side").commit("Merge pull request #1 from someone/side");
  assert.equal(fs.existsSync(path.join(f.dir, e)), false, "the fixture has not built what it says");
  const r = mod(f.dir, { mode: "commits" });
  assert.equal(count(r, "MOD_LOG_ENTRY_EDITED"), 1);
  assert.deepEqual(r.hexes, [merge]);
});

// ── M-T1.3: the advisory URL the withdrawal docs teach ──────────────────────
//
// No git here. This rule reads one document in the working tree, so its
// fixtures are one document in a temp directory — and the case that matters is
// the last one: a github.com link that is NOT an advisory stays green, because
// a canary that goes red for an ordinary link is a canary somebody deletes.

function docsFixture(name, body) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `astra-docs-${name}-`));
  tmpRoots.push(dir);
  if (body !== null) {
    fs.mkdirSync(path.join(dir, path.dirname(DOCS_DOC)), { recursive: true });
    fs.writeFileSync(path.join(dir, DOCS_DOC), body);
  }
  return dir;
}

test("M-T1.3: this repository's withdrawal docs name no advisory URL it does not serve", () => {
  const r = docsRule(REPO);
  assert.equal(r.status, "green", r.detail.join("\n"));
});

test("M-T1.3: the example this task deleted is red the moment it comes back", () => {
  // Verbatim the line that was in `tools/revocations/README.md` until today,
  // which is the mutation this rule exists for.
  const r = docsRule(docsFixture("restored",
    '```json\n{\n  "id": "ASTRA-2026-0001",\n' +
    '  "advisory_url": "https://github.com/mihailinl/astra-registry/security/advisories/ASTRA-2026-0001",\n' +
    "}\n```\n"));
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /MOD_13_DOCS_ADVISORY_EXAMPLE/);
  assert.match(codesOf(r), /MOD_13_DOCS_GITHUB_ADVISORY/, "the host leg has to fire on it too, not only the base leg");
});

test("M-T1.3: an advisory_url under any other base is red, github or not", () => {
  const r = docsRule(docsFixture("other-host",
    '"advisory_url": "https://advisories.example.invalid/ASTRA-2026-0001"\n'));
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /MOD_13_DOCS_ADVISORY_EXAMPLE/);
  assert.doesNotMatch(codesOf(r), /GITHUB/, "example.invalid is not a github host and must not be reported as one");
});

test("M-T1.3: a github.io advisory page is the same mistake with a different host", () => {
  const r = docsRule(docsFixture("pages",
    "The advisory is at https://mihailinl.github.io/advisories/ASTRA-2026-0001.html today.\n" +
    "Leave advisory_url out.\n"));
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /MOD_13_DOCS_GITHUB_ADVISORY/);
});

test("M-T1.3: MOD-13's own base is green, so M-T3.9's README edit lands without touching this rule", () => {
  const r = docsRule(docsFixture("base",
    `The bot sets it:\n\n    "advisory_url": "${ADVISORY_BASE}ASTRA-2026-0001"\n`));
  assert.equal(r.status, "green", r.detail.join("\n"));
});

test("M-T1.3: an ordinary github.com link is not what this rule is about", () => {
  const r = docsRule(docsFixture("plain-link",
    "The policy is at https://github.com/mihailinl/astra-registry/blob/main/docs/POLICY.md.\n\n" +
    "A hand-written advisory omits advisory_url.\n"));
  assert.equal(r.status, "green",
    `a link to a repository is not an advisory URL, and a rule red for one is a rule somebody deletes: ${r.detail.join("\n")}`);
});

test("M-T1.3: a document that has stopped mentioning the field is red, not vacuously green", () => {
  const r = docsRule(docsFixture("silent", "# Withdrawals\n\nOne JSON file per advisory.\n"));
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /MOD_13_DOCS_SILENT/);
});

test("M-T1.3: a document that has moved is red, because the rule would otherwise pass about nothing", () => {
  const r = docsRule(docsFixture("gone", null));
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /MOD_13_DOCS_ABSENT/);
});

// ── M-T5.8: a badge withdrawn says why (MOD-44) ─────────────────────────────

const publisher = (owner, extra = {}) => ({
  schema: "astra.registry.publisher/1", owner, display_name: owner, tier: "verified",
  verified_at: "2026-09-01", evidence: { kind: "domain", url: `https://${owner}.example/astra` }, ...extra,
});

const GOOD_REASON = "The domain evidence now names a different GitHub account, confirmed by the owner.";

test("M-T5.8: a publisher record removed with no trailer is red, and with a MOD-41 reason it is green", () => {
  const f = fixture("badge-remove").write("publishers/pub.json", publisher("pub")).commit("seed").landTools();
  f.remove("publishers/pub.json").commit("drop pub's badge");
  const bad = f.head();
  const red = mod(f.dir, { mode: "commits" });
  assert.equal(red.status, "red");
  assert.match(codesOf(red), /MOD_BADGE_UNCOVERED/);
  assert.ok(red.hexes.includes(bad), "the verdict names the commit an operator has to clear");

  const g = fixture("badge-remove-ok").write("publishers/pub.json", publisher("pub")).commit("seed").landTools();
  g.remove("publishers/pub.json").commit(`drop pub's badge\n\nBadge-Withdrawn: ${GOOD_REASON}`);
  assert.equal(mod(g.dir, { mode: "commits" }).status, "green");
});

test("M-T5.8: a Badge-Withdrawn reason MOD-41 refuses is red, naming its class, even beside a good one", () => {
  for (const [name, message] of [
    ["url", "Badge-Withdrawn: see https://evil.example/why for the reasons we removed it"],
    ["short", "Badge-Withdrawn: bad"],
    ["mixed", `Badge-Withdrawn: ${GOOD_REASON}\nBadge-Withdrawn: write to someone@example.org about this one`],
  ]) {
    const f = fixture(`badge-reason-${name}`).write("publishers/pub.json", publisher("pub")).commit("seed").landTools();
    f.remove("publishers/pub.json").commit(`drop pub's badge\n\n${message}`);
    const r = mod(f.dir, { mode: "commits" });
    assert.equal(r.status, "red", `${name}: a refused reason was accepted as a cover`);
    assert.match(codesOf(r), /MOD_BADGE_REASON_REFUSED/, name);
  }
});

test("M-T5.8: every way of saying less is a narrowing, and a renewal or a new record is not", () => {
  const was = publisher("pub", { covers: ["pub-org"], tier: "astra_team", expires_at: "2026-12-01" });
  const narrowings = {
    "covers loses a login": { ...was, covers: [] },
    "owner changes": { ...was, owner: "someone-else" },
    "tier lowered": { ...was, tier: "verified" },
    "expiry earlier": { ...was, expires_at: "2026-10-01" },
    "unreadable": null,
  };
  for (const [what, now] of Object.entries(narrowings)) {
    assert.ok(badgeNarrowing(was, now), `${what} is a narrowing and was not read as one`);
  }
  const noExpiry = publisher("pub");
  assert.ok(badgeNarrowing(noExpiry, { ...noExpiry, expires_at: "2027-01-01" }), "an expiry added where there was none");
  for (const [what, now] of Object.entries({
    "renewal": { ...was, expires_at: "2027-03-01", last_confirmed_at: "2026-09-24" },
    "a covers login added": { ...was, covers: ["pub-org", "pub-two"] },
    "display name only": { ...was, display_name: "Pub, Inc." },
    "case of a login": { ...was, covers: ["PUB-ORG"] },
  })) {
    assert.equal(badgeNarrowing(was, now), null, `${what} says no less and was read as a narrowing`);
  }
  assert.equal(badgeNarrowing(null, was), null, "a record created is a badge granted");

  // And through the walk, so the trigger is wired to the predicate.
  const f = fixture("badge-narrow-walk").write("publishers/pub.json", was).commit("seed").landTools();
  f.write("publishers/pub.json", { ...was, expires_at: "2027-03-01" }).commit("renew");
  f.write("publishers/new.json", publisher("new")).commit("a new badge");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green", "a renewal and a new record need no trailer");
  f.write("publishers/pub.json", { ...was, covers: [] }).commit("narrow it quietly");
  assert.match(codesOf(mod(f.dir, { mode: "commits" })), /MOD_BADGE_UNCOVERED/);
});

test("M-T5.8: history before the rule's own commit is not re-judged, and a later exemption clears", () => {
  const f = fixture("badge-start").write("publishers/pub.json", publisher("pub")).commit("seed");
  // Land the walk without the badge token: the walk starts, the badge rule does not.
  f.write("tools/moderation-coverage.mjs", "// the walk, before M-T5.8\n")
    .write("tools/priv-scan.mjs", "// the real one lives in the repository\n").commit("land the walk");
  f.remove("publishers/pub.json").commit("an unlogged withdrawal, before the badge rule existed");
  f.write("tools/moderation-coverage.mjs", `// the walk\n// ${BADGE_RULE_TOKEN}\n`).commit("M-T5.8 lands");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green", "a narrowing before the rule landed was re-judged");

  f.write("publishers/two.json", publisher("two")).commit("seed two");
  f.remove("publishers/two.json").commit("withdraw two quietly");
  const bad = f.head();
  assert.match(codesOf(mod(f.dir, { mode: "commits" })), /MOD_BADGE_UNCOVERED/);
  // A retro log entry informs nobody — MOD-44's notice is keyed on the commit.
  f.write("bot/moderation/2026-09-24-two-delist.json", entry("2026-09-24", "two", "delist")).commit("a log entry, after");
  assert.match(codesOf(mod(f.dir, { mode: "commits" })), /MOD_BADGE_UNCOVERED/);
  f.commit(`clear it\n\nModeration-Exempt: ${bad}: operator: withdrawn by hand, the publisher was told directly`);
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");
});

test("M-T5.8: a hand narrowing that copies the re-check's exemption is green, which is accepted (MOD-42)", () => {
  const f = fixture("badge-copy-exempt").write("publishers/pub.json", publisher("pub")).commit("seed").landTools();
  f.remove("publishers/pub.json")
    .commit("drop pub\n\nModeration-Exempt: publisher-recheck: evidence lapsed past the confirmation window");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");
});

// The re-check's own commit, run for real: the `run:` block of
// publisher-recheck.yml's "Commit whatever moved" step, extracted from the
// file and executed by bash in a fixture with a bare remote. A test of the
// description of the step (the message it "would" write) is the kind that
// survived every review of a release workflow here and was wrong.
const RECHECK = path.join(REPO, ".github", "workflows", "publisher-recheck.yml");

function recheckCommitStep() {
  const lines = fs.readFileSync(RECHECK, "utf8").split("\n");
  const at = lines.map((l, i) => (/^\s+- name: Commit whatever moved\s*$/.test(l) ? i : -1)).filter((i) => i >= 0);
  assert.equal(at.length, 1, `publisher-recheck.yml has ${at.length} "Commit whatever moved" step(s); this reads exactly one`);
  const runAt = lines.findIndex((l, i) => i > at[0] && /^\s+run: \|\s*$/.test(l));
  assert.ok(runAt > at[0] && !lines.slice(at[0] + 1, runAt).some((l) => /^\s+- name:/.test(l)),
    "the commit step's `run: |` is not where this test reads it");
  const body = [];
  let indent = null;
  for (let i = runAt + 1; i < lines.length; i++) {
    const l = lines[i];
    if (l.trim() === "") { body.push(""); continue; }
    const n = l.length - l.trimStart().length;
    if (indent === null) indent = n;
    if (n < indent) break;
    body.push(l.slice(indent));
  }
  assert.ok(body.some((l) => l.startsWith("git commit")), "the extracted block commits nothing");
  return body.join("\n");
}

function runRecheckCommit(f, log) {
  const bare = fs.mkdtempSync(path.join(os.tmpdir(), "astra-coverage-recheck-remote-"));
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "astra-coverage-recheck-temp-"));
  tmpRoots.push(bare, temp);
  execFileSync("git", ["init", "-q", "--bare", bare], { env: fixtureEnv(bare) });
  try { f.git("remote", "add", "origin", bare); } catch { /* already there */ }
  f.git("push", "-q", "-u", "origin", "HEAD:main");
  fs.writeFileSync(path.join(temp, "recheck.log"), log);
  // The step runs `node tools/lib/tree-modes.mjs HEAD` from the checkout
  // before it pushes (ops couplings 216). The module is copied where a
  // checkout has it and excluded from the tree, so no fixture commit — and so
  // nothing the canary walks — carries it.
  if (!fs.existsSync(path.join(f.dir, "tools", "lib", "tree-modes.mjs"))) {
    fs.cpSync(path.join(REPO, "tools", "lib"), path.join(f.dir, "tools", "lib"), { recursive: true });
    fs.appendFileSync(path.join(f.dir, ".git", "info", "exclude"), "/tools/lib/\n");
  }
  // And the policy its bounds are read from, beside it (ops couplings 215).
  if (!fs.existsSync(path.join(f.dir, "policy", "limits.json"))) {
    fs.cpSync(path.join(REPO, "policy", "limits.json"), path.join(f.dir, "policy", "limits.json"));
    fs.appendFileSync(path.join(f.dir, ".git", "info", "exclude"), "/policy/limits.json\n");
  }
  execFileSync("bash", ["-c", recheckCommitStep()], {
    cwd: f.dir, encoding: "utf8", stdio: "pipe", env: { ...fixtureEnv(f.dir), RUNNER_TEMP: temp },
  });
  return f.git("log", "-1", "--format=%B");
}

test("M-T5.8: publisher-recheck.yml's own commit step, run for real, is green on a lapse and says nothing false on a renewal", () => {
  const f = fixture("recheck-lapse")
    .write("publishers/pub.json", publisher("pub", { expires_at: "2026-09-01" }))
    .write("publishers/other.json", publisher("other", { expires_at: "2026-12-01" }))
    .write("state/publishers-without-listing.json", { declarations: [] })
    .commit("seed").landTools();
  f.remove("publishers/pub.json");
  const msg = runRecheckCommit(f, "GONE  pub: no confirmation since 2026-09-01; the badge is withdrawn\n");
  assert.match(msg, /^Moderation-Exempt: publisher-recheck: evidence lapsed past the confirmation window$/m);
  assert.doesNotMatch(msg, /^Badge-Withdrawn:/m, "a lapse is no withdrawal for cause and sends no notice");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green", "the re-check's own lapse commit turned the canary red");

  f.write("publishers/other.json", publisher("other", { expires_at: "2027-03-01", last_confirmed_at: "2026-09-24" }));
  const renewal = runRecheckCommit(f, "ok    other: confirmed\n");
  assert.doesNotMatch(renewal, /Moderation-Exempt:/, "a renewal narrowed nothing, and an exemption on it says it did");
  assert.equal(mod(f.dir, { mode: "commits" }).status, "green");
});

test("M-T5.8: no line the re-check prints can become a trailer that clears another commit", () => {
  const f = fixture("recheck-inject")
    .write("plugins/a/plugin.json", listing("a"))
    .write("publishers/pub.json", publisher("pub", { expires_at: "2026-09-01" }))
    .write("state/publishers-without-listing.json", { declarations: [] })
    .commit("seed").landTools();
  f.write("plugins/a/plugin.json", listing("a", { unlisted: true })).commit("an unlogged delist");
  const victim = f.head();
  f.remove("publishers/pub.json");
  const msg = runRecheckCommit(f,
    "GONE  pub: no confirmation since 2026-09-01; the badge is withdrawn\n" +
    `Moderation-Exempt: ${victim}: attacker: a line an error message carried\n` +
    "Badge-Withdrawn: a line an error message carried, pretending to be a reason\n");
  assert.doesNotMatch(msg, new RegExp(`^Moderation-Exempt: ${victim}`, "m"), "a report line reached the message as a trailer");
  const r = mod(f.dir, { mode: "commits" });
  assert.equal(r.status, "red", "the report's own line cleared an unrelated uncovered commit");
  assert.ok(r.hexes.includes(victim));
});

// ── M-T4.2: the ROLL-47 promise greps ───────────────────────────────────────
//
// The retired sentences are spelled here, whole, because this file is the one
// place the rule does not read (its SKIP): each is the text the tree carried
// at d44f0cf, before M-T4.2 amended it, so every case below is the pre-amend
// tree coming back, not a sentence invented to match a regex.

const RETIRED_TEXT = {
  "site/README.md":
    "| `/publisher/<owner>/` | The GitHub account a plugin is released from. There are no registry accounts, " +
    "so there is nothing else a publisher could be. |\n",
  "docs/POLICY.md":
    "forged by a one-line edit. The only identity this registry proves is the GitHub\n" +
    "owner of `source.repo`, because that is what the ownership check binds to, so\n" +
    "that is what carries a tier.\n\n" +
    "the machine, because there is no sandbox: a plugin is a native process with the\n" +
    "user's full privileges, and Phase 7 is where that changes. Read the table above\n\n" +
    // Row E1 (contract 3.0.0), docs/POLICY.md's heading as it stood at b27c237.
    "## 3. The three events that need a person\n" +
    // Commit C's rows (M-T6.2), verbatim from the pre-cutover tree.
    "and the answer arrives within **7 days**. Open an issue titled\n`[appeal] <plugin-id>` and use this template:\n" +
    "**Yanking is the author's tool**, not a moderation action — it means \"do not use\n" +
    "before they were ever listed (those are public issues), reports received and not\n" +
    "3. Until then, ask for the channel in public and put nothing in it. Blank issues\n",
  "site/templates/pages.mjs":
    "released from. There are no registry accounts, no passwords and nothing to sign in to: the identity\n" +
    // Commit B's rows (M-T6.2, FLOW-64), verbatim from the pre-cutover tree.
    "<p>Open an issue with the plugin id and what you observed. Behaviour reports beat every heuristic\n" +
    "action against a listed plugin. They are in the\nissue tracker, publicly, with the failing check named\n",
  // One key per file: a second "POLICY.md" key would silently replace the
  // first, and the fixture would stop carrying E1's sentence.
  "POLICY.md":
    // Row E1 (contract 3.0.0), POLICY.md §8 as it stood at b27c237.
    "**Exactly three events take blocking human review**, and the SLA on those three\n" +
    "is **48 hours**: a first listing, a newly requested high-risk permission\n\n" +
    // Commit B's row C1-appeal (M-T6.2, FLOW-64), verbatim from the pre-cutover tree.
    "## 9. Appeals and reports\n\n" +
    "Open an issue. A rejection names the check that failed and the file it failed\n" +
    "in — if it does not, that is a bug in the bot and worth reporting on its own.\n" +
    "- An author may **yank** a version (`\"yanked\": true`). It leaves the index and\n",
  "SECURITY.md":
    "Reporting a vulnerability: open a private security advisory on this repository,\n" +
    "or email the address in the repository profile.\n" +
    "holding a high-risk permission, out-of-band notification to the author on every\n" +
    "publish (so a takeover victim sees it happen), permission-diff re-consent, and\n",
  "docs/RUNBOOK.md":
    "Expect a new comment within minutes. For `/approve` it is a full check table\n",
  "bot/moderation/README.md":
    "A refusal is not in here. A submission that never got listed is a public issue\n",
  "README.md":
    "CI build and attest it, and the registry picks it up — by a `/release v0.2.0`\n" +
    "comment on your listing issue within minutes, or by a daily backstop that polls\n",
};

/** A tree holding both named documents, amended, plus whatever `extra` says. */
function promisesFixture(name, extra = {}) {
  const f = fixture(`roll47-${name}`)
    .write("site/README.md", "| `/publisher/<owner>/` | The registry itself has no accounts. |\n")
    .write("docs/POLICY.md", "# Policy\n\nA badge is keyed on the GitHub owner.\n");
  for (const [rel, text] of Object.entries(extra)) f.write(rel, text);
  return f.commit(`fixture ${name}`);
}

const roll47 = (dir, opts = {}) => roll47Rule(dir, { scannedFloor: 0, ...opts });

test("M-T4.2: this repository restates no promise ROLL-47 has retired, and read what it had to", () => {
  const r = roll47Rule(REPO);
  assert.equal(r.status, "green", r.detail.join("\n"));
  for (const named of ROLL47_NAMED) {
    assert.ok(fs.existsSync(path.join(REPO, named)), `${named} is not in the tree the rule is asked about`);
  }
});

test("M-T4.2: the pre-amend tree is red, once per sentence, naming the file", () => {
  const f = promisesFixture("pre-amend", RETIRED_TEXT);
  const r = roll47(f.dir);
  assert.equal(r.status, "red");
  const said = r.detail.join("\n");
  for (const rel of Object.keys(RETIRED_TEXT)) assert.match(said, new RegExp(`^${rel.replace(/[.]/g, "\\.")} says`, "m"));
  // Two A1 sentences, one A2, one sandbox, two E1, commit B's three and commit
  // C's ten: nineteen findings, and none merged into another.
  assert.deepEqual([...new Set(r.codes)], ["ROLL47_PROMISE_RESTATED"]);
  assert.equal(r.detail.filter((d) => / says "/.test(d)).length, 19);
  for (const p of ROLL47_PROMISES) assert.match(said, new RegExp(`row ${p.row}\\b`), `row ${p.row} did not fire`);
});

test("M-T4.2: each literal is found across a line break and in any case, and each row alone reds", () => {
  for (const p of ROLL47_PROMISES) {
    const words = p.literal.split(" ");
    const mid = Math.max(1, Math.floor(words.length / 2));
    const wrapped = `${words.slice(0, mid).join(" ").toUpperCase()}\n   ${words.slice(mid).join(" ")}`;
    const f = promisesFixture(`row-${p.row}`, { "docs/extra.md": `Some prose, then ${wrapped}, then more.\n` });
    const r = roll47(f.dir);
    assert.equal(r.status, "red", `row ${p.row} wrapped as ${JSON.stringify(wrapped)} was not found`);
    assert.match(r.detail.join("\n"), new RegExp(`^docs/extra\\.md says ".*" \\(ROLL-47 row ${p.row},`, "m"));
  }
});

test("M-T4.2: an author's README is the author's words, and the amended sentences are green", () => {
  const f = promisesFixture("authors", {
    "plugins/a/readme/README.md": "This plugin has no registry accounts and Phase 7 of its roadmap is a sandbox.\n",
    "registry/v1/index.json": "{\"readme\": \"There are no registry accounts\"}\n",
    "site/README.md": "The registry itself has no accounts, so a publisher page is always a GitHub owner.\n",
  });
  const r = roll47(f.dir);
  assert.equal(r.status, "green", r.detail.join("\n"));
});

test("M-T4.2: a scan that lost its subject or read almost nothing is red, not clean", () => {
  const gone = fixture("roll47-gone").write("README.md", "# nothing\n").commit("no named documents");
  const r = roll47(gone.dir);
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /ROLL47_SUBJECT_ABSENT/);

  const f = promisesFixture("floor");
  const small = roll47Rule(f.dir);
  assert.equal(small.status, "red", "two files read is below the floor the real tree sets");
  assert.match(codesOf(small), /ROLL47_SCAN_FLOOR/);

  const notRepo = fs.mkdtempSync(path.join(os.tmpdir(), "astra-coverage-roll47-norepo-"));
  tmpRoots.push(notRepo);
  const broken = roll47Rule(notRepo, { scannedFloor: 0 });
  assert.equal(broken.status, "red");
  assert.match(codesOf(broken), /ROLL47_SCAN_FAILED|ROLL47_SUBJECT_ABSENT/);
});

// ── M-T5.7: the reserved-id mirror ──────────────────────────────────────────
//
// No network in any of these. The rule takes its reader as an argument
// precisely so that the four answers a forge can give — the file, a 404, an
// unreachable host, a HEAD that does not resolve — are all four testable, and
// so that a test suite never depends on github.com being up.

const SPEC_URL = "https://raw.githubusercontent.com/mihailinl/AstraPlugins/master/spec/reserved-ids.yaml";

const specYaml = ({ reserved, prefixes, pattern = "^[a-z0-9][a-z0-9-]{0,62}$" }) =>
  "# Mirrored from astra-registry@0000000:policy/reserved-ids.json (AP-7).\n" +
  "# first_party_repos and first_party_owners are deliberately NOT mirrored.\n" +
  "reserved:\n" + reserved.map((r) => `  - ${r}\n`).join("") +
  "reserved_prefixes:\n" + prefixes.map((p) => `  - "${p}"\n`).join("") +
  `id_pattern: "${pattern}"\n`;

const serves = (text) => async () => ({ kind: "spec", url: SPEC_URL, branch: "master", text });

const ours = loadPolicyReserved(REPO);

test("M-T5.7: the mirror compares the list this repository actually holds", () => {
  // The plan predicted 30 reserved ids; M-T1.1 landed 22 and 3 prefixes on
  // 2026-09-19, having released eight panel names (about, docs, feed, help,
  // new, rss, search, sitemap) on purpose. The floor is what was measured, and
  // WHICH names are reserved is tools/selftest/validation.mjs's assertion, not
  // a second list here.
  assert.ok(ours.reserved.length >= 20, `${ours.reserved.length} reserved id(s); there were 22 on 2026-09-19`);
  assert.ok(ours.prefixes.length >= 3, `${ours.prefixes.length} prefix(es); there were 3 on 2026-09-19`);
});

test("M-T5.7: an equal mirror is green", async () => {
  const r = await mirrorRule(REPO, { readSpec: serves(specYaml({ reserved: ours.reserved, prefixes: ours.prefixes })) });
  assert.equal(r.status, "green", r.detail.join("\n"));
});

test("M-T5.7: a name we reserve and the spec does not says re-mirror", async () => {
  // `moderation`, not `rss`: the plan's canary named `rss`, which ID-66
  // RELEASED on 2026-09-19. Written against `rss` this case would pass for the
  // wrong reason — the two lists agree about rss, because neither holds it.
  assert.ok(ours.reserved.includes("moderation"), "policy/reserved-ids.json no longer reserves `moderation`");
  const r = await mirrorRule(REPO, {
    readSpec: serves(specYaml({ reserved: ours.reserved.filter((n) => n !== "moderation"), prefixes: ours.prefixes })),
  });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /RESERVED_MIRROR_NAME_MISSING/);
  assert.match(r.detail.join("\n"), /re-mirror/);
  assert.match(r.detail.join("\n"), /moderation/);
});

test("M-T5.7: a name the spec reserves and we do not says re-mirror too", async () => {
  const r = await mirrorRule(REPO, {
    readSpec: serves(specYaml({ reserved: [...ours.reserved, "sitemap"], prefixes: ours.prefixes })),
  });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /RESERVED_MIRROR_NAME_EXTRA/);
});

test("M-T5.7: a prefix that drifts in either direction is the same alarm", async () => {
  const dropped = await mirrorRule(REPO, {
    readSpec: serves(specYaml({ reserved: ours.reserved, prefixes: ours.prefixes.filter((p) => p !== "astra-") })),
  });
  assert.match(codesOf(dropped), /RESERVED_MIRROR_PREFIX_MISSING/);

  const added = await mirrorRule(REPO, {
    readSpec: serves(specYaml({ reserved: ours.reserved, prefixes: [...ours.prefixes, "minice-"] })),
  });
  assert.match(codesOf(added), /RESERVED_MIRROR_PREFIX_EXTRA/);
});

test("M-T5.7: no reserved name or prefix ever reaches the verdict's `ids`", async () => {
  // `astra-` is not a plugin id, and `bot/lib/alert-verdict.mjs` checks every
  // entry of `ids` against the id grammar before the channel will carry the
  // message. A drift alarm that put one there would arrive as
  // E_VERDICT_UNSENDABLE — the alarm complaining about itself.
  const r = await mirrorRule(REPO, {
    readSpec: serves(specYaml({ reserved: ours.reserved, prefixes: [...ours.prefixes, "minice-"] })),
  });
  assert.deepEqual(r.ids, []);
  const lines = ruleNames().map((n) => (n === "reserved-id-mirror"
    ? { rule: n, ...r }
    : { rule: n, status: "green", codes: [], ids: [], hexes: [], detail: [] }));
  const composed = compose({ lines, bad: [] });
  assert.match(composed.verdict.codes.join(" "), /RESERVED_MIRROR_PREFIX_EXTRA/);
  assert.notDeepEqual(composed.verdict.codes, ["E_VERDICT_UNSENDABLE"],
    "the drift alarm arrived as a complaint about the alarm");
});

test("M-T5.7: before AP-7, an absent file was pending and named AP-7", async () => {
  // `ap7Landed: false` is passed explicitly now, because the constant it
  // overrides was flipped on 2026-09-20. The branch is still in the code and
  // still worth pinning: it is the shape of every rule this estate writes
  // against another repository's unlanded task, and getting it wrong in the
  // other direction — red from the day it lands until the day the other task
  // does — is what TRUST-45 calls the rule somebody switches off in between.
  const r = await mirrorRule(REPO, {
    ap7Landed: false,
    readSpec: async () => ({ kind: "absent", url: SPEC_URL, branch: "master" }),
  });
  assert.equal(r.status, "pending", "a rule red from today until R3 is a rule somebody switches off");
  assert.deepEqual(r.codes, []);
  assert.match(r.detail.join("\n"), /AP-7/);
  assert.match(r.detail.join("\n"), /spec\/reserved-ids\.yaml/);
});

test("M-T5.7: once AP-7 has landed, the same 404 is a deletion and is red", async () => {
  const r = await mirrorRule(REPO, {
    ap7Landed: true,
    readSpec: async () => ({ kind: "absent", url: SPEC_URL, branch: "master" }),
  });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /RESERVED_MIRROR_SPEC_DELETED/);
});

test("M-T5.7: AP7_LANDED is flipped, so an absent mirror is a deletion and not a wait", async () => {
  // This test used to assert the constant was `false` and that the rule nagged
  // about it on every green run, with the message "AP-7 has landed; this
  // assertion and the nag below both retire". AP-7 landed as AstraPlugins
  // `1b8849c` on 2026-09-20 and both retired, so what it pins now is the other
  // side: the constant is true, and the rule no longer nags.
  //
  // The design worth keeping is that the nag is what found it. A constant that
  // records a fact living in another repository's history cannot verify
  // itself, so instead it was written to say, on every successful run, that it
  // had not been checked — the only thing a hand-maintained fact can do for
  // itself, and strictly better than a comment nobody executes.
  assert.equal(AP7_LANDED, true, "AP-7 landed 2026-09-20; a 404 is now a deletion");
  const r = await mirrorRule(REPO, { readSpec: serves(specYaml({ reserved: ours.reserved, prefixes: ours.prefixes })) });
  assert.doesNotMatch(r.detail.join("\n"), /AP7_LANDED/, "the rule still nags about a constant that has been flipped");
});

test("M-T5.7: an unresolvable default branch and an unreachable file both name the URL", async () => {
  const noBranch = await mirrorRule(REPO, {
    readSpec: async () => ({ kind: "no-branch", remote: ASTRAPLUGINS_URL, why: "no symbolic HEAD" }),
  });
  assert.equal(noBranch.status, "red");
  assert.match(codesOf(noBranch), /RESERVED_MIRROR_BRANCH_UNRESOLVED/);
  assert.match(noBranch.detail.join("\n"), /AstraPlugins/,
    "the plan asks for the URL by name: an operator clearing this has to know which remote failed");

  const down = await mirrorRule(REPO, {
    readSpec: async () => ({ kind: "unreachable", url: SPEC_URL, branch: "master", why: "HTTP 502" }),
  });
  assert.equal(down.status, "red");
  assert.match(codesOf(down), /RESERVED_MIRROR_UNREACHABLE/);
  assert.match(down.detail.join("\n"), new RegExp(SPEC_URL.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
});

test("M-T5.7: a spec whose shape is not the one AP-7 defines is one code, not forty", async () => {
  const renamed = await mirrorRule(REPO, { readSpec: serves("reserved_ids:\n  - astra\nreserved_prefixes:\n  - astra-\n") });
  assert.equal(renamed.status, "red");
  assert.match(codesOf(renamed), /RESERVED_MIRROR_UNPARSEABLE/);
  assert.doesNotMatch(codesOf(renamed), /NAME_MISSING/,
    "a renamed member must not read as every name in this repository having been dropped");

  const nested = await mirrorRule(REPO, { readSpec: serves("reserved:\n  ids:\n    - astra\n") });
  assert.match(codesOf(nested), /RESERVED_MIRROR_UNPARSEABLE/);
});

test("M-T5.7: the parser reads comments, quotes and flow lists, and refuses what it does not know", () => {
  const doc = parseReservedIdsYaml(
    "# a header\nreserved:  # the names\n  - astra\n  - 'account'\n  - \"api\"\n" +
    'reserved_prefixes: [astra-, "official-"]\nid_pattern: "^[a-z0-9][a-z0-9-]{0,62}$"\n',
  );
  assert.deepEqual(doc.reserved, ["astra", "account", "api"]);
  assert.deepEqual(doc.reserved_prefixes, ["astra-", "official-"]);
  assert.equal(doc.id_pattern, "^[a-z0-9][a-z0-9-]{0,62}$");
  assert.throws(() => parseReservedIdsYaml("reserved:\n\t- astra\n"), /tab/);
  assert.throws(() => parseReservedIdsYaml("- astra\n"), /under no key/);
});

test("M-T5.7: the remote this rule reads is the one the repository declares", () => {
  // Two copies of a URL is two copies that can disagree, and the day B-T1.4
  // moves the declaration out of ingest.yml into astra-plugins.pin this rule
  // must follow it rather than go red.
  const declared = astraPluginsRemote(REPO);
  assert.equal(declared.url, ASTRAPLUGINS_URL,
    `${declared.source} names ${declared.url} and the rule's fallback names ${ASTRAPLUGINS_URL}`);
  assert.notEqual(declared.source, "tools/coverage/reserved-id-mirror.mjs",
    "no file in this repository declares AstraPlugins' URL any more; the rule is running on its fallback");
  assert.equal(repoSlug(declared.url), "mihailinl/AstraPlugins");
});

// ── M-T2.1: no AstraPlugins example takes the staging listing id ────────────
//
// No network in any of these either, and for the same reason: the rule takes
// its reader as an argument so that every answer a forge can give — the
// examples, an unresolvable HEAD, a clone that failed — is testable without
// github.com being up. The one thing these cannot prove is that the real
// partial clone works, which is why `tools/coverage/examples-staging-id.mjs`
// is a step in the scheduled job and not only a module with tests.

const STAGING_ID = stagingListingId(
  JSON.parse(fs.readFileSync(path.join(REPO, "policy", "reserved-ids.json"), "utf8")),
);

/** The remote the repository declares, so these cases read the same URL the job will. */
const AP_REMOTE = astraPluginsRemote(REPO);

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const toml = ({ id, extra = "" }) =>
  `# an example\n[plugin]\nid = "${id}"\nname = "Example"\nversion = "0.1.0"\n${extra}\n[entry]\ncommand = "./bin/plugin"\n`;

/** An AstraPlugins whose examples are exactly these `{dir: id}` pairs. */
const servesExamples = (pairs, branch = "master") => async (url) => ({
  kind: "examples", url, branch,
  files: Object.entries(pairs).map(([dir, id]) => ({ path: `examples/${dir}/plugin.toml`, text: toml({ id }) })),
});

const ELEVEN = {
  "bad-apple": "bad-apple", companion: "companion-cat", "dice-roller": "dice-roller", doom: "doom",
  "echo-stt": "echo-stt", "json-tools": "json-tools", "mock-stt": "mock-stt",
  "telegram-client": "telegram-client", "text-utils": "text-utils", "tone-tts": "tone-tts",
  "web-chat": "web-chat",
};

test("M-T2.1: the id this rule is about is the one the registry reserves", () => {
  // The floor under every case below. Written first because all of them pass
  // vacuously against `null`: a rule looking for nothing finds nothing.
  assert.ok(STAGING_ID, "policy/reserved-ids.json reserves no staging_listing_id (M-T2.1)");
  assert.ok(STAGING_ID.startsWith("astra-"),
    `${STAGING_ID} does not carry a reserved prefix, so the repository it is published from needs no ` +
    "first-party exception and half of what this rule protects is not what the plan describes");
});

test("M-T2.1: the eleven examples AstraPlugins ships today are green", async () => {
  const r = await examplesRule(REPO, { readExamples: servesExamples(ELEVEN), remote: AP_REMOTE });
  assert.equal(r.status, "green", r.detail.join("\n"));
  assert.match(r.detail.join("\n"), /11 examples/);
});

test("M-T2.1: an example that declares the id is red and names the file", async () => {
  const r = await examplesRule(REPO, {
    readExamples: servesExamples({ ...ELEVEN, "withdrawal-demo": STAGING_ID }), remote: AP_REMOTE,
  });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /EXAMPLES_STAGING_ID_TAKEN/);
  assert.match(r.detail.join("\n"), /examples\/withdrawal-demo\/plugin\.toml/);
});

test("M-T2.1: an example DIRECTORY named for the id is the same alarm", async () => {
  // One rename from being the first case, and it is the shape somebody
  // reaches for first: make the directory, then decide what to call the
  // plugin inside it.
  const r = await examplesRule(REPO, {
    readExamples: servesExamples({ ...ELEVEN, [STAGING_ID]: "withdrawal-demo" }), remote: AP_REMOTE,
  });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /EXAMPLES_STAGING_ID_TAKEN/);
  assert.match(r.detail.join("\n"), new RegExp(`examples/${STAGING_ID}/`));
});

test("M-T2.1: an unresolvable default branch names the URL, and so does a clone that failed", async () => {
  // Seam 16's fixture, both halves. An operator clearing this has to know
  // which remote failed before they can do anything about it.
  const noBranch = await examplesRule(REPO, {
    readExamples: async (url) => ({ kind: "no-branch", url, why: "no symbolic HEAD" }),
    remote: AP_REMOTE,
  });
  assert.equal(noBranch.status, "red");
  assert.match(codesOf(noBranch), /EXAMPLES_BRANCH_UNRESOLVED/);
  assert.match(noBranch.detail.join("\n"), new RegExp(escapeRe(AP_REMOTE.url)));

  const down = await examplesRule(REPO, {
    readExamples: async (url) => ({ kind: "unreachable", url, branch: "master", why: "fatal: unable to access" }),
    remote: AP_REMOTE,
  });
  assert.equal(down.status, "red");
  assert.match(codesOf(down), /EXAMPLES_UNREACHABLE/);
  assert.match(down.detail.join("\n"), new RegExp(escapeRe(AP_REMOTE.url)));
});

test("M-T2.1: a walk that found no example is red, not green about nothing", async () => {
  const r = await examplesRule(REPO, { readExamples: servesExamples({}), remote: AP_REMOTE });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /EXAMPLES_NONE_FOUND/);
  assert.doesNotMatch(codesOf(r), /STAGING_ID_TAKEN/,
    "an empty walk must not also report the thing it could not look for");
});

test("M-T2.1: a manifest whose `[plugin] id` cannot be read is reported, not passed over", async () => {
  const r = await examplesRule(REPO, {
    readExamples: async (url) => ({
      kind: "examples", url, branch: "master",
      files: [
        { path: "examples/ok/plugin.toml", text: toml({ id: "ok" }) },
        // `id` under another table is not this file's id, and a rule that read
        // it as one would be answering a question nobody asked.
        { path: "examples/odd/plugin.toml", text: "[entry]\nid = \"odd\"\ncommand = \"./bin/plugin\"\n" },
      ],
    }),
    remote: AP_REMOTE,
  });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /EXAMPLES_MANIFEST_UNREAD/);
  assert.match(r.detail.join("\n"), /examples\/odd\/plugin\.toml/);
});

test("M-T2.1: with the reservation taken back out, the rule says so rather than going quiet", async () => {
  const dir = fixture("no-staging-id").write("policy/reserved-ids.json", { reserved: [], reserved_prefixes: [] }).dir;
  const r = await examplesRule(dir, { readExamples: servesExamples(ELEVEN), remote: AP_REMOTE });
  assert.equal(r.status, "red");
  assert.match(codesOf(r), /EXAMPLES_STAGING_ID_UNRESERVED/);
});

test("M-T2.1: the reserved id never reaches the verdict's `ids`, and the rule declares its network", async () => {
  // `astra-withdrawal-canary` is a well-formed plugin id, so this would not
  // have been caught by the grammar the way `astra-` was in M-T5.7. The reason
  // is the other one: `ids` is the plugins a finding is ABOUT, and a reader
  // scanning an alarm for which of THEIR listings is in trouble must not find
  // our own canary's name in that column.
  const r = await examplesRule(REPO, {
    readExamples: servesExamples({ ...ELEVEN, "withdrawal-demo": STAGING_ID }), remote: AP_REMOTE,
  });
  assert.equal(r.status, "red");
  assert.deepEqual(r.ids, []);
  assert.match(r.detail.join("\n"), new RegExp(escapeRe(STAGING_ID)), "and it is in `detail`, where a human reads it");

  assert.equal(RULES.find((x) => x.name === "examples-staging-id")?.network, true,
    "the examples rule is registered without `network: true`, and it is the second rule here that leaves the runner");
});

test("M-T2.1: the path grammar and the id reader, at their edges", () => {
  assert.ok(EXAMPLE_RE.test("examples/doom/plugin.toml"));
  assert.ok(!EXAMPLE_RE.test("examples/doom/src/plugin.toml"), "a nested manifest is not an example's manifest");
  assert.ok(!EXAMPLE_RE.test("staging/doom/plugin.toml"), "AP-12's staging/ is not examples/");

  assert.equal(pluginId('[plugin]\nid = "doom"\n'), "doom");
  assert.equal(pluginId("[plugin]\nid = 'doom'  # quoted the other way\n"), "doom");
  assert.equal(pluginId('[entry]\nid = "doom"\n'), null, "another table's id is not the plugin's");
  assert.equal(pluginId('# id = "doom"\n[plugin]\nname = "Doom"\n'), null, "a commented-out id declares nothing");
  assert.equal(pluginId('[plugin]\nname = "Doom"\nid = "doom"\n'), "doom", "order inside the table is free");
});

// ── the register, and the rule that never ran ───────────────────────────────

const finding = (rule, status = "green", extra = {}) =>
  ({ rule, status, codes: [], ids: [], hexes: [], detail: [], ...extra });

test("a declared rule that wrote no finding is red, whatever its step's exit code said", () => {
  const all = ruleNames().map((n) => finding(n));
  assert.equal(compose({ lines: all, bad: [] }).status, "green");

  const missing = all.slice(1);
  const r = compose({ lines: missing, bad: [] });
  assert.equal(r.status, "red");
  assert.match(r.verdict.codes.join(" "), /E_RULE_DID_NOT_REPORT/);
  assert.match(r.summary.join("\n"), new RegExp(`MISSING\\s+${ruleNames()[0]}`));
});

test("a rule that reported and is not in the register is red", () => {
  const lines = [...ruleNames().map((n) => finding(n)), finding("a-rule-nobody-declared")];
  const r = compose({ lines, bad: [] });
  assert.equal(r.status, "red");
  assert.match(r.verdict.codes.join(" "), /E_RULE_UNDECLARED/);
});

test("one rule reporting twice is red, because one of the two came from somewhere", () => {
  const lines = [...ruleNames().map((n) => finding(n)), finding(ruleNames()[0])];
  const r = compose({ lines, bad: [] });
  assert.equal(r.status, "red");
  assert.match(r.verdict.codes.join(" "), /E_RULE_REPORTED_TWICE/);
});

test("a `pending` rule never turns the canary red, and its sentence is still on the run page", () => {
  const lines = ruleNames().map((n) => finding(n, n === "keepalive-age" ? "pending" : "green"));
  const r = compose({ lines, bad: [] });
  assert.equal(r.status, "green");
  assert.match(r.summary.join("\n"), /pending\s+keepalive-age/);
});

test("the verdict this job sends is one `bot/lib/alert-verdict.mjs` will carry", () => {
  const lines = ruleNames().map((n) => finding(n, "red", {
    codes: ["MOD_COMMIT_UNCOVERED"], ids: ["astra-chess"], hexes: ["a".repeat(40)],
  }));
  const r = compose({ lines, bad: [] });
  assert.equal(r.verdict.check, "coverage-canary");
  assert.deepEqual(r.verdict.codes, ["MOD_COMMIT_UNCOVERED"], "one code repeated is one thing wrong");
  assert.deepEqual(r.verdict.ids, ["astra-chess"]);
});

test("a verdict the channel would refuse becomes a red verdict saying so, never silence", () => {
  const lines = ruleNames().map((n) => finding(n, "red", { codes: ["not a fixed code"] }));
  const r = compose({ lines, bad: [] });
  assert.equal(r.status, "red");
  assert.deepEqual(r.verdict.codes, ["E_VERDICT_UNSENDABLE"]);
});

test("every register entry names a script that exists and a task that owns it", () => {
  assert.ok(RULES.length >= 5, `${RULES.length} rules registered; there were 5 on 2026-09-19`);
  for (const rule of RULES) {
    assert.ok(fs.existsSync(path.join(REPO, rule.script)), `${rule.name} names ${rule.script}, which is not in the tree`);
    assert.match(rule.owner, /T\d|RC-/, `${rule.name} names no owning task`);
    assert.ok(rule.what && rule.what.length > 20, `${rule.name} does not say what is true when it is green`);
    assert.equal(typeof rule.network, "boolean", `${rule.name} does not say whether it needs the network`);
  }
});

// ── the workflow ────────────────────────────────────────────────────────────
//
// These three live here rather than in `bot/tests/workflows.test.mjs`. That
// file is shared — RC-R1-0 landed in it an hour before this task, M-T3.5 adds
// a case to it at R3 — and its generic `alerts` tests already cover this
// workflow's alert job for free. Three assertions about one workflow do not
// need to be written into the one file every lane in the batch is editing.

const WORKFLOW = path.join(REPO, ".github", "workflows", "moderation-coverage.yml");
const workflowSrc = () => fs.readFileSync(WORKFLOW, "utf8");

test("the canary is scheduled, because a GITHUB_TOKEN push starts no run", () => {
  const src = workflowSrc();
  assert.match(src, /^\s+schedule:$/m, "no schedule: the commits this canary judges are made by the automatic token");
  const cron = /^\s+- cron: '(.+)'$/m.exec(src)?.[1];
  assert.equal(cron, "*/15 * * * *");

  // The cron and the receiver's bound are one decision in two files: the
  // bound is computed from `interval_seconds` (`boundMinutes`, a day for a
  // poster GitHub schedules), so an interval that is not this cron's is a
  // bound nobody chose.
  const check = CHECKS.find((c) => c.name === "coverage-canary");
  assert.ok(check, "bot/lib/alert-checks.mjs lists no `coverage-canary` check for this workflow to post to");
  assert.equal(check.interval_seconds, 900,
    "the receiver check's interval and this workflow's cron disagree; one of the two has to move");
  assert.match(check.source, /moderation-coverage\.yml/);
});

test("the canary replaces an older unfinished run, because every run recomputes from the whole history", () => {
  const src = workflowSrc();
  const group = /concurrency:\n\s+group: moderation-coverage\n(?:\s+#.*\n)*\s+cancel-in-progress: (\w+)/.exec(src);
  assert.ok(group, "the concurrency block is not where this test reads it; it has been reshaped");
  assert.equal(group[1], "true",
    "queued, one run whose alert job never gets a runner holds the group and every newer run is cancelled " +
    "(2026-11-05 to 11-10, 69 runs); cancelling is safe only because each run walks all of history");
  assert.match(src, /fetch-depth: 0/, "cancelling loses nothing only while every run walks the whole history");
});

test("the check job fetches all of history, and every rule step is `if: always()`", () => {
  const src = workflowSrc();
  assert.match(src, /fetch-depth: 0/, "without it both walks see a shallow history and report green about what they missed");

  // Every `node tools/…` step in `check` runs unconditionally, so one red rule
  // does not hide the rules after it.
  const steps = [...src.matchAll(/- name: [^\n]*\n(\s+)(?:# [^\n]*\n\s+)*if: (always\(\)[^\n]*)\n\s+run: (node [^\n]+)/g)];
  const runners = [...src.matchAll(/run: node (tools\/[^\s]+\.mjs)/g)].map((m) => m[1]);
  for (const rule of RULES) {
    assert.ok(runners.includes(rule.script),
      `${rule.name} is in the register and no step in ${path.basename(WORKFLOW)} runs ${rule.script}`);
  }
  assert.ok(steps.length >= RULES.length,
    `${steps.length} step(s) carry \`if: always()\` and ${RULES.length} rules are registered`);
});

test("nothing in a signing or publishing workflow runs these rules (MOD-46)", () => {
  const dir = path.join(REPO, ".github", "workflows");
  const offenders = [];
  for (const name of fs.readdirSync(dir).filter((n) => n.endsWith(".yml"))) {
    if (name === "moderation-coverage.yml") continue;
    const src = fs.readFileSync(path.join(dir, name), "utf8");
    for (const rule of RULES) {
      if (src.includes(rule.script)) offenders.push(`${name} runs ${rule.script}`);
    }
  }
  assert.equal(offenders.join("\n"), "",
    "a moderation or privacy check inside a signing or publishing job is a check that can delay a takedown");
});

// ── keepalive-age: two questions, and a clock for each ─────────────────────
//
// Gap 68's shape under another spelling (ops register, entry 93). The rule
// dated the file with `git log -1 --format=%aI -- state/keepalive.json`, which
// simplifies through a merge TREESAME to its branch parent and dates the BRANCH
// commit, at the time it was first written. This estate merges every pull
// request with a merge commit, and `state/README.md` invites a hand keepalive.

const keepaliveDoc = (month, by = "hand") => ({ $comment: "fixture", month, at: `${month}-15T00:00:00Z`, by, run: null });

/** `git` with both clocks set: `when` is one instant, or [author, committer]. */
function dated(f, when, ...args) {
  const [author, committer] = Array.isArray(when) ? when : [when, when];
  execFileSync("git", ["-C", f.dir, ...args], {
    stdio: "pipe", env: { ...fixtureEnv(f.dir), GIT_AUTHOR_DATE: author, GIT_COMMITTER_DATE: committer },
  });
  return f.head();
}
const keepaliveAt = (f, month, when, by) => {
  f.write(KEEPALIVE, keepaliveDoc(month, by)).git("add", "-A");
  return dated(f, when, "commit", "-q", "-m", `the keepalive for ${month}`);
};
const touchAt = (f, rel, when) => {
  f.write(rel, `${when}\n`).git("add", "-A");
  return dated(f, when, "commit", "-q", "-m", `${rel} at ${when}`);
};
const mergeAt = (f, ref, when) => dated(f, when, "merge", "-q", "--no-ff", "-m", `merge ${ref}`, ref);

test("keepalive-age: the age is main's, from the first-parent commit that brought the file, at its committer time", () => {
  // Measured before the repair, `now` 2026-09-28: each of the first two read
  // 38.6 days and ROLL_62_KEEPALIVE_STALE about a file main had acquired 7.5
  // days before. A false red, and on the one rule that watches every
  // schedule here that is how the rule gets switched off.
  const NOW = new Date("2026-09-28T00:00:00Z");

  // An agent's keepalive, written on a branch and merged with a merge commit.
  // Needs `--first-parent`: without it the walk dates the branch commit.
  const merged = fixture("keepalive-merged");
  keepaliveAt(merged, "2026-07", "2026-07-01T00:00:00Z");
  merged.branch("hand");
  keepaliveAt(merged, "2026-08", "2026-08-20T10:00:00Z");
  merged.checkout("main");
  touchAt(merged, "README.md", "2026-09-01T00:00:00Z");
  const merge = mergeAt(merged, "hand", "2026-09-20T12:00:00Z");
  const m = keepaliveRule(merged.dir, { now: NOW });
  assert.equal(m.status, "green", `a keepalive main acquired at ${merge.slice(0, 8)} 7.5 days ago read as stale: ${m.detail.join(" / ")}`);
  assert.match(m.detail[0], /last changed 2026-09-20T12:00:00Z \(7\.5 day/);

  // A keepalive rebased onto main: one parent, authored 08-20, committed 09-20.
  // Needs the COMMITTER time: the author time is when it was first written.
  const rebased = fixture("keepalive-rebased");
  keepaliveAt(rebased, "2026-07", "2026-07-01T00:00:00Z");
  keepaliveAt(rebased, "2026-08", ["2026-08-20T10:00:00Z", "2026-09-20T12:00:00Z"]);
  const r = keepaliveRule(rebased.dir, { now: NOW });
  assert.equal(r.status, "green", `a keepalive committed to main 7.5 days ago read by its author date: ${r.detail.join(" / ")}`);

  // And a first-parent walk is not "any recent merge": a keepalive main
  // acquired 58 days ago is stale however recently main merged something else.
  const stale = fixture("keepalive-stale");
  keepaliveAt(stale, "2026-08", "2026-08-01T00:00:00Z");
  stale.branch("other");
  touchAt(stale, "README.md", "2026-09-19T00:00:00Z");
  stale.checkout("main");
  touchAt(stale, "NOTES.md", "2026-09-19T06:00:00Z");
  mergeAt(stale, "other", "2026-09-20T12:00:00Z");
  assert.deepEqual(keepaliveRule(stale.dir, { now: NOW }).codes, ["ROLL_62_KEEPALIVE_STALE"],
    "a keepalive 58 days old was dated by an unrelated merge");
});

test("keepalive-age: the month is the writer's, read from the commit that wrote the file", () => {
  // The workflow and `state/README.md` ask whoever writes the file to put in
  // it the month of the commit they are making, in their own clock. Dated at
  // a merge in a later month, a correct keepalive would read as MONTH_STALE —
  // which says somebody automated the commit and not the file, and sends a
  // reader after the wrong thing.
  const writer = fixture("keepalive-writer");
  keepaliveAt(writer, "2026-08", "2026-08-02T00:00:00Z");
  writer.branch("hand");
  keepaliveAt(writer, "2026-09", "2026-09-01T10:00:00Z");
  writer.checkout("main");
  touchAt(writer, "README.md", "2026-09-05T00:00:00Z");
  mergeAt(writer, "hand", "2026-10-02T12:00:00Z");
  const w = keepaliveRule(writer.dir, { now: new Date("2026-10-05T00:00:00Z") });
  assert.deepEqual(w.codes, [], `a September keepalive merged on 2 October was judged by the merge's month: ${w.detail.join(" / ")}`);
  assert.match(w.detail[0], /in a commit written 2026-09-01T10:00:00Z/, "the transcript does not say when the file was written");

  // The check still fires on what it is for: a commit that did not rewrite the month.
  const unchanged = fixture("keepalive-month-unchanged");
  keepaliveAt(unchanged, "2026-08", "2026-08-02T00:00:00Z");
  keepaliveAt(unchanged, "2026-08", "2026-09-20T10:00:00Z", "workflow");
  assert.deepEqual(keepaliveRule(unchanged.dir, { now: new Date("2026-09-28T00:00:00Z") }).codes,
    ["ROLL_62_KEEPALIVE_MONTH_STALE"], "a September commit over a file still saying August was accepted");
});

// ── the owner's act ─────────────────────────────────────────────────────────

test("the live run is still owed, and cannot stop being printed without being done", () => {
  // The one part of M-T1.5 an agent may not perform: it needs an owner-approved
  // fixture repository. `outstandingActs` derives the notice from the ABSENCE
  // of the record, so the day the record lands the line retires itself — and
  // until then there is no way to stop printing it except by writing a record
  // that says it happened.
  const acts = outstandingActs(REPO);
  const live = acts.find((a) => a.id === "live-once");
  const recorded = fs.existsSync(path.join(REPO, "state", "coverage-live-run.json"));
  assert.equal(!!live, !recorded,
    recorded
      ? "state/coverage-live-run.json exists and the pending notice is still printed"
      : "the live run has not been recorded and nothing is printing that it is owed");
  if (live) {
    assert.match(live.act, /OWNER APPROVAL/);
    assert.match(live.act, /fixture repository/);
  }
  if (recorded) assert.deepEqual(liveRunProblems(JSON.parse(fs.readFileSync(path.join(REPO, "state", "coverage-live-run.json"), "utf8"))), []);
});

// The record that retires the notice has to say the walk happened, or any file
// at that path would retire it. So it names the fixture repository, the run
// there that found the token push (`run`, started at `at`, by `workflow_run`
// or `schedule` and never by `push`, which a GITHUB_TOKEN push does not start),
// the commit it found, the run that pushed it, the alarm's delivery time, and
// the commit and run that cleared it. Every run URL is in the fixture
// repository, and the times run forward.
const LIVE_RUN_MEMBERS = [
  "fixture_repo", "fixture_source_commit", "pushed_commit", "pushed_by_run", "push_runs_for_pushed_commit",
  "run", "found_by", "at", "alarm_delivered_at", "cleared_by_commit", "cleared_run",
];

/** @returns {string[]} what is wrong with a live-run record; empty when nothing is */
function liveRunProblems(doc) {
  const problems = [];
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return ["the record is not a JSON object"];
  const keys = Object.keys(doc);
  for (const k of LIVE_RUN_MEMBERS) if (!keys.includes(k)) problems.push(`member ${k} is missing`);
  for (const k of keys) if (!LIVE_RUN_MEMBERS.includes(k)) problems.push(`member ${k} is not one this record has`);
  if (problems.length) return problems;
  const repo = doc.fixture_repo;
  if (typeof repo !== "string" || !/^mihailinl\/[A-Za-z0-9_.-]+$/.test(repo) || repo === "mihailinl/astra-registry") {
    problems.push(`fixture_repo ${JSON.stringify(repo)} is not a fixture repository of this estate`);
  }
  const runOf = (url) => typeof url === "string" && url.startsWith(`https://github.com/${repo}/actions/runs/`)
    && /^[0-9]{1,20}$/.test(url.slice(`https://github.com/${repo}/actions/runs/`.length));
  for (const k of ["run", "pushed_by_run", "cleared_run"]) {
    if (!runOf(doc[k])) problems.push(`${k} ${JSON.stringify(doc[k])} is not a run URL in ${repo}`);
  }
  for (const k of ["fixture_source_commit", "pushed_commit", "cleared_by_commit"]) {
    if (typeof doc[k] !== "string" || !/^[0-9a-f]{40}$/.test(doc[k])) problems.push(`${k} is not a 40-hex commit`);
  }
  if (doc.pushed_commit === doc.cleared_by_commit) problems.push("the clearing commit is the pushed one");
  if (doc.push_runs_for_pushed_commit !== 0) {
    problems.push("push_runs_for_pushed_commit is not 0: a push run for the commit means it was not a GITHUB_TOKEN push");
  }
  if (!["workflow_run", "schedule"].includes(doc.found_by)) {
    problems.push(`found_by ${JSON.stringify(doc.found_by)} is neither workflow_run nor schedule`);
  }
  for (const k of ["at", "alarm_delivered_at"]) if (!isTime(doc[k])) problems.push(`${k} is not a §0.7 time`);
  if (isTime(doc.at) && isTime(doc.alarm_delivered_at) && doc.alarm_delivered_at < doc.at) {
    problems.push("the alarm was delivered before the run that sent it started");
  }
  return problems;
}

test("a live-run record that does not say the walk happened is refused", () => {
  const good = {
    fixture_repo: "mihailinl/astra-registry-coverage-fixture",
    fixture_source_commit: "a".repeat(40),
    pushed_commit: "b".repeat(40),
    pushed_by_run: "https://github.com/mihailinl/astra-registry-coverage-fixture/actions/runs/1",
    push_runs_for_pushed_commit: 0,
    run: "https://github.com/mihailinl/astra-registry-coverage-fixture/actions/runs/2",
    found_by: "workflow_run",
    at: "2026-09-25T00:53:45Z",
    alarm_delivered_at: "2026-09-25T00:54:03Z",
    cleared_by_commit: "c".repeat(40),
    cleared_run: "https://github.com/mihailinl/astra-registry-coverage-fixture/actions/runs/3",
  };
  assert.deepEqual(liveRunProblems(good), []);
  const bad = [
    ["no delivery time", (d) => { delete d.alarm_delivered_at; }, "member alarm_delivered_at is missing"],
    ["a member nobody defined", (d) => { d.note = "x"; }, "member note is not one"],
    ["the registry itself as the fixture", (d) => { d.fixture_repo = "mihailinl/astra-registry"; }, "not a fixture repository"],
    ["a run in another repository", (d) => { d.run = "https://github.com/mihailinl/astra-registry/actions/runs/2"; }, "run \"https://github.com/mihailinl/astra-registry/"],
    ["found by a push run", (d) => { d.found_by = "push"; }, "found_by \"push\""],
    ["a push run for the pushed commit", (d) => { d.push_runs_for_pushed_commit = 1; }, "push_runs_for_pushed_commit is not 0"],
    ["a delivery before the run", (d) => { d.alarm_delivered_at = "2026-09-25T00:50:00Z"; }, "delivered before"],
    ["a short commit", (d) => { d.pushed_commit = "b".repeat(7); }, "pushed_commit is not a 40-hex commit"],
    ["cleared by itself", (d) => { d.cleared_by_commit = d.pushed_commit; }, "the clearing commit is the pushed one"],
  ];
  for (const [what, mutate, says] of bad) {
    const doc = structuredClone(good);
    mutate(doc);
    const problems = liveRunProblems(doc);
    assert.ok(problems.some((p) => p.includes(says)),
      `a record with ${what} was not refused for it (${JSON.stringify(says)}): ${JSON.stringify(problems)}`);
  }
});

// ── repo-settings: the settings GitHub serves, against the committed file ───
//
// Ops `dev/couplings.md` gap 22. The comparison's own clauses are watched red
// with fixtures in `tools/selftest/settings.mjs`; these hold the RULE — the
// committed expectation against this tree on every pull request, the network
// failures that must never read green, the token that is only for the rate
// limit — and they are here rather than in the selftest because they read
// `policy/settings-expected.json`, which no bot run reads and which therefore
// stays outside TRUST-31's set.

const SETTINGS_FILE = path.join(REPO, "policy", "settings-expected.json");
const settingsDoc = () => JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8"));
const checkoutSlug = (doc) => Object.keys(doc.repositories).find((s) => doc.repositories[s].tree === "checkout");

/** This tree's workflows through the rule's own reader, concatenated as the rule concatenates them. */
function thisTree(files = localWorkflows(REPO)) {
  const tree = { jobs: [], problems: [] };
  for (const f of files) {
    const r = workflowJobs(f.text, f.path);
    tree.jobs.push(...r.jobs);
    tree.problems.push(...r.problems);
  }
  return tree;
}

/**
 * GitHub's answers, played back from an expectation: the inverse of the
 * rule's normaliser, so that a clean run against it is the file agreeing with
 * itself and every red below is one value somebody changed.
 */
function servesSettings(doc, { fail = () => null } = {}) {
  const dbp = (k) => (k === "all" ? null : k === "protected"
    ? { protected_branches: true, custom_branch_policies: false }
    : { protected_branches: false, custom_branch_policies: true });
  const routes = new Map();
  for (const [slug, r] of Object.entries(doc.repositories)) {
    routes.set(`repos/${slug}`, { default_branch: r.default_branch });
    const envs = Object.entries(r.environments);
    routes.set(`repos/${slug}/environments?per_page=100`, {
      total_count: envs.length,
      environments: envs.map(([name, e]) => ({
        name, deployment_branch_policy: dbp(e.deployment_branch_policy),
        protection_rules: e.protection_rules.map((type, i) => ({ id: i + 1, type })), can_admins_bypass: e.can_admins_bypass,
      })),
    });
    for (const [name, e] of envs) {
      routes.set(`repos/${slug}/environments/${encodeURIComponent(name)}/deployment-branch-policies?per_page=100`,
        { total_count: e.branch_policies.length, branch_policies: e.branch_policies.map((p, i) => ({ id: i + 1, ...p })) });
    }
    const sets = Object.entries(r.rulesets);
    routes.set(`repos/${slug}/rulesets?per_page=100`, sets.map(([name], i) => ({ id: 100 + i, name })));
    sets.forEach(([name, s], i) => routes.set(`repos/${slug}/rulesets/${100 + i}`, {
      id: 100 + i, name, target: s.target, enforcement: s.enforcement,
      conditions: { ref_name: { include: s.include, exclude: s.exclude } }, rules: s.rules.map((type) => ({ type })),
    }));
    routes.set(`repos/${slug}/rules/branches/${encodeURIComponent(r.default_branch)}?per_page=100`, r.rules_on_default_branch.map((type) => ({ type })));
  }
  return async (route) => {
    const why = fail(route);
    if (why) return { ok: false, why: `${route}: ${why}` };
    if (!routes.has(route)) return { ok: false, why: `${route}: HTTP 404 — Not Found` };
    return { ok: true, data: structuredClone(routes.get(route)), auth: "the fixture" };
  };
}

/**
 * A remote tree that names each of a repository's expected environments from one job — the
 * repository the rule ASKED for, by the URL it asked with. With one remote repository in the file
 * that was always AstraPlugins; since BOT-88's test repository is read too, a fixture that answered
 * every URL with the first remote entry's tree would hand the canary AstraPlugins' environments.
 */
const servesRemoteTree = (doc) => async (url) => {
  const asked = repoSlug(url).toLowerCase();
  const found = Object.entries(doc.repositories).find(([slug, x]) => x.tree === "remote" && slug.toLowerCase() === asked);
  if (!found) return { kind: "unreachable", why: `${url}: no remote repository in the file is ${asked}` };
  const [, r] = found;
  // An environment the file says no workflow names gets no job here either:
  // the canary's github-pages is deployed by GitHub's own Pages run, and a job
  // naming it would be the SETTINGS_ENV_REASON_STALE the file's reason denies.
  const jobs = Object.keys(r.environments).filter((name) => !r.environments[name].named_by_no_workflow).map((name, i) =>
    `  job${i}:\n    runs-on: ubuntu-24.04\n    environment: ${name}\n    steps:\n      - run: echo\n`).join("");
  return { kind: "files", branch: r.default_branch, files: [{ path: ".github/workflows/release.yml", text: `name: release\non: push\njobs:\n${jobs}` }] };
};

const settingsRule = (overrides = {}) => settingsRun(REPO, {
  get: servesSettings(settingsDoc()), readRemote: servesRemoteTree(settingsDoc()), env: {}, ...overrides,
});

test("repo-settings: the committed expectation is well formed, and every environment this tree names is in it", () => {
  const doc = settingsDoc();
  assert.deepEqual(expectationProblems(doc), [], "policy/settings-expected.json is malformed");
  const slug = checkoutSlug(doc);
  assert.equal(slug, "mihailinl/astra-registry", "the checkout this suite runs in is not the repository the file reads it as");
  const tree = thisTree();
  const named = tree.jobs.filter((j) => j.environment !== null);
  assert.ok(named.length >= 15, `${named.length} jobs name an environment and there were 20 on 2026-09-22; the reader stopped reading`);
  const { findings } = compareTree(slug, doc.repositories[slug], tree);
  assert.deepEqual(findings.map((f) => `${f.code} ${f.detail}`), [],
    "a workflow names an environment policy/settings-expected.json does not hold live and pinned, or pending and held — " +
    "or the file lists one no workflow names. Fix the workflow, or change the file in a commit that says why");
});

test("repo-settings: deleting a committed `if: false` before its environment exists is red, naming the job and the environment", () => {
  // Committed material, not a fixture: the jobs this tree holds today, each
  // with its hold deleted in memory. A guard that has never seen its case is
  // not proven by passing.
  const doc = settingsDoc();
  const slug = checkoutSlug(doc);
  const expected = doc.repositories[slug];
  const files = localWorkflows(REPO);
  const held = thisTree(files).jobs.filter((j) => j.held && j.environment in (expected.pending_environments ?? {}));
  if (held.length === 0) {
    assert.deepEqual(Object.keys(expected.pending_environments ?? {}), [],
      "no held job names a pending environment, and the file still lists one");
    return; // nothing is pending any more; tools/selftest/settings.mjs still holds the rule with its fixture
  }
  for (const j of held) {
    const copy = files.map((f) => {
      if (f.path !== j.file) return f;
      const lines = f.text.split("\n");
      const at = lines.findIndex((l, i) => i > j.line - 1 && /^\s+if:\s*false\s*$/.test(l));
      assert.ok(at > j.line - 1 && at < j.environmentLine, `${j.file}: the hold of job ${j.job} is not between its name and its environment`);
      const text = [...lines.slice(0, at), ...lines.slice(at + 1)].join("\n");
      assert.notEqual(text, f.text, "the edit changed nothing");
      return { path: f.path, text };
    });
    const codes = compareTree(slug, expected, thisTree(copy)).findings;
    const hit = codes.filter((f) => f.code === "SETTINGS_TREE_ENV_NOT_LIVE");
    assert.equal(hit.length, 1, `with ${j.file}'s job ${j.job} unheld: ${codes.map((f) => f.code).join(", ") || "nothing"}`);
    assert.match(hit[0].detail, new RegExp(`job \`${j.job}\``));
    assert.match(hit[0].detail, new RegExp(`\`${j.environment}\``));
  }
});

test("repo-settings: the file against GitHub answering exactly what it says is green, and names what it cannot ask", async () => {
  const r = await settingsRule();
  assert.equal(r.status, "green", r.detail.join("\n"));
  const text = r.detail.join("\n");
  assert.match(text, /NOT ASKED \(by design\): which secrets exist where/);
  assert.match(text, /NOT ASKED \(by design\): ruleset bypass actors/);
  // `bot-state` was pending creation until 2026-09-24 (B-T5.0); it is live now,
  // and the live list the rule prints is where a reader finds it.
  assert.match(text, /mihailinl\/astra-registry live, read with the fixture: \d+ environment\(s\) \([^)]*\bbot-state\b/);
  assert.deepEqual(r.ids, [], "an environment name is not a plugin id");
  assert.equal(RULES.find((x) => x.name === "repo-settings")?.network, true, "the settings rule leaves the runner and does not say so");
});

test("repo-settings: BOT-88's test repository is read at its own `remote`, and AstraPlugins still at the remote this tree declares", async () => {
  // Registry plan B-T1.6: mihailinl/astra-registry-canary holds a write deploy key in environment
  // `canary-tag`, behind a main-only branch policy that is the whole guard. Its tree and its
  // settings are compared like the other two — and read from ITS default branch, not AstraPlugins'.
  const doc = settingsDoc();
  const canary = doc.repositories["mihailinl/astra-registry-canary"];
  assert.ok(canary, "policy/settings-expected.json no longer lists BOT-88's test repository");
  assert.equal(canary.tree, "remote");
  assert.equal(canary.environments["canary-tag"]?.deployment_branch_policy, "custom", "the deploy key's environment admits more than main");
  assert.deepEqual(canary.environments["canary-tag"].branch_policies, [{ name: "main", type: "branch" }]);
  const asked = [];
  const serve = servesRemoteTree(doc);
  const r = await settingsRule({ readRemote: async (url) => { asked.push(url); return serve(url); } });
  assert.equal(r.status, "green", r.detail.join("\n"));
  assert.deepEqual(asked.map((u) => repoSlug(u)).sort(), ["mihailinl/AstraPlugins", "mihailinl/astra-registry-canary"]);
  assert.match(r.detail.join("\n"), /mihailinl\/astra-registry-canary tree: 1 workflow file\(s\), 1 job\(s\) name an environment \(canary-tag\)/);

  // Watched: the branch policy widened on GitHub is red, naming the repository and the environment.
  const widened = structuredClone(doc);
  widened.repositories["mihailinl/astra-registry-canary"].environments["canary-tag"].branch_policies = [{ name: "*", type: "branch" }];
  const red = await settingsRule({ get: servesSettings(widened), readRemote: serve });
  assert.deepEqual(red.codes, ["SETTINGS_ENV_DRIFT"], red.detail.join("\n"));
  assert.match(red.detail.join("\n"), /mihailinl\/astra-registry-canary: environment `canary-tag` branch_policies/);
});

test("repo-settings: the canary's Pages environment admits `signed` alone and no workflow names it (ROLL-60's rehearsal)", async () => {
  // Pages on BOT-88's test repository serves the rehearsal's `signed` branch
  // (tools/testkeys/rehearsal-push.mjs). Enabling it makes GitHub hold an
  // environment `github-pages`; the file records it before that, so the
  // canary names a drift instead of an unexpected environment.
  const doc = settingsDoc();
  const pages = doc.repositories["mihailinl/astra-registry-canary"].environments["github-pages"];
  assert.ok(pages, "the canary's github-pages is not in the expectation");
  assert.equal(pages.deployment_branch_policy, "custom");
  assert.deepEqual(pages.branch_policies, [{ name: "signed", type: "branch" }], "the rehearsal's Pages admits more than `signed`");
  assert.ok(pages.named_by_no_workflow, "the file does not say why no workflow names the canary's github-pages");
  const r = await settingsRule({});
  assert.equal(r.status, "green", r.detail.join("\n"));

  // Watched: the policy widened on GitHub is red, naming the environment.
  const widened = structuredClone(doc);
  widened.repositories["mihailinl/astra-registry-canary"].environments["github-pages"].branch_policies = [{ name: "*", type: "branch" }];
  const red = await settingsRule({ get: servesSettings(widened) });
  assert.deepEqual(red.codes, ["SETTINGS_ENV_DRIFT"], red.detail.join("\n"));
  assert.match(red.detail.join("\n"), /mihailinl\/astra-registry-canary: environment `github-pages` branch_policies/);
});

test("repo-settings: one wrong value in the file is red, naming it", async () => {
  const doc = settingsDoc();
  const slug = checkoutSlug(doc);
  const wrong = structuredClone(doc);
  wrong.repositories[slug].environments.publish.branch_policies = [{ name: "release", type: "branch" }];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-settings-"));
  tmpRoots.push(dir);
  const file = path.join(dir, "settings-expected.json");
  fs.writeFileSync(file, `${JSON.stringify(wrong, null, 2)}\n`);
  const r = await settingsRule({ expectation: file });
  assert.equal(r.status, "red");
  assert.deepEqual(r.codes, ["SETTINGS_ENV_DRIFT"]);
  assert.match(r.detail.join("\n"), /environment `publish` branch_policies/);
});

test("repo-settings: a read that fails is NOT ASKED by route and red, never green, and the rest is still compared", async () => {
  const doc = settingsDoc();
  const slug = checkoutSlug(doc);
  const r = await settingsRule({
    get: servesSettings(doc, { fail: (route) => (route.startsWith(`repos/${slug}/rulesets`) ? "HTTP 403, rate limit exhausted" : null) }),
  });
  assert.equal(r.status, "red");
  assert.deepEqual(r.codes, ["SETTINGS_NOT_ASKED"]);
  assert.match(r.detail.join("\n"), new RegExp(`NOT ASKED \\(this run\\): ${escapeRe(slug)}'s rulesets: repos/${escapeRe(slug)}/rulesets`));

  // One environment's branch policies unread: that is NOT ASKED, and it is not
  // an environment gone missing — the half-read member is not compared at all.
  const half = await settingsRule({
    get: servesSettings(doc, { fail: (route) => (route.includes("/environments/publish/") ? "HTTP 502" : null) }),
  });
  assert.deepEqual(half.codes, ["SETTINGS_NOT_ASKED"], half.detail.join("\n"));
  assert.match(half.detail.join("\n"), /environment `publish`'s branch policies: .*HTTP 502/);

  const down = await settingsRule({ readRemote: async () => ({ kind: "unreachable", why: "fatal: unable to access" }) });
  assert.equal(down.status, "red");
  assert.deepEqual(down.codes, ["SETTINGS_NOT_ASKED"]);
  assert.match(down.detail.join("\n"), /NOT ASKED \(this run\): mihailinl\/AstraPlugins's workflow tree: fatal/);

  const nothing = await settingsRule({ get: async (route) => ({ ok: false, why: `${route}: fetch failed` }) });
  assert.equal(nothing.status, "red", "a run in which GitHub answered nothing at all was green");
  assert.deepEqual(nothing.codes, ["SETTINGS_NOT_ASKED"]);
});

test("repo-settings: an unreadable or malformed file, and a checkout it does not describe, are red", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-settings-"));
  tmpRoots.push(dir);
  const missing = await settingsRule({ expectation: path.join(dir, "absent.json") });
  assert.deepEqual(missing.codes, ["SETTINGS_EXPECTATION_UNREADABLE"]);
  const bad = path.join(dir, "bad.json");
  fs.writeFileSync(bad, JSON.stringify({ schema: "astra.registry.settings-expected/1", repositories: {} }));
  assert.deepEqual((await settingsRule({ expectation: bad })).codes, ["SETTINGS_EXPECTATION_MALFORMED"]);
  const fork = await settingsRule({ env: { GITHUB_REPOSITORY: "someone/astra-registry" } });
  assert.ok(fork.codes.includes("SETTINGS_EXPECTATION_REPO"), fork.detail.join("\n"));
});

test("repo-settings: the token is sent, a token GitHub refuses is dropped for that read, and an exhausted limit is not retried", async () => {
  const seen = [];
  const reply = (status, body, remaining = "59") => ({
    status, headers: { get: (h) => (h === "x-ratelimit-remaining" ? remaining : null) }, text: async () => JSON.stringify(body),
  });
  const refused = githubGetter({
    token: "fixture-token", attempts: 1,
    fetchImpl: async (url, init) => {
      seen.push(init.headers.authorization ?? "none");
      return init.headers.authorization ? reply(403, { message: "Resource not accessible by integration" }) : reply(200, { ok: 1 });
    },
  });
  const a = await refused("repos/x/y/environments");
  assert.equal(a.ok, true);
  assert.equal(a.auth, "no credential (the workflow token was refused)");
  assert.deepEqual(seen, ["Bearer fixture-token", "none"]);

  let calls = 0;
  const exhausted = githubGetter({
    token: null, attempts: 3,
    fetchImpl: async () => { calls += 1; return reply(403, { message: "API rate limit exceeded" }, "0"); },
  });
  const b = await exhausted("repos/x/y/rulesets");
  assert.equal(b.ok, false);
  assert.match(b.why, /HTTP 403, rate limit exhausted/);
  assert.equal(calls, 1, "a rate limit at zero was asked again, which two seconds cannot refill");
});

// ── ROLL-7's R0 file, held to the same expectation (contract 0.36.0) ───────
//
// Ops `dev/server-registry-contract-pending.md` item 26. Contract 0.36.0 makes
// ROLL-7's file — the pins TRUST-10's acknowledgement records, and TRUST-44
// compares GitHub with hourly from outside this repository — carry each pinned
// environment's deployment-branch policy kind and names, as data. GitHub answers
// the names with no credential, and from contract 1.0.0 (ops pending item 28)
// TRUST-44 reads them too, so they are pins it compares. `policy/settings-expected.json`
// already records the same facts, reviewed, and the `repo-settings` canary
// holds it to GitHub every 15 minutes. Two copies of one fact with nothing
// comparing them is the shape this file exists to refuse, so the choice is
// one source and one check:
//
//   - the EXPECTATION is the source. It exists, it is compared with GitHub, and
//     it is read by no bot run, so it can change in a commit that says why.
//     ROLL-7's file is a dated record that the service's pins are acknowledged
//     from: RC-R0-4 wrote `log/rollout/R0-settings.json` at R0's exit
//     (`47ec3aa`), and each later pin is a dated amendment beside it. Its
//     schema, `astra.registry.settings/1`, and its members are contract B.4's
//     since 2.11.0. (On 2026-09-20 a lane asked to write it correctly wrote
//     nothing, because the baseline was already stale.) A canary reading a
//     dated record would be comparing GitHub with a history;
//   - ROLL-7's rows are DERIVED from it: each environment's
//     `deployment_branch_policy` and `branch_policies` in the expectation's
//     own shape, copied from the checkout repository's entry at the commit the
//     file is written in — and this test fails, in both directions, when they
//     disagree: a row that differs from the expectation, a row for an
//     environment the expectation does not hold live, and a live environment
//     with no row, which is an environment ROLL-7 would not pin.
//
// The predicate is proven on a file BUILT from the committed expectation and
// broken one value at a time, and the newest committed file is compared with
// it as well (below).
const ROLL7_FILE = "log/rollout/R0-settings.json";

// log/** is append-only (MOD-34), so a pin ROLL-7's file gains later is a NEW
// file beside it, dated: `R0-settings-<YYYY-MM-DD>[-<n>].json`. `bot-state`
// arrived that way (B-T5.0, 2026-09-24). The newest is the file the service's
// pins are acknowledged from, so it is the one held to the expectation; the
// older ones are dated history and legitimately stale.
const ROLL7_AMENDMENT = /^R0-settings-(\d{4}-\d{2}-\d{2})(?:-(\d+))?\.json$/;

/**
 * Every ROLL-7 file on the tree, oldest first: the R0 file, then its amendments by date and number.
 * An unnumbered amendment is its day's first (number 1), so `<day>.json` beside `<day>-1.json` is two
 * files with one place in the order, and a number spelled `0` or with a leading zero has no place at
 * all: each is refused, never ordered by whatever the directory listing happens to return.
 */
function roll7Files(repo = REPO) {
  const dir = path.join(repo, "log", "rollout");
  if (!fs.existsSync(dir)) return [];
  const names = fs.readdirSync(dir).sort();
  const keyed = names.map((n) => [n, ROLL7_AMENDMENT.exec(n)]).filter(([, m]) => m);
  const seen = new Map();
  for (const [n, m] of keyed) {
    if (m[2] !== undefined && !/^[1-9][0-9]*$/.test(m[2])) {
      throw new Error(`log/rollout/${n} numbers its amendment ${JSON.stringify(m[2])}: a day's later amendments are -2, -3, ... ` +
        "(the unnumbered file is the first), never 0 or a leading zero");
    }
    const key = `${m[1]}#${m[2] ?? "1"}`;
    if (seen.has(key)) {
      throw new Error(`log/rollout/${seen.get(key)} and log/rollout/${n} are both ROLL-7's amendment ${m[2] ?? "1"} of ${m[1]} ` +
        "(an unnumbered file is the day's first), so which one is newer is not decided by anything");
    }
    seen.set(key, n);
  }
  const amendments = keyed
    .sort(([, a], [, b]) => a[1].localeCompare(b[1]) || Number(a[2] ?? 1) - Number(b[2] ?? 1))
    .map(([n]) => `log/rollout/${n}`);
  return [...(names.includes("R0-settings.json") ? [ROLL7_FILE] : []), ...amendments];
}

/** Every way a ROLL-7 file's (`rel`'s) environment rows and the expectation's live environments disagree, as sentences. */
function roll7Disagreements(roll7, expected, rel = ROLL7_FILE) {
  const out = [];
  const rows = roll7?.environments;
  if (!rows || typeof rows !== "object" || Array.isArray(rows)) {
    return [`${rel} has no \`environments\` object, so it pins no environment at all`];
  }
  const policySet = (ps) => (Array.isArray(ps) ? ps.map((p) => `${p?.type}:${p?.name}`).sort() : null);
  for (const [name, row] of Object.entries(rows)) {
    const live = expected.environments?.[name];
    if (!live) {
      out.push(expected.pending_environments?.[name]
        ? `${rel} pins \`${name}\`, which policy/settings-expected.json holds as pending creation, not live`
        : `${rel} pins \`${name}\`, which policy/settings-expected.json does not hold at all`);
      continue;
    }
    if (row?.deployment_branch_policy !== live.deployment_branch_policy) {
      out.push(`${rel} pins \`${name}\`'s policy kind as ${JSON.stringify(row?.deployment_branch_policy)} and ` +
        `policy/settings-expected.json as ${JSON.stringify(live.deployment_branch_policy)}`);
    }
    const a = policySet(row?.branch_policies);
    const b = policySet(live.branch_policies);
    if (a === null) {
      out.push(`${rel} pins \`${name}\` with no \`branch_policies\` list, so it records no names for it`);
    } else if (JSON.stringify(a) !== JSON.stringify(b)) {
      out.push(`${rel} pins \`${name}\`'s branch policies as ${JSON.stringify(a)} and ` +
        `policy/settings-expected.json as ${JSON.stringify(b)}`);
    }
  }
  for (const name of Object.keys(expected.environments ?? {})) {
    if (!Object.hasOwn(rows, name)) {
      out.push(`policy/settings-expected.json holds \`${name}\` live and ${rel} pins no row for it, so ` +
        `the acknowledgement would not pin it and TRUST-44 would not read its flags`);
    }
  }
  return out;
}

test("repo-settings: ROLL-7's files are read oldest first, and a dated amendment is newer than the R0 file", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-roll7-"));
  tmpRoots.push(dir);
  fs.mkdirSync(path.join(dir, "log", "rollout"), { recursive: true });
  for (const n of ["R0-settings-2026-10-02.json", "R0-settings-2026-09-24-2.json", "R0-exit-note.md",
    "R0-settings.json", "R0-settings-2026-09-24.json", "R5-exit.json", "R0-settings-2026-9-30.json"]) {
    fs.writeFileSync(path.join(dir, "log", "rollout", n), "{}\n");
  }
  assert.deepEqual(roll7Files(dir), [
    "log/rollout/R0-settings.json",
    "log/rollout/R0-settings-2026-09-24.json",
    "log/rollout/R0-settings-2026-09-24-2.json",
    "log/rollout/R0-settings-2026-10-02.json",
  ], "the newest ROLL-7 file is not the last one read, so the file held to the expectation is a stale one");
  // Same day, numbered past 9: by number, not by spelling.
  for (const n of ["R0-settings-2026-10-02-10.json", "R0-settings-2026-10-02-2.json"]) fs.writeFileSync(path.join(dir, "log", "rollout", n), "{}\n");
  assert.deepEqual(roll7Files(dir).slice(-3), ["log/rollout/R0-settings-2026-10-02.json",
    "log/rollout/R0-settings-2026-10-02-2.json", "log/rollout/R0-settings-2026-10-02-10.json"], "a day's amendments are not read by number");
  // Two files with one place in the order, and numbers with no place, are refused.
  for (const [n, words] of [
    ["R0-settings-2026-10-02-1.json", "both ROLL-7's amendment 1 of 2026-10-02"],
    ["R0-settings-2026-10-02-02.json", "\"02\""],
    ["R0-settings-2026-10-02-0.json", "\"0\""],
    ["R0-settings-2026-09-24-00.json", "\"00\""],
  ]) {
    const at = path.join(dir, "log", "rollout", n);
    fs.writeFileSync(at, "{}\n");
    assert.throws(() => roll7Files(dir), (e) => e.message.includes(words) && e.message.includes(n),
      `${n} beside the others was ordered, not refused`);
    fs.rmSync(at);
  }
  assert.equal(roll7Files(dir).length, 6, "the refusals' fixtures were not removed");
  // Every ROLL-7 file on the real tree is the settings kind to PRIV-2's scan,
  // and clean: an amendment the scan did not recognise would be an undeclared
  // document, and one it did not scan would be a place a login could land.
  const real = roll7Files();
  assert.ok(real.length >= 1, "no ROLL-7 file is on the tree, and R0's exit committed one");
  for (const rel of real) {
    assert.equal(privClassify(rel).kind, "settings", `${rel} is not scanned as the settings kind`);
    assert.deepEqual(scanDocument(JSON.parse(fs.readFileSync(path.join(REPO, rel), "utf8")), "settings", new Set()), [],
      `the committed ${rel} is not clean`);
  }
});

test("repo-settings: ROLL-7's R0 file pins each environment's branch policies as the expectation does, built from it and broken, and committed when it is", () => {
  const doc = settingsDoc();
  const expected = doc.repositories[checkoutSlug(doc)];
  const live = Object.keys(expected.environments);
  assert.ok(live.length >= 4, `the expectation holds ${live.length} live environment(s) and held 5 on 2026-09-23; the read stopped reading`);
  const built = {
    environments: Object.fromEntries(Object.entries(expected.environments).map(([name, e]) => [name, {
      deployment_branch_policy: e.deployment_branch_policy,
      branch_policies: structuredClone(e.branch_policies),
      trust44_monitors: true,
    }])),
  };
  assert.deepEqual(roll7Disagreements(built, expected), [], "a file derived from the expectation disagrees with it");

  const [first, second] = live;
  const pending = Object.keys(expected.pending_environments ?? {})[0];
  const breaks = [
    ["a policy renamed", (f) => { f.environments[first].branch_policies[0].name += "-renamed"; }, [first, "branch policies"]],
    ["a policy's type changed", (f) => { const p = f.environments[first].branch_policies[0]; p.type = p.type === "tag" ? "branch" : "tag"; }, [first, "branch policies"]],
    ["a policy added", (f) => { f.environments[second].branch_policies.push({ name: "release/*", type: "branch" }); }, [second, "release/*"]],
    ["a policy dropped", (f) => { f.environments[second].branch_policies = []; }, [second, "branch policies"]],
    ["the list missing", (f) => { delete f.environments[second].branch_policies; }, [second, "no `branch_policies`"]],
    ["the kind changed", (f) => { f.environments[first].deployment_branch_policy = "all"; }, [first, "policy kind"]],
    ["a live environment with no row", (f) => { delete f.environments[second]; }, [second, "pins no row"]],
    ["a row for an environment nobody has", (f) => { f.environments["not-an-environment"] = structuredClone(f.environments[first]); }, ["not-an-environment", "does not hold at all"]],
    ...(pending ? [["a row for an environment still pending creation", (f) => { f.environments[pending] = structuredClone(f.environments[first]); }, [pending, "pending creation"]]] : []),
    ["no environments at all", (f) => { delete f.environments; }, ["no `environments` object"]],
  ];
  for (const [how, edit, words] of breaks) {
    const f = structuredClone(built);
    edit(f);
    assert.notDeepEqual(f, built, `the break "${how}" changed nothing`);
    const said = roll7Disagreements(f, expected).join("\n");
    assert.ok(said, `${how}: ${ROLL7_FILE} and the expectation disagree and the comparison was silent`);
    for (const w of words) assert.ok(said.includes(w), `${how}: red, but not naming ${JSON.stringify(w)}: ${said}`);
  }
  // A disagreement names the file it was found in, not always the R0 file.
  const amended = "log/rollout/R0-settings-2027-01-01.json";
  const dropped = structuredClone(built);
  delete dropped.environments[second];
  assert.ok(roll7Disagreements(dropped, expected, amended).every((s) => s.includes(amended) && !s.includes(ROLL7_FILE)),
    `a disagreement in ${amended} named another file: ${roll7Disagreements(dropped, expected, amended).join("; ")}`);

  // The committed file, once RC-R0-4 lands it — the NEWEST ROLL-7 file, which is
  // R0-settings.json until a dated amendment follows it. Until then this says
  // so, and the predicate above is what is proven.
  const newest = roll7Files().at(-1);
  const at = newest ? path.join(REPO, newest) : path.join(REPO, ROLL7_FILE);
  if (fs.existsSync(at)) {
    assert.deepEqual(roll7Disagreements(JSON.parse(fs.readFileSync(at, "utf8")), expected, newest), [],
      `${newest} and policy/settings-expected.json disagree about a pinned environment's branch policies. The ` +
      "expectation is the source (it is compared with GitHub every 15 minutes); re-derive the file's rows from it, " +
      "as a dated amendment, and the service's acknowledgement with them");
  } else {
    console.log(`# ${ROLL7_FILE} is not committed yet (RC-R0-4 writes it at R0's exit); the comparison was proven on a ` +
      `file built from policy/settings-expected.json and ${breaks.length} breaks of it, and arms on that commit`);
  }
});

// ── ROLL-7's newest file, with B.4's types (contract 2.11.0) ───────────────
//
// Contract B.4 publishes ROLL-7's record, and from 2.11.0 it spells
// `repository.repository_id` and `repository.repository_owner_id` as §0.7's
// canonical base-10 digit strings, which SCOPE-5 makes a MUST on every party:
// "never coerced". The two files committed before it carry GitHub's JSON
// integers, and B.4 has the newest file — the one a reader takes — conform.
// The privacy scan holds the member NAMES as closed tables; nothing held their
// types, or ROLL-7's required members, so an amendment could drop `rulesets`
// or carry an integer id and be green. This holds the newest file to both.

// A GitHub App's slug: lower-case letters, digits, `-` and `_`, starting with a
// letter or digit, at most 100 characters. Anything else is not a slug GitHub
// gives, so a record carrying it was not read from GitHub.
const APP_SLUG = /^[a-z0-9][a-z0-9_-]{0,99}$/;

/** Why a row's `custom_apps` is not B.4's sorted, non-empty list of distinct App slugs (6.50.0), as sentences. */
function customAppsProblems(where, apps) {
  if (!Array.isArray(apps) || !apps.every((a) => typeof a === "string" && a !== "")) {
    return [`${where} is ${JSON.stringify(apps)}, not a list of App slugs`];
  }
  const out = [];
  for (const a of apps) if (!APP_SLUG.test(a)) out.push(`${where} carries ${JSON.stringify(a.slice(0, 120))}, which is not a GitHub App slug`);
  if (apps.length === 0) out.push(`${where} is empty, and a row with no enabled App carries no custom_apps member (B.4)`);
  if (new Set(apps).size !== apps.length) out.push(`${where} names an App more than once: ${JSON.stringify(apps)}`);
  // Code-unit order, as the service and ops tools/read-settings.mjs sort it.
  if (apps.some((a, i) => i > 0 && apps[i - 1] > a)) out.push(`${where} is not sorted: ${JSON.stringify(apps)}`);
  return out;
}

/** Why ROLL-7's record is not B.4's, beyond its member names, as sentences. */
function roll7TypeProblems(doc) {
  const out = [];
  const digits = /^(0|[1-9][0-9]*)$/;
  const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  const isDate = (v) => typeof v === "string" && /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(v) && isTime(`${v}T00:00:00Z`);
  if (doc?.schema !== "astra.registry.settings/1") out.push(`schema is ${JSON.stringify(doc?.schema)}, not astra.registry.settings/1`);
  // ROLL-7's required members (B.4); the rest are optional.
  for (const k of ["read_at", "repository", "environments", "rulesets", "rules_on_main", "trust44_monitors", "id39",
    "schedule_interval_seconds"]) {
    if (!(k in (doc ?? {}))) out.push(`${k} is missing, and ROLL-7 requires it`);
  }
  if ("read_at" in doc && !isTime(doc.read_at)) out.push(`read_at is ${JSON.stringify(doc.read_at)}, not a §0.7 time`);
  for (const k of ["repository_id", "repository_owner_id"]) {
    const v = doc.repository?.[k];
    if (typeof v !== "string" || !digits.test(v)) {
      out.push(`repository.${k} is ${JSON.stringify(v)}, not a §0.7 canonical base-10 digit string (contract B.4, from 2.11.0)`);
    }
  }
  if (isObj(doc.environments)) {
    for (const [name, row] of Object.entries(doc.environments)) {
      if (!["all", "protected", "custom"].includes(row?.deployment_branch_policy)) {
        out.push(`environments.${name}.deployment_branch_policy is ${JSON.stringify(row?.deployment_branch_policy)}`);
      }
      if (!Array.isArray(row?.branch_policies) || row.branch_policies.some((p) => typeof p?.name !== "string" || !["branch", "tag"].includes(p?.type))) {
        out.push(`environments.${name}.branch_policies is not a list of {name, type: branch or tag}`);
      }
      if (typeof row?.trust44_monitors !== "boolean") out.push(`environments.${name}.trust44_monitors is not a boolean`);
      // Optional (6.50.0): a sorted, non-empty list of distinct App slugs. A row
      // with no enabled App has no member, never `[]`. The plugins service
      // refuses the whole file (pins_unknown) when it is not that list.
      if (row && "custom_apps" in row) out.push(...customAppsProblems(`environments.${name}.custom_apps`, row.custom_apps));
    }
  } else if ("environments" in doc) out.push("environments is not an object keyed by environment name");
  if ("rulesets" in doc && !isObj(doc.rulesets)) out.push("rulesets is not an object keyed by ruleset name");
  if ("rules_on_main" in doc && !(Array.isArray(doc.rules_on_main) && doc.rules_on_main.every((r) => typeof r === "string"))) {
    out.push("rules_on_main is not a list of strings");
  }
  if (isObj(doc.trust44_monitors)) {
    for (const [k, v] of Object.entries(doc.trust44_monitors)) if (typeof v !== "boolean") out.push(`trust44_monitors.${k} is not a boolean`);
  } else if ("trust44_monitors" in doc) out.push("trust44_monitors is not an object");
  for (const k of ["given", "confirmed"]) {
    if ("id39" in doc && !isDate(doc.id39?.[k])) out.push(`id39.${k} is ${JSON.stringify(doc.id39?.[k])}, not a §0.7 date`);
  }
  if (isObj(doc.schedule_interval_seconds)) {
    for (const [k, v] of Object.entries(doc.schedule_interval_seconds)) {
      if (!Number.isInteger(v) || v <= 0) out.push(`schedule_interval_seconds.${k} is ${JSON.stringify(v)}, not whole seconds`);
    }
  } else if ("schedule_interval_seconds" in doc) out.push("schedule_interval_seconds is not an object");
  return out;
}

test("repo-settings: ROLL-7's newest file spells its ids as §0.7 digit strings and carries what ROLL-7 requires, with B.4's types", () => {
  const newest = roll7Files().at(-1);
  assert.ok(newest, "no ROLL-7 file is on the tree, and R0's exit committed one");
  const doc = JSON.parse(fs.readFileSync(path.join(REPO, newest), "utf8"));
  assert.deepEqual(roll7TypeProblems(doc), [],
    `${newest} is the ROLL-7 file a reader takes, and it is not B.4's record. From contract 2.11.0 the newest file ` +
    "spells both repository ids as digit strings; write a dated amendment with ops tools/read-settings.mjs --json, " +
    "never an edit (log/** is append-only)");
  // Each rule, watched failing on a copy of the newest file.
  const breaks = [
    ["an integer repository id", (d) => { d.repository.repository_id = Number(d.repository.repository_id); }, "repository.repository_id"],
    ["an integer owner id", (d) => { d.repository.repository_owner_id = 193032699; }, "repository.repository_owner_id"],
    ["a padded id", (d) => { d.repository.repository_id = `0${d.repository.repository_id}`; }, "repository.repository_id"],
    ["the rulesets dropped", (d) => { delete d.rulesets; }, "rulesets is missing"],
    ["an offset read time", (d) => { d.read_at = "2026-09-24T12:00:00+00:00"; }, "read_at"],
    ["ID-39's day as a time", (d) => { d.id39.given = "2026-09-13T00:00:00Z"; }, "id39.given"],
    ["an interval as a string", (d) => { d.schedule_interval_seconds.ingest = "600"; }, "schedule_interval_seconds.ingest"],
    ["a row that says nothing about TRUST-44", (d) => { delete Object.values(d.environments)[0].trust44_monitors; }, "trust44_monitors is not a boolean"],
    ["a branch policy of another type", (d) => { Object.values(d.environments)[0].branch_policies[0].type = "ref"; }, "branch_policies"],
    ["custom Apps that are not slugs", (d) => { Object.values(d.environments)[0].custom_apps = [{ slug: "astra-trust-31-gate" }]; }, "custom_apps"],
    ["custom Apps as null", (d) => { Object.values(d.environments)[0].custom_apps = null; }, "custom_apps"],
    ["custom Apps as one slug, not a list", (d) => { Object.values(d.environments)[0].custom_apps = TRUST31_GATE_APP; }, "not a list of App slugs"],
    ["an empty slug among the custom Apps", (d) => { Object.values(d.environments)[0].custom_apps = ["", TRUST31_GATE_APP]; }, "not a list of App slugs"],
    ["an empty list of custom Apps", (d) => { Object.values(d.environments)[0].custom_apps = []; }, "custom_apps is empty"],
    ["an App named twice", (d) => { Object.values(d.environments)[0].custom_apps = [TRUST31_GATE_APP, TRUST31_GATE_APP]; }, "more than once"],
    ["custom Apps out of order", (d) => { Object.values(d.environments)[0].custom_apps = [TRUST31_GATE_APP, "a-review-app"]; }, "not sorted"],
    ["an App slug in capitals", (d) => { Object.values(d.environments)[0].custom_apps = ["Astra-Trust-31-Gate"]; }, "not a GitHub App slug"],
    ["an App slug with a space", (d) => { Object.values(d.environments)[0].custom_apps = ["astra gate"]; }, "not a GitHub App slug"],
    ["an App slug starting with a dash", (d) => { Object.values(d.environments)[0].custom_apps = ["-gate"]; }, "not a GitHub App slug"],
    ["an App slug of 101 characters", (d) => { Object.values(d.environments)[0].custom_apps = ["a".repeat(101)]; }, "not a GitHub App slug"],
    ["an App slug that is a path", (d) => { Object.values(d.environments)[0].custom_apps = ["../gate"]; }, "not a GitHub App slug"],
  ];
  const recorded = structuredClone(doc);
  Object.values(recorded.environments)[0].custom_apps = ["0_app", "a-review-app", "a".repeat(100), TRUST31_GATE_APP];
  assert.deepEqual(roll7TypeProblems(recorded), [], "a row recording its custom Apps, sorted and distinct, is B.4's record");
  for (const [how, edit, words] of breaks) {
    const d = structuredClone(doc);
    edit(d);
    assert.notDeepEqual(d, doc, `the break "${how}" changed nothing`);
    const said = roll7TypeProblems(d).join("\n");
    assert.ok(said.includes(words), `${how}: expected a problem naming ${JSON.stringify(words)}, got ${said || "none"}`);
  }
});

// ── The gate stays recorded (contract 6.50.0, B.4) ──────────────────────────
//
// TRUST-44 reads a pinned environment's custom Apps only where ROLL-7's row
// records `custom_apps`, so a file that drops the record is a file that stops
// the read — and the App it would stop reading is TRUST-31's gate on
// `publish`, the rule that guards the index key. So once any ROLL-7 file has
// recorded `custom_apps`, the NEWEST file carries `astra-trust-31-gate` on
// `publish` (B.4). Only the newest: it is the file the service's pins are
// acknowledged from, and every older one is dated history in an append-only
// log (MOD-34). An amendment that dropped the gate and was acknowledged anyway
// (TRUST-42) is lawful history once a newer file restores it; holding every
// file would leave the tree red forever with no edit allowed to fix it. A
// change to this check itself is a ROLL-7 amendment the owner acknowledges
// like any other.
const TRUST31_GATE_APP = "astra-trust-31-gate";

/** Why the newest of a run of ROLL-7 files, oldest first as `[rel, doc]`, does not record TRUST-31's gate, as sentences. */
function roll7GateProblems(files) {
  const records = (doc) => Object.values(doc?.environments ?? {}).some((row) => row && typeof row === "object" && "custom_apps" in row);
  const first = files.findIndex(([, doc]) => records(doc));
  if (first < 0) return [];
  const [rel, doc] = files.at(-1);
  const publish = doc?.environments?.publish;
  const apps = publish?.custom_apps;
  if (!publish) {
    return [`${rel} is ROLL-7's newest file and has no \`publish\` row, and since ${files[first][0]} recorded custom_apps ` +
      `the newest file records ${TRUST31_GATE_APP} on it (contract 6.50.0, B.4)`];
  }
  if (!Array.isArray(apps) || !apps.includes(TRUST31_GATE_APP)) {
    return [`${rel} is ROLL-7's newest file and its \`publish\` row records custom_apps ${JSON.stringify(apps ?? null)} ` +
      `without ${TRUST31_GATE_APP}, and since ${files[first][0]}, the first file that records any custom_apps, the newest ` +
      "file carries it: TRUST-44 reads an App only where a row records it, so dropping the record stops the read of " +
      "TRUST-31's gate (contract 6.50.0, B.4). Restore the rule on `publish` and re-read, never drop it from the file"];
  }
  return [];
}

test("repo-settings: once a ROLL-7 file records custom Apps, the newest file keeps TRUST-31's gate on publish, proven on fixture runs and the committed tree", () => {
  const newest = roll7Files().at(-1);
  assert.ok(newest, "no ROLL-7 file is on the tree, and R0's exit committed one");
  const base = JSON.parse(fs.readFileSync(path.join(REPO, newest), "utf8"));
  assert.ok(base.environments?.publish && base.environments?.alerts, `${newest} has no publish or alerts row to build fixtures on`);
  const bare = structuredClone(base);
  for (const row of Object.values(bare.environments)) delete row.custom_apps;
  const withApps = (apps) => {
    const d = structuredClone(bare);
    for (const [env, list] of Object.entries(apps)) d.environments[env].custom_apps = list;
    return d;
  };
  const gated = withApps({ publish: [TRUST31_GATE_APP] });
  const run = (...docs) => docs.map((d, i) => [`log/rollout/R0-settings-2027-01-0${i + 1}.json`, d]);
  const green = [
    ["no file records custom Apps", run(bare, bare, bare)],
    ["the first file that records them carries the gate", run(bare, bare, gated)],
    ["the gate kept, beside another App", run(bare, gated, withApps({ publish: ["a-review-app", TRUST31_GATE_APP] }))],
    ["the gate kept, with an App added elsewhere", run(gated, withApps({ alerts: ["a-review-app"], publish: [TRUST31_GATE_APP] }))],
    ["a middle file dropped it and the newest restores it", run(gated, bare, gated)],
  ];
  for (const [how, files] of green) assert.deepEqual(roll7GateProblems(files), [], `${how}: refused`);
  const red = [
    ["a later file drops the gate", run(bare, gated, bare), ["R0-settings-2027-01-03.json", "without astra-trust-31-gate"]],
    ["the first file records an App elsewhere and none on publish", run(bare, withApps({ alerts: ["a-review-app"] })),
      ["R0-settings-2027-01-02.json", "without astra-trust-31-gate"]],
    ["publish's Apps replaced by another", run(gated, withApps({ publish: ["a-review-app"] })), ["R0-settings-2027-01-02.json", "a-review-app"]],
    ["the gate as one string, not a list", run(gated, withApps({ publish: TRUST31_GATE_APP })), ["R0-settings-2027-01-02.json"]],
    ["the gate as null", run(gated, withApps({ publish: null })), ["R0-settings-2027-01-02.json"]],
    ["no publish row at all", run(gated, (() => { const d = structuredClone(gated); delete d.environments.publish; return d; })()),
      ["R0-settings-2027-01-02.json", "no `publish` row"]],
  ];
  for (const [how, files, words] of red) {
    const said = roll7GateProblems(files).join("\n");
    assert.ok(said, `${how}: the gate stopped being recorded and the check was silent`);
    for (const w of words) assert.ok(said.includes(w), `${how}: red, but not naming ${JSON.stringify(w)}: ${said}`);
  }
  // A malformed record is refused by B.4's types, which the newest file is held to above.
  for (const apps of [[TRUST31_GATE_APP, TRUST31_GATE_APP], [], [TRUST31_GATE_APP, "a-review-app"]]) {
    assert.ok(roll7TypeProblems(withApps({ publish: apps })).some((s) => s.includes("environments.publish.custom_apps")),
      `custom_apps ${JSON.stringify(apps)} is not B.4's sorted, non-empty list of distinct slugs and the types passed it`);
  }

  // The committed tree: every ROLL-7 file, oldest first.
  const committed = roll7Files().map((rel) => [rel, JSON.parse(fs.readFileSync(path.join(REPO, rel), "utf8"))]);
  assert.deepEqual(roll7GateProblems(committed), [], "the committed ROLL-7 files stopped recording TRUST-31's gate on publish");
});

// ── TRUST-44's reservation, against the read it makes (contract 1.0.0; 6.50.0) ──
//
// TRUST-44 reserves 13 of the plugins service's 60 unauthenticated requests an
// hour for its read of the settings ROLL-7 pins (12 from 1.0.0 until 6.50.0),
// and gives that read as exact calls: `/rulesets`, one `/rulesets/{id}` per
// ruleset, `/rules/branches/main`, `/environments`, one
// `/environments/{name}/deployment-branch-policies` per pinned environment,
// one `/environments/{name}/deployment_protection_rules` per pinned
// environment whose ROLL-7 row records `custom_apps` (6.50.0), and
// `/branches/main` — 4 + R + E + A: 11 today, 12 once `publish`'s gate is
// recorded (ID-12 gives the lookups 33 and keeps 14 unspent). Contract 0.36.0
// read without the policy names, 4 + R within 6; 1.0.0 (ops pending item 28,
// the contract's first MAJOR) reads them and moved the reservation to 12;
// 6.50.0 reads the custom Apps and moved it to 13. The 13 lives in the
// contract, the rulesets and environments in `policy/settings-expected.json`
// and the recorded Apps in ROLL-7's newest file, and an owner who creates an
// environment changes the second without anyone opening the first: the
// service's hourly read would then overrun its share, and its mint lookups
// would start answering `rate_limited` for a reason nothing records. So they
// are compared here. Environments pending creation count, because each is
// created to be pinned (RC-R0-3(f)). A counts every row of the newest file
// that records `custom_apps`, since that file is where the service learns
// which environments to ask; a row the type check refuses is counted too, so
// this never undercounts.
const TRUST44_RESERVATION = 13;
const trust44Apps = (roll7) => Object.values(roll7?.environments ?? {})
  .filter((row) => row && typeof row === "object" && "custom_apps" in row).length;
const trust44Calls = (expected, roll7 = null) => 4 + Object.keys(expected.rulesets ?? {}).length +
  Object.keys(expected.environments ?? {}).length + Object.keys(expected.pending_environments ?? {}).length +
  trust44Apps(roll7);

/** Why TRUST-44's read of an expectation and ROLL-7's newest file overruns its reservation, or null when it fits. */
function trust44Overrun(expected, roll7 = null) {
  const calls = trust44Calls(expected, roll7);
  if (calls <= TRUST44_RESERVATION) return null;
  return `TRUST-44's read of astra-registry is 4 + R + E + A = ${calls} calls for the rulesets and environments ` +
    "policy/settings-expected.json holds (pending ones counted, since each is created to be pinned) and the " +
    "environments whose row in ROLL-7's newest file records custom_apps, and the contract reserves " +
    `${TRUST44_RESERVATION} for it (TRUST-44; ID-12; 12 since contract 1.0.0, 13 since 6.50.0). A pin past the ` +
    "reservation waits for a contract version that raises it, published before the environment, ruleset or App " +
    "record is committed";
}

// ROLL-7's own `trust44_read` record, from 6.50.0's shape on: a file whose
// formula is `4 + R + E + A`, or that records any custom Apps, says what the
// read of the pins IN THAT FILE costs, and that has to be what the file itself
// counts and the contract reserves. It is counted from the file, not from the
// expectation: an owner who adds a pending environment or a ruleset to the
// expectation changes what the NEXT amendment will pin, not what this one
// recorded, and that edit is held by `trust44Overrun` (the expectation fits
// within 13), never by a ROLL-7 amendment it would otherwise force. Older files
// (`4 + R + E`, reservation 12) are dated history and exempt.
const TRUST44_FORMULA = "4 + R + E + A";

/** 4 + R + E + A counted from a ROLL-7 file's own rulesets, environments, pending environments and App records. */
const trust44FileCalls = (roll7) => 4 + Object.keys(roll7?.rulesets ?? {}).length +
  Object.keys(roll7?.environments ?? {}).length +
  (Array.isArray(roll7?.pending_environments) ? roll7.pending_environments.length : 0) + trust44Apps(roll7);

/** Why a ROLL-7 file's `trust44_read` is not the read its own pins cost, or null (also for an exempt older file). */
function trust44ReadProblem(roll7) {
  const recordsApps = trust44Apps(roll7) > 0;
  if (roll7?.trust44_read?.formula !== TRUST44_FORMULA && !recordsApps) return null;
  const want = { formula: TRUST44_FORMULA, calls: trust44FileCalls(roll7), reservation: TRUST44_RESERVATION };
  if (isDeepStrictEqual(roll7?.trust44_read, want)) return null;
  return `ROLL-7's file records trust44_read ${JSON.stringify(roll7?.trust44_read ?? null)}` +
    `${recordsApps ? " beside custom_apps" : ""}, and the read of the pins it records is ${JSON.stringify(want)} ` +
    "(contract 6.50.0: 4 + R + E + A within 13; ops tools/read-settings.mjs writes it)";
}

test("repo-settings: TRUST-44's read of what ROLL-7 pins fits the 13 calls the contract reserves for it", () => {
  const doc = settingsDoc();
  const expected = doc.repositories[checkoutSlug(doc)];
  const newest = roll7Files().at(-1);
  assert.ok(newest, "no ROLL-7 file is on the tree, and R0's exit committed one");
  const roll7 = JSON.parse(fs.readFileSync(path.join(REPO, newest), "utf8"));
  const calls = trust44Calls(expected, roll7);
  assert.ok(calls >= 9, `TRUST-44's read counts ${calls} calls from the expectation and counted 11 on 2026-09-23; the count stopped reading`);
  assert.equal(trust44Overrun(expected, roll7), null);
  // Each row that records custom Apps is one more call, whatever it lists:
  // proven from the newest file with every record taken off, then put on.
  const bare = structuredClone(roll7);
  for (const row of Object.values(bare.environments)) delete row.custom_apps;
  const withApps = (envs) => {
    const d = structuredClone(bare);
    for (const env of envs) d.environments[env].custom_apps = env === "publish" ? [TRUST31_GATE_APP] : ["a-review-app", "b-app"];
    return d;
  };
  const rows = Object.keys(bare.environments);
  const base = trust44Calls(expected, bare);
  assert.ok(rows.includes("publish"), `${newest} pins no publish row`);
  assert.equal(trust44Calls(expected, withApps(["publish"])), base + 1, "publish's gate recorded did not move the count by one");
  assert.equal(trust44Calls(expected, withApps(rows.slice(0, 2))), base + 2, "two rows recording Apps did not move the count by two");
  assert.equal(trust44Calls(expected, null), base, "no ROLL-7 file counted Apps");
  // 6.50.0's arithmetic, in the contract's own numbers (one ruleset, six
  // environments, `publish`'s gate recorded: 12): the 13 leave room for one
  // more ruleset or environment, which 12 would not.
  // The newest file's own record of the read, from 6.50.0's shape on, proven
  // on the newest file in that shape and broken one value at a time.
  assert.equal(trust44ReadProblem(roll7), null, `${newest}'s trust44_read is not the read counted for it`);
  const stamped = (d) => ({ ...d, trust44_read: { formula: TRUST44_FORMULA, calls: trust44FileCalls(d), reservation: TRUST44_RESERVATION } });
  const gatedNow = stamped(withApps(["publish"]));
  assert.equal(trust44ReadProblem(gatedNow), null, "the newest file with publish's gate, in 6.50.0's shape, was refused");
  assert.equal(trust44ReadProblem(stamped(bare)), null, "6.50.0's shape with no App recorded was refused");
  assert.equal(trust44ReadProblem({ ...bare, trust44_read: { formula: "4 + R + E", calls: base, reservation: 12 } }), null,
    "an older file's record (4 + R + E within 12) is dated history and was refused");
  for (const [how, d] of [
    ["calls one short", { ...gatedNow, trust44_read: { ...gatedNow.trust44_read, calls: base } }],
    ["the old reservation", { ...gatedNow, trust44_read: { ...gatedNow.trust44_read, reservation: 12 } }],
    ["an App recorded under the old formula", { ...withApps(["publish"]), trust44_read: { formula: "4 + R + E", calls: base + 1, reservation: 13 } }],
    ["an App recorded and no trust44_read", (() => { const d = withApps(["publish"]); delete d.trust44_read; return d; })()],
    ["a member beside the three", { ...gatedNow, trust44_read: { ...gatedNow.trust44_read, note: "x" } }],
  ]) {
    const said = trust44ReadProblem(d);
    assert.ok(said && said.includes(TRUST44_FORMULA), `${how}: the record disagrees with the read and the check said ${JSON.stringify(said)}`);
  }
  // Counted from the file: an expectation that gains a pending environment
  // leaves the newest file's record right (and still fits within 13), while
  // a file whose own pending list grows must count it.
  const pendingAdded = structuredClone(expected);
  pendingAdded.pending_environments = { ...(pendingAdded.pending_environments ?? {}),
    "a-pending-one": structuredClone(Object.values(expected.environments)[0]) };
  assert.equal(trust44Calls(pendingAdded, gatedNow), trust44Calls(expected, gatedNow) + 1, "the pending environment did not move the expectation's count");
  assert.equal(trust44ReadProblem(gatedNow), null,
    "the expectation gained a pending environment and the unchanged newest file's trust44_read went red; only a ROLL-7 amendment could clear it");
  assert.equal(trust44Overrun(pendingAdded, gatedNow), null, "the expectation with one pending environment more does not fit within 13");
  const filePending = { ...gatedNow, pending_environments: [...(gatedNow.pending_environments ?? []), "a-pending-one"] };
  assert.ok(trust44ReadProblem(filePending)?.includes(`"calls":${gatedNow.trust44_read.calls + 1}`),
    "a file pinning one pending environment more kept its old call count and the check passed it");
  assert.ok(4 + 1 + 6 + 1 + 1 <= TRUST44_RESERVATION && TRUST44_RESERVATION < 4 + 1 + 6 + 1 + 2,
    `TRUST44_RESERVATION is ${TRUST44_RESERVATION}, and contract 6.50.0 reserves 13: 12 with publish's gate recorded and room for one more`);
  // Proven on the committed expectation grown up to the reservation, which
  // fits, and one past it, which does not — by environments, live and
  // pending, by rulesets, and by rows recording Apps: an owner's next settings
  // acts. Grown relative to today's count, so an owner who spends the room
  // left fails only the fit.
  const grown = (n, group) => {
    const g = structuredClone(expected);
    const model = structuredClone(Object.values(expected[group === "rulesets" ? "rulesets" : "environments"])[0]);
    g[group] = { ...(g[group] ?? {}) };
    for (let i = 0; i < n; i++) g[group][`extra-${i}`] = structuredClone(model);
    assert.equal(trust44Calls(g, roll7), calls + n, `growing ${group} by ${n} did not move the count`);
    return g;
  };
  const room = TRUST44_RESERVATION - calls;
  const saysOver = (over) => over && over.includes(`= ${TRUST44_RESERVATION + 1} calls`) &&
    over.includes(`reserves ${TRUST44_RESERVATION}`) && over.includes("13 since 6.50.0");
  for (const group of ["environments", "pending_environments", "rulesets"]) {
    assert.equal(trust44Overrun(grown(room, group), roll7), null, `${group} grown to exactly ${TRUST44_RESERVATION} calls still fit, and were refused`);
    const over = trust44Overrun(grown(room + 1, group), roll7);
    assert.ok(saysOver(over), `${group} grown to ${TRUST44_RESERVATION + 1} calls and the check said ${JSON.stringify(over)}`);
  }
  const appRoom = TRUST44_RESERVATION - base;
  if (appRoom + 1 <= rows.length) {
    assert.equal(trust44Overrun(expected, withApps(rows.slice(0, appRoom))), null,
      `${appRoom} rows recording Apps bring the read to exactly ${TRUST44_RESERVATION} calls and were refused`);
    const over = trust44Overrun(expected, withApps(rows.slice(0, appRoom + 1)));
    assert.ok(saysOver(over), `${appRoom + 1} rows recording Apps bring the read to ${TRUST44_RESERVATION + 1} calls and the check said ${JSON.stringify(over)}`);
  } else {
    console.log(`# TRUST-44's room for Apps (${appRoom}) is not smaller than ${newest}'s ${rows.length} rows; the App overrun is proven by the counts above`);
  }
  console.log(`# TRUST-44's read: 4 + ${Object.keys(expected.rulesets ?? {}).length} ruleset(s) + ` +
    `${Object.keys(expected.environments ?? {}).length} live and ${Object.keys(expected.pending_environments ?? {}).length} ` +
    `pending environment(s) + ${trust44Apps(roll7)} row(s) recording Apps = ${calls} of ${TRUST44_RESERVATION}`);
});

// ── M-T6.2: no issue channel from cutover on (DEC-12, ROLL-33) ──────────────
//
// Armed by `log/cutover.json`, so these fixtures were the whole proof until the
// cutover commit.
//
// Cutover commit E (registry plan B-T5.2) deleted `ingest.yml`, which these
// fixtures were built from, so the file is written out below, as commits B to
// D left it. It carries what each rule reads: the drain cron routed to
// `bot/watch.mjs --drain`, a no-input dispatch, and a `comment` job. The real
// `comment` job granted `issues: write`, which commit C exempted by name until
// E; that grant is put back only where the test is about it (INGEST_WRITES).
const INGEST_REAL = [
  "name: Ingest",
  "",
  "on:",
  "  schedule:",
  "    - cron: '17 * * * *'",
  "  workflow_dispatch:",
  "",
  "permissions: {}",
  "",
  "jobs:",
  "  drain:",
  "    runs-on: ubuntu-24.04",
  "    permissions:",
  "      contents: read",
  "    steps:",
  "      - name: Which queued releases are ripe",
  "        env:",
  "          SCHEDULE: ${{ github.event.schedule }}",
  "        run: |",
  '          case "$SCHEDULE" in',
  "            '17 * * * *')",
  "              node bot/watch.mjs --drain --out out",
  "              ;;",
  "            *)",
  "              exit 1",
  "              ;;",
  "          esac",
  "  comment:",
  "    needs: drain",
  "    runs-on: ubuntu-24.04",
  "    permissions:",
  "      contents: read",
  "    steps: []",
  "",
].join("\n");
// The three trigger blocks as ingest.yml carried them until the cutover commit
// (ROLL-33) removed them. The pre-cutover shape is the file above with these
// put back.
const ISSUE_TRIGGER_BLOCKS = [
  /\n {2}issues:\n {4}types: \[[^\]]*\]/,
  /\n {2}issue_comment:\n {4}types: \[[^\]]*\]/,
  /\n {2}repository_dispatch:\n {4}types: \[[^\]]*\]/,
];
const INGEST_HAS_TRIGGERS = ISSUE_TRIGGER_BLOCKS.every((b) => b.test(INGEST_REAL));
const INGEST_PRE = INGEST_HAS_TRIGGERS ? INGEST_REAL : INGEST_REAL.replace(/^on:\n/m,
  "on:\n  issues:\n    types: [opened, edited, labeled]\n  issue_comment:\n    types: [created]\n" +
  "  repository_dispatch:\n    types: [plugin-release]\n");
const INGEST_CUT = ISSUE_TRIGGER_BLOCKS.reduce((t, b) => t.replace(b, ""), INGEST_PRE);
// The cut file with its `comment` job's grant back, as commits B to D ran it.
const COMMENT_GRANT = "  comment:\n    needs: drain\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n";
if (INGEST_CUT.split(COMMENT_GRANT).length !== 2) throw new Error("the legacy ingest.yml has no comment job to grant from");
const INGEST_WRITES = INGEST_CUT.replace(COMMENT_GRANT, COMMENT_GRANT.replace("contents: read", "issues: write"));
// Stamped now: ROLL-33 makes cutover_at the commit time, and the rule holds the
// marker to the commit that brought it (the stamp leg, below).
const nowStamp = () => new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
const CUTOVER_DOC = { schema: "astra.registry.cutover/1", cutover_at: nowStamp() };
const PLAIN_WORKFLOW = "name: plain\non:\n  push:\n    branches: [main]\n  workflow_dispatch:\njobs: {}\n";

/** A fixture with the real ingest.yml, plus `extra` workflows, optionally past cutover. */
function channelFixture(name, { ingest = INGEST_PRE, extra = {}, cutover = false } = {}) {
  const f = fixture(name);
  f.write(".github/workflows/ingest.yml", ingest);
  for (const [n, text] of Object.entries(extra)) f.write(`.github/workflows/${n}`, text);
  if (cutover) f.write(NIC_CUTOVER, CUTOVER_DOC);
  return f.commit("fixture");
}
const nic = (dir) => noIssueChannel(dir, { workflowFloor: 0 });

test("no-issue-channel: before the cutover marker the channel is live, the rule is green and names today's triggers", () => {
  const r = nic(channelFixture("nic-pre").dir);
  assert.equal(r.status, "green", r.detail.join("\n"));
  const text = r.detail.join("\n");
  assert.match(text, /not armed/);
  for (const t of ISSUE_TRIGGERS) assert.ok(text.includes(` ${t}`), `the unarmed rule does not name ingest.yml's ${t} trigger: ${text}`);
});

test("no-issue-channel: from the cutover marker, every live issue trigger is red, named by file and line", () => {
  const r = nic(channelFixture("nic-armed", { cutover: true }).dir);
  assert.equal(r.status, "red");
  assert.deepEqual(r.codes, ["ISSUE_CHANNEL_TRIGGER"]);
  const text = r.detail.join("\n");
  for (const t of ISSUE_TRIGGERS) assert.match(text, new RegExp(`ingest\\.yml:\\d+ ${t}:`), `${t} is not named: ${text}`);
});

test("no-issue-channel: the cutover commit's own shape — triggers dropped, drain kept — is green", () => {
  // ROLL-33's edit, made to the pre-cutover ingest.yml: the three triggers go and
  // the schedule and dispatch stay. Each removal is asserted to have matched once.
  let cut = INGEST_PRE;
  for (const block of ISSUE_TRIGGER_BLOCKS) {
    assert.equal((cut.match(new RegExp(block.source, "g")) ?? []).length, 1, `${block} did not match exactly once in ingest.yml`);
    cut = cut.replace(block, "");
  }
  // From the cutover commit until commit E, the file was that shape.
  if (!INGEST_HAS_TRIGGERS) assert.equal(INGEST_REAL, cut, "ingest.yml carries no issue trigger, but is not the cutover shape");
  assert.ok(nicTriggers(cut).some((t) => t.trigger === "schedule"), "the edit removed the schedule too");
  const r = nic(channelFixture("nic-cut", { ingest: cut, cutover: true }).dir);
  assert.equal(r.status, "green", r.detail.join("\n"));
});

test("no-issue-channel: a trigger restored in any spelling, in any workflow, is red after cutover", () => {
  const cut = INGEST_CUT;
  const cases = [
    ["a block key in another workflow", { "copied.yml": "name: copied\non:\n  issue_comment:\n    types: [created]\njobs: {}\n" }, "issue_comment"],
    ["a flow list", { "flow.yml": "name: flow\non: [push, issues]\njobs: {}\n" }, "issues"],
    ["a scalar", { "scalar.yml": "name: scalar\non: repository_dispatch\njobs: {}\n" }, "repository_dispatch"],
    ["a quoted key", { "quoted.yml": "name: quoted\n\"on\":\n  \"issues\":\n    types: [opened]\njobs: {}\n" }, "issues"],
  ];
  for (const [how, extra, trigger] of cases) {
    const r = nic(channelFixture(`nic-${trigger}-${Object.keys(extra)[0].replace(/\W/g, "")}`, { ingest: cut, extra, cutover: true }).dir);
    assert.equal(r.status, "red", `${how}: ${r.detail.join("\n")}`);
    assert.ok(r.detail.join("\n").includes(` ${trigger}:`), `${how}: red, but not naming ${trigger}`);
  }
  // A commented trigger is not a trigger, and a plain workflow is not one either.
  const quiet = nic(channelFixture("nic-commented", {
    ingest: cut, extra: { "plain.yml": PLAIN_WORKFLOW, "commented.yml": "name: c\non:\n  # issues:\n  push:\njobs: {}\n" }, cutover: true,
  }).dir);
  assert.equal(quiet.status, "green", quiet.detail.join("\n"));
});

test("no-issue-channel: the real tree is not armed yet, reads every workflow, and is registered", () => {
  const r = noIssueChannel(REPO);
  assert.ok(NIC_FLOOR >= 10, "the workflow floor has been lowered");
  assert.ok(!fs.existsSync(path.join(REPO, NIC_CUTOVER)) || r.status === "green",
    `the tree carries ${NIC_CUTOVER} and a live issue trigger: ${r.detail.join("\n")}`);
  assert.ok(!r.codes.includes("ISSUE_CHANNEL_FLOOR"), r.detail.join("\n"));
  assert.ok(ruleNames().includes("no-issue-channel"), "the rule is not in the register, so its silence would not be red");
});

test("no-issue-channel: the marker's cutover_at is the time main acquired it, within a day, or it is red", () => {
  // ROLL-33 and M-T6.2: cutover_at is the commit time. The cutover commit is a
  // pull request prepared days ahead, so a stamp from the day it was written is
  // the failure to catch; the rule compares it with the first-parent commit that
  // brought the marker.
  const cut = INGEST_CUT;
  const fresh = nic(channelFixture("nic-stamp-fresh", { ingest: cut, cutover: true }).dir);
  assert.equal(fresh.status, "green", fresh.detail.join("\n"));
  assert.match(fresh.detail.join("\n"), /cutover_at is \d+\.\d h from/);

  const stale = channelFixture("nic-stamp-stale", { ingest: cut });
  stale.write(NIC_CUTOVER, { schema: "astra.registry.cutover/1", cutover_at: "2026-09-20T00:00:00Z" }).commit("a stamp from the day the branch was written");
  const r = nic(stale.dir);
  assert.equal(r.status, "red");
  assert.deepEqual(r.codes, ["CUTOVER_STAMP_STALE"]);

  // Merged: the moment is the merge on main's first-parent line, not the branch commit.
  const merged = channelFixture("nic-stamp-merge", { ingest: cut });
  merged.branch("cutover").write(NIC_CUTOVER, { schema: "astra.registry.cutover/1", cutover_at: nowStamp() }).commit("cutover");
  merged.checkout("main").git("merge", "-q", "--no-ff", "-m", "merge the cutover", "cutover");
  const m = nic(merged.dir);
  assert.equal(m.status, "green", m.detail.join("\n"));
});

test("cutoverStamp: a shallow clone cannot see the commit that brought the marker, so it is not compared there, and a full clone of the same repository is still red (bot-tests.yml's fetch-depth 1, run 39129793114)", () => {
  // Three commits, not two: one unrelated, one that adds log/cutover.json
  // with a stamp from weeks before the commit (a real stale stamp, as the
  // test above makes), and a third, unrelated tip commit after it — so a
  // one-commit shallow clone's boundary is NOT the commit that really added
  // the marker. Without that third commit the boundary and the real add
  // would be the same commit, and the bug this exists to catch could not
  // show up at all.
  const f = fixture("nic-shallow")
    .write("README.md", "unrelated\n").commit("initial")
    .write(NIC_CUTOVER, { schema: "astra.registry.cutover/1", cutover_at: "2026-09-20T00:00:00Z" }).commit("add the cutover marker")
    .commit("a later, unrelated tip commit");

  const full = cutoverStamp(f.dir);
  assert.equal(full.code, "CUTOVER_STAMP_STALE", `a full clone must still see the real, stale add commit: ${full.detail}`);

  const shallowDir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-coverage-nic-shallow-clone-"));
  tmpRoots.push(shallowDir);
  execFileSync("git", ["clone", "-q", "--depth", "1", `file://${f.dir}`, shallowDir], { encoding: "utf8", env: fixtureEnv(shallowDir) });
  assert.equal(
    execFileSync("git", ["-C", shallowDir, "rev-parse", "--is-shallow-repository"], { encoding: "utf8", env: cleanEnv() }).trim(),
    "true",
    "the clone did not actually come out shallow, so this proves nothing",
  );

  const shallow = cutoverStamp(shallowDir);
  assert.equal(shallow.code, null, `a shallow clone cannot see the real add commit and must not read as stale: ${shallow.detail}`);
  assert.match(shallow.detail, /not compared/);
  assert.match(shallow.detail, /shallow/);

  // The same comparison through the full rule, workflows and all: the
  // shallow clone must come out green and the full clone red, end to end.
  assert.equal(nic(f.dir).status, "red");
  assert.equal(nic(shallowDir).status, "green");
});

test("no-issue-channel: from cutover no workflow grants `issues: write`, ingest.yml included since commit E", () => {
  const writer = "name: w\non:\n  schedule:\n    - cron: '1 1 * * *'\njobs:\n  j:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      issues: write\n    steps: []\n";
  const armed = nic(channelFixture("nic-writer", { ingest: INGEST_CUT, extra: { "writer.yml": writer }, cutover: true }).dir);
  assert.equal(armed.status, "red");
  assert.ok(armed.codes.includes("ISSUE_CHANNEL_WRITE"), armed.codes.join(" "));
  assert.match(armed.detail.join("\n"), /writer\.yml:\d+ grants `issues: write`/);
  // Before cutover an issue writer is the live path, not a finding.
  const pre = nic(channelFixture("nic-writer-pre", { extra: { "writer.yml": writer } }).dir);
  assert.equal(pre.status, "green", pre.detail.join("\n"));
  // ingest.yml's own grants were exempt by name from commit C until E deleted
  // the file. The exemption went with it: a workflow called ingest.yml after E
  // is a new file, and its grant is red like any other.
  assert.notEqual(INGEST_WRITES, INGEST_CUT, "the legacy file this proves on grants nothing");
  const legacy = nic(channelFixture("nic-writer-legacy", { ingest: INGEST_WRITES, cutover: true }).dir);
  assert.equal(legacy.status, "red", legacy.detail.join("\n"));
  assert.match(legacy.detail.join("\n"), /ingest\.yml:\d+ grants `issues: write`/);
  // A commented grant is not a grant.
  const quiet = nic(channelFixture("nic-writer-commented", {
    ingest: INGEST_WRITES.replace("      issues: write\n", "      # issues: write\n"),
    extra: { "quiet.yml": writer.replace("      issues: write\n", "      # issues: write\n") }, cutover: true,
  }).dir);
  assert.equal(quiet.status, "green", quiet.detail.join("\n"));
});

// ── drain-age's leg 2 retires at cutover (M-T6.2 commit B, B-T5.1) ──────────

function drainFixture(name, { cutover, seenAt }) {
  const f = fixture(name);
  f.write(".github/workflows/ingest.yml", INGEST_REAL);
  f.write(DRAIN_SEEN, { updated_at: seenAt, repos: { "someone/plugin": { etag: null } } });
  if (cutover) f.write(NIC_CUTOVER, CUTOVER_DOC);
  return f.commit("fixture");
}

test("drain-age: a stale releases-seen is red before cutover and retired after it, and leg 1 still holds", () => {
  const now = new Date("2026-10-10T00:00:00Z");
  const stale = "2026-09-27T05:00:00Z"; // 307 h before now: the backstop's last run on cutover day
  const before = drainAge(drainFixture("drain-pre", { cutover: false, seenAt: stale }).dir, { now });
  assert.equal(before.status, "red");
  assert.ok(before.codes.includes("DRAIN_SCHEDULE_STALE"), before.codes.join(" "));

  const after = drainAge(drainFixture("drain-post", { cutover: true, seenAt: stale }).dir, { now });
  assert.equal(after.status, "green", after.detail.join("\n"));
  assert.match(after.detail.join("\n"), /leg 2 is retired/);

  // B-T5.1 retires the file itself: after cutover its absence is not a deletion.
  const f = drainFixture("drain-retired", { cutover: true, seenAt: stale });
  f.remove(DRAIN_SEEN).commit("B-T5.1 retires releases-seen");
  const gone = drainAge(f.dir, { now });
  assert.equal(gone.status, "green", gone.detail.join("\n"));

  // BOT-42: after the commit that brought the marker, nothing writes the file
  // again; deleting it (B-T5.1's retirement) is fine, a write is red.
  const written = drainFixture("drain-written", { cutover: true, seenAt: stale });
  written.write(DRAIN_SEEN, { updated_at: "2026-10-09T05:41:00Z", repos: { "someone/plugin": { etag: "x" } } }).commit("a backstop that was not paused");
  const w = drainAge(written.dir, { now });
  assert.equal(w.status, "red");
  assert.ok(w.codes.includes("DRAIN_SEEN_WRITTEN_AFTER_CUTOVER"), w.codes.join(" "));

  // Leg 1 is not retired: the hourly drain still has to be routed after cutover.
  const unrouted = drainFixture("drain-unrouted", { cutover: true, seenAt: stale });
  unrouted.write(".github/workflows/ingest.yml", INGEST_REAL.replace("- cron: '17 * * * *'", "- cron: '18 * * * *'")).commit("retimed");
  const r = drainAge(unrouted.dir, { now });
  assert.equal(r.status, "red");
  assert.ok(r.codes.includes("DRAIN_CRON_UNROUTED"), r.codes.join(" "));
});

// ── MIG-20's marker, which lands under `log/` (registry plan B-T3.7b) ───────
//
// The baseline dispatch commits `log/baseline.json` beside its 43 records.
// Walked by hand on 2026-09-24 (lane S11), on a local commit of that dispatch
// over `fc50fad`: the privacy scan went red on it, E_PRIV_UNDECLARED_DOCUMENT,
// because `log/**` is composed and no kind declared the marker. The records
// were fine; `decision` is declared. So the one dispatch that cannot be
// repeated would have put `Moderation coverage` red on `main`, paging every 15
// minutes, and the scan's own remedy ("declare it ... in the commit that
// introduces it") cannot be taken, because that commit is `log/` and nothing
// else (BOT-73). The declaration has to be on `main` first.
//
// Watched failing: with the `baseline` kind removed from DOCUMENT_MEMBERS (and
// its COMPOSED row), the first test is red with E_PRIV_UNDECLARED_DOCUMENT;
// with `source_commit` dropped from its member list, both are red.
test("B-T3.7b: the migration baseline marker is a declared composed document, and a member it does not carry is red", async () => {
  const { marker } = await import("../baseline.mjs");
  const doc = marker({ writtenAt: "2026-09-24T16:15:44Z", sourceCommit: "f".repeat(40), versionCount: 43, recordCount: 43 });
  const f = fixture("baseline-marker").landTools();
  f.write("log/baseline.json", doc).commit("baseline: MIG-20's migration records and marker");
  assert.equal(priv(f.dir).status, "green", `MIG-20's marker, as bot/baseline.mjs composes it: ${codesOf(priv(f.dir))}`);
  const g = fixture("baseline-marker-extra").landTools();
  g.write("log/baseline.json", { ...doc, dispatched_by: "someone" }).commit("a marker with a member MIG-20's does not have");
  const r = priv(g.dir);
  assert.deepEqual([r.status, r.codes], ["red", ["E_PRIV_UNDECLARED_MEMBER"]],
    `a marker carrying \`dispatched_by\` was not refused for that member: ${codesOf(r)}`);
});

test("B-T3.7b: the privacy scan's marker members are exactly the ones bot/baseline.mjs writes", async () => {
  // Two lists of one document's members, in two files. The composer's is the
  // one that runs; this holds the scan's to it, both ways, so a member the
  // marker gains is declared in the same change or this is red.
  const { marker } = await import("../baseline.mjs");
  const written = Object.keys(marker({ writtenAt: "2026-09-24T16:15:44Z", sourceCommit: "f".repeat(40), versionCount: 1, recordCount: 1 })).sort();
  assert.ok(written.length >= 5, `the marker has ${written.length} member(s); it had 5 when this was written`);
  assert.deepEqual([...DOCUMENT_MEMBERS.baseline.members].sort(), written);
});

// ── drain-age's leg 1 retires with commit E (B-T5.2) ────────────────────────
//
// E deletes ingest.yml after the drain's last run. With the cutover marker on
// the tree and the queue empty that is the drain retired, and green. A queued
// release with no drain left to publish it is red, and so is a missing file on
// a tree the cutover never reached.
function retiredDrainFixture(name, { cutover = true, queued = false } = {}) {
  const f = fixture(name);
  f.write("README.md", "a tree after commit E\n");
  if (cutover) f.write(NIC_CUTOVER, CUTOVER_DOC);
  if (queued) {
    f.write("state/queue/dice-roller@0.3.0.json", {
      id: "dice-roller", version: "0.3.0", repo: "someone/dice-roller", tag: "v0.3.0",
      queued_at: "2026-09-27T00:00:00Z", publish_after: "2026-09-28T00:00:00Z", reason: "P_DELAY_HIGH_RISK",
    });
  }
  return f.commit("fixture");
}

test("drain-age: after commit E the drain is retired, and a queued release with no drain is red", () => {
  const now = new Date("2026-10-10T00:00:00Z");
  const retired = drainAge(retiredDrainFixture("drain-e").dir, { now });
  assert.equal(retired.status, "green", retired.detail.join("\n"));
  assert.match(retired.detail.join("\n"), /leg 1 is retired/);

  const stranded = drainAge(retiredDrainFixture("drain-e-queued", { queued: true }).dir, { now });
  assert.equal(stranded.status, "red", stranded.detail.join("\n"));
  assert.ok(stranded.codes.includes("DRAIN_WORKFLOW_ABSENT"), stranded.codes.join(" "));
  assert.match(stranded.detail.join("\n"), /holds 1 release\(s\) waiting for it/);

  const early = drainAge(retiredDrainFixture("drain-e-early", { cutover: false }).dir, { now });
  assert.equal(early.status, "red", early.detail.join("\n"));
  assert.ok(early.codes.includes("DRAIN_WORKFLOW_ABSENT"), early.codes.join(" "));
});

// ── MOD-54's report page, from commit C on (M-T6.2) ─────────────────────────
//
// Commit C sends every reporter to the panel. Until 2026-09-24 it sent them to
// the panel's plugin list, because contract MOD-54 names the report page only
// as "under /plugins/_/". minice-e4 then gave the path, and it is the one
// minice-be's panel document cites and tools/cutover-preflight.mjs already
// walks: `/plugins/_/report?plugin=<plugin_id>`, or bare, where the reporter
// picks the plugin. Contract 3.1.0 records that path, as the token file's
// `page:MOD-54`; tools/selftest/contract-tokens.mjs holds the record to the
// preflight's REPORT_PAGE, and this test holds every link to the preflight.
//
// What this holds: the issue page's first link, and each page that tells a
// reader how to report, name that page, bare where they know no plugin. Every
// spelling of the path in the tree is one of those two forms, so a `/reports`,
// a `/report/` or a stray `?id=` fails here, by file and line, and not after
// cutover when a reporter follows it.
const REPORT_PAGE = "https://astra.minice.ai/plugins/_/report";

test("commit C: config.yml's first link and every how-to-report page name MOD-54's report page", () => {
  const read = (f) => fs.readFileSync(path.join(REPO, f), "utf8");
  const config = read(".github/ISSUE_TEMPLATE/config.yml");
  const urls = [...config.matchAll(/^\s+url:\s*(\S+)\s*$/gm)].map((m) => m[1]);
  assert.equal(urls[0], REPORT_PAGE, "the issue page's first link is MOD-54's report page, in its bare form");
  const first = config.slice(config.indexOf("contact_links:")).split(/^  - name:/m)[1] ?? "";
  for (const [what, re] of [
    ["the vulnerability mailbox", /security@minice\.ai/],
    ["who reads it", /project\s+owner/],
    ["that it is not encrypted", /not\s+encrypted/],
    ["that a report is not embargoed", /not\s+embargoed/],
  ]) assert.match(first, re, `MOD-45: the report link's text names ${what}`);

  for (const file of ["site/templates/pages.mjs", "site/build.mjs", "POLICY.md", "docs/POLICY.md"]) {
    assert.ok(read(file).includes(REPORT_PAGE), `${file} tells a reader how to report and does not link ${REPORT_PAGE}`);
  }
  assert.ok(read("tools/cutover-preflight.mjs").includes(`"${REPORT_PAGE}?plugin=<id>"`),
    "the preflight's MOD-54 walk and the links point at different pages");

  const tracked = execFileSync("git", ["-C", REPO, "ls-files", "-z"], { encoding: "utf8", env: cleanEnv() }).split("\0").filter(Boolean)
    .filter((f) => !f.startsWith("log/") && !/\.(png|ico|gz|wasm|sig|bin)$/.test(f));
  const bad = [];
  for (const f of tracked) {
    let text;
    try { text = read(f); } catch { continue; }
    text.split("\n").forEach((line, i) => {
      for (const m of line.matchAll(/astra\.minice\.ai\/plugins\/_\/report[^\s"'`)\]]*/g)) {
        if (!/^astra\.minice\.ai\/plugins\/_\/report(\?plugin=(<id>|<plugin_id>|PLUGIN_ID|\$\{[^}]+\}))?(>|<\/a>)?[.,;:]?$/.test(m[0])) {
          bad.push(`${f}:${i + 1} ${m[0]}`);
        }
      }
    });
  }
  assert.equal(bad.join("\n"), "", "a spelling of MOD-54's report page that is neither the bare page nor ?plugin=");
});

// The alert record's members are said twice: the writer's ALERT_MEMBERS (bot/lib/service-publish.mjs, with
// schema/alert-v1.json) and priv-scan's list. 6.7.0 added three to the writer only, and the coverage canary was
// red for two days on the first approval alert (edef85bf45fc). One list, read twice, is the fix.
test("priv-scan's alert-record members are the writer's ALERT_MEMBERS", async () => {
  const { DOCUMENT_MEMBERS } = await import("../../tools/lib/priv-rules.mjs");
  const { ALERT_MEMBERS } = await import("../lib/service-publish.mjs");
  assert.deepEqual([...DOCUMENT_MEMBERS["alert-record"].members].sort(), [...ALERT_MEMBERS].sort());
});
