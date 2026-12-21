#!/usr/bin/env node
// `bot/lib/listing-state.mjs`: MIG-1, against real git trees.
//
//   node --test bot/tests/listing-state.test.mjs
//
// Registry plan M-T5.1, as contract 7.0.0 left it (OD-36 (c)): no binding
// deadline and no freeze for want of a binding. A listing with no identity
// record is `grandfathered` with no end; `frozen` is left only for a revoked
// binding and for a listing whose identity record a moderator's reset deleted.
//
// **Every fixture is a real repository**, built and committed here, for the
// reason `bot/tests/detectors.test.mjs` gives: ID-25's "ever had an identity
// record" is a statement about HISTORY, and a fixture that stubbed `git log`
// would be a fixture of this file's idea of git. The reset case is the one that
// matters — the record is gone from the tree, and the only thing that still
// knows it existed is the log.
//
// The last section is `tools/validate.mjs` over the cutover marker, because a
// schema nothing validates against is a document rather than a check.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fixtureEnv } from "../../tools/lib/git-env.mjs";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  CUTOVER_FILE,
  LISTING_STATES,
  historyReader,
  listingState,
  listingStateAt,
  readListingTree,
} from "../lib/listing-state.mjs";
import { runValidation } from "../../tools/validate.mjs";

const git = (cwd, args) =>
  execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(cwd) }).trim();

const trash = [];
process.on("exit", () => {
  for (const d of trash) fs.rmSync(d, { recursive: true, force: true });
});

function tmp(prefix) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  trash.push(d);
  return d;
}

function write(root, rel, body) {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), typeof body === "string" ? body : `${JSON.stringify(body, null, 2)}\n`);
}

function commit(root, message) {
  git(root, ["add", "-A"]);
  git(root, ["commit", "--quiet", "--allow-empty", "-m", message]);
  return git(root, ["rev-parse", "HEAD"]);
}

/** The binding deadline that froze 15 listings, and the real cutover, both long past. */
const OLD_DEADLINE = "2026-12-15T06:00:00Z";
const CUTOVER = "2026-10-17T08:56:07Z";
const TOKEN_HASH = "0123456789abcdef";

/** policy/first-party.json as the registry carries it. */
const FIRST_PARTY = {
  schema: "astra.registry.first-party/1",
  github_ids: {
    "280318216": { login: "MINICE-AI", note: "organisation" },
    "114572819": { login: "KnlCE", note: "KNICE, lowercase L" },
    "193032699": { login: "mihailinl", note: "the owner" },
  },
};

/**
 * A registry: one listing, optionally bound, optionally with the cutover marker
 * and, for the regression tests, the retired deadline file.
 *
 * `reset: true` commits the identity record and then deletes it in a second
 * commit, which is what B-T4.2's `M_IDENTITY_RESET` does to the tree.
 */
function estate({ id = "alpha", unlisted = false, identity = null, reset = false, deadline = null, cutover = null, baseline = false, repo = null, firstParty = null } = {}) {
  const dir = tmp("astra-listing-state-");
  git(dir, ["init", "--quiet", "--initial-branch=main"]);
  git(dir, ["config", "user.email", "test@example.invalid"]);
  git(dir, ["config", "user.name", "test"]);

  write(dir, `plugins/${id}/plugin.json`, {
    schema: "astra.registry.plugin/1", id, ...(unlisted ? { unlisted: true } : {}),
    ...(repo ? { source: { kind: "github", repo } } : {}),
  });
  if (firstParty) write(dir, "policy/first-party.json", firstParty);
  // The retired record, written as it was, to prove nothing reads it any more.
  if (deadline) write(dir, "policy/binding-deadline.json", { schema: "astra.registry.deadline/1", deadline });
  if (cutover) write(dir, CUTOVER_FILE, { schema: "astra.registry.cutover/1", cutover_at: cutover });
  if (baseline) write(dir, "log/baseline.json", { schema: "astra.registry.baseline/1", version_count: 1, record_count: 1 });
  if (identity || reset) {
    const doc = identity === true || identity === null ? {
      schema: "astra.registry.identity/1", plugin_id: id, repository_id: 1, repository_owner_id: 2,
      repo: "someone/alpha", token_hash: TOKEN_HASH,
    } : identity;
    write(dir, `plugins/${id}/identity.json`, doc);
  }
  commit(dir, "listing");
  if (reset) {
    fs.rmSync(path.join(dir, "plugins", id, "identity.json"));
    commit(dir, "M_IDENTITY_RESET: the record is deleted, and the log remembers it");
  }
  return dir;
}

const at = (root, overlay, id = "alpha") => listingStateAt(root, id, { overlay });

/** Every state this suite actually produced, for the floor at the end. */
const produced = new Set();
function state(result) {
  produced.add(result.state);
  return result.state;
}

// ── MIG-1 from git alone ────────────────────────────────────────────────────

test("7.0.0: past the old deadline and cutover, a third-party listing with no identity record is grandfathered, not frozen", () => {
  const root = estate({ repo: "someone/alpha", deadline: OLD_DEADLINE, cutover: CUTOVER });
  const r = at(root);
  assert.equal(state(r), "grandfathered", "the deadline froze this listing until contract 7.0.0");
  assert.equal(r.bound, false);
  assert.equal(r.ever_bound, false);
  assert.match(r.why, /no end/);
  assert.ok(!("deadline" in r) && !("alert" in r), "no deadline member and no deadline alert are left on the answer");
});

test("7.0.0: a first-party listing is answered exactly as a third-party one: there is no first-party branch left", () => {
  const third = at(estate({ repo: "someone/alpha", cutover: CUTOVER }));
  const first = at(estate({ repo: "mihailinl/AstraPlugins", cutover: CUTOVER, firstParty: FIRST_PARTY }));
  assert.deepEqual(first, third);
  assert.equal(first.state, "grandfathered");
});

test("7.0.0: the answer reads no date: a tree carries no `now`, deadline, cutover or first-party member", () => {
  const tree = readListingTree(estate({ deadline: OLD_DEADLINE, cutover: CUTOVER }), "alpha");
  assert.deepEqual(Object.keys(tree).sort(), ["ever_identity", "identity", "plugin_id", "unlisted"]);
});

test("a listing with an identity record is listed", () => {
  const root = estate({ cutover: CUTOVER, identity: true });
  const r = at(root);
  assert.equal(state(r), "listed", "a bound listing is never grandfathered");
  assert.equal(r.bound, true);
});

test("a listing whose identity.json a reset deleted is frozen, never grandfathered again (ID-25)", () => {
  // The moderator's explicit transfer: the log says it was bound once, which
  // is the whole of ID-25's "ever", and its next release must bind.
  const root = estate({ reset: true });
  const r = at(root);
  assert.equal(state(r), "frozen");
  assert.equal(r.bound, false, "the record is gone from the tree");
  assert.equal(r.ever_bound, true, "and the log remembers it");
  assert.match(r.why, /git log/);

  // The mutation this case exists for, run here rather than described: a reader
  // that consulted only the current tree.
  const treeOnly = readListingTree(root, "alpha");
  assert.equal(listingState({ ...treeOnly, ever_identity: false }).state, "grandfathered",
    "if this stops being `grandfathered`, the tree-only reading is no longer the defect this test guards");
});

test("unlisted is reported beside the state, not instead of it (MIG-7, MIG-30)", () => {
  const r = at(estate({ unlisted: true, reset: true }));
  assert.equal(r.unlisted, true);
  assert.equal(state(r), "frozen",
    "ID-25 refuses `B_UNBOUND` to a frozen listing whether or not the catalogue shows it");
  assert.equal(at(estate({ unlisted: true })).unlisted, true);
});

test("a listing with no MIG-20 baseline has the same states as one with a baseline", () => {
  const withBaseline = at(estate({ cutover: CUTOVER, baseline: true }));
  const without = at(estate({ cutover: CUTOVER, baseline: false }));
  assert.equal(withBaseline.state, without.state);
  assert.equal(state(without), "grandfathered");
});

// ── the one non-git rule: MIG-1's revoked binding ───────────────────────────

test("a `revoked` verdict for the recorded token_hash freezes a bound listing", () => {
  const r = at(estate({ identity: true }), { shadow: false, token_states: { [TOKEN_HASH]: "revoked" } });
  assert.equal(state(r), "frozen");
  assert.equal(r.decided_by, "git+verdict", "and it says which half decided it");
});

test("with no verdict at all, the git answer stands and nothing is guessed", () => {
  const root = estate({ identity: true });
  assert.equal(state(at(root)), "listed");
  assert.equal(at(root, { shadow: false, token_states: {} }).state, "listed",
    "an answer that carries no state for this token is not an answer that the binding is live");
});

test("in shadow the overlay is not applied (ID-71)", () => {
  const r = at(estate({ identity: true }), { shadow: true, token_states: { [TOKEN_HASH]: "revoked" } });
  assert.equal(state(r), "listed", "in shadow every verdict is `unknown`, so a `revoked` here is not something the service may have said");
  assert.equal(r.decided_by, "git");
});

test("an overlay that does not SAY it is not shadow is read as shadow", () => {
  const r = at(estate({ identity: true }), { token_states: { [TOKEN_HASH]: "revoked" } });
  assert.equal(state(r), "listed");
  assert.match(r.why, /shadow/);
});

test("a verdict for another token hash decides nothing", () => {
  const r = at(estate({ identity: true }), { shadow: false, token_states: { ["f".repeat(16)]: "revoked" } });
  assert.equal(state(r), "listed");
});

test("a stubbed service cannot call a bound listing grandfathered", () => {
  const r = at(estate({ identity: true, cutover: CUTOVER }), {
    shadow: false, state: "grandfathered", listing_state: "grandfathered",
    token_states: { [TOKEN_HASH]: "bound" },
  });
  assert.equal(state(r), "listed");
  assert.notEqual(r.state, "grandfathered", "DEC-11: a service answer is necessary and never sufficient");
});

test("an identity record with no token_hash is a refusal, not a guess", () => {
  const root = estate({ identity: { schema: "astra.registry.identity/1", plugin_id: "alpha", repo: "someone/alpha" } });
  assert.throws(() => at(root, { shadow: false, token_states: { [TOKEN_HASH]: "revoked" } }), /token_hash/);
});

// ── what this reader refuses rather than answering ──────────────────────────

test("a shallow checkout cannot answer ID-25's `ever`, and says so", () => {
  const origin = estate({ reset: true });
  const shallow = tmp("astra-listing-state-shallow-");
  git(shallow, ["clone", "--quiet", "--depth", "1", `file://${origin}`, "clone"]);
  const root = path.join(shallow, "clone");

  assert.equal(historyReader(root).shallow(), true, "the fixture is not shallow, so this test proves nothing");
  assert.throws(() => at(root), /fetch-depth: 0/);

  // And the reason it must refuse: the shallow log has lost the record's life.
  assert.equal(historyReader(root).touching("plugins/alpha/identity.json").length, 0);
  assert.equal(historyReader(origin).touching("plugins/alpha/identity.json").length, 2);
});

test("a tree missing a member is refused, because a missing one would read as its falsy value", () => {
  const tree = readListingTree(estate({}), "alpha");
  for (const member of Object.keys(tree)) {
    const { [member]: _dropped, ...without } = tree;
    assert.throws(() => listingState(without), new RegExp(`missing "${member}"|tree's ${member}`),
      `dropping ${member} was answered rather than refused`);
  }
  assert.throws(() => listingState({ ...tree, ever_identity: "no" }), /ever_identity/);
});

test("a listing that is not in the tree has no state, and an unreadable identity record is not an absent one", () => {
  const root = estate({});
  assert.throws(() => at(root, undefined, "nobody"), /no listing/);
  assert.throws(() => readListingTree(root, "../etc"), /not a plugin id/);
  write(root, "plugins/alpha/identity.json", "{oh dear");
  assert.throws(() => at(root), /could not be read/);
});

// ── the cutover marker, read by tools/validate.mjs ──────────────────────────

const marked = (report, file) => report.items.filter((i) => i.where === file);

async function validateTree(root) {
  const { report } = await runValidation({
    root, allowStaging: true, allowDirect: false, online: false, artifactsDir: null, index: false,
  });
  return report;
}

test("validate.mjs says the cutover marker is absent, rather than silently not checking", async () => {
  const items = marked(await validateTree(estate({})), CUTOVER_FILE);
  assert.equal(items.length, 1, JSON.stringify(items));
  assert.equal(items[0].level, "note");
});

test("validate.mjs accepts a well-formed cutover marker, and ignores the retired deadline file", async () => {
  const report = await validateTree(estate({ cutover: CUTOVER, deadline: "2026-12-11T00:00:00Z" }));
  assert.deepEqual(marked(report, CUTOVER_FILE), []);
  assert.deepEqual(marked(report, "policy/binding-deadline.json"), [],
    "the deadline is retired (contract 7.0.0); nothing judges or warns on it, a date 6 days after cutover included");
});

test("validate.mjs refuses a cutover marker B.4 would not recognise, and round-trips its date", async () => {
  const root = estate({});
  write(root, CUTOVER_FILE, { schema: "astra.registry.cutover/1", cutover_at: "2026-12-05T00:00:00+00:00" });
  const errors = marked(await validateTree(root), CUTOVER_FILE).filter((i) => i.level === "error");
  assert.equal(errors.length, 1);
  assert.match(errors[0].message, /cutover_at does not match/);

  const unreal = estate({});
  write(unreal, CUTOVER_FILE, { schema: "astra.registry.cutover/1", cutover_at: "2026-02-31T00:00:00Z" });
  const e2 = marked(await validateTree(unreal), CUTOVER_FILE).filter((i) => i.level === "error");
  assert.equal(e2.length, 1);
  assert.match(e2[0].message, /not a real moment/);
});

// ── the floor ───────────────────────────────────────────────────────────────

test("every state MIG-1 has was produced above, by a fixture rather than by a claim", () => {
  assert.deepEqual([...produced].sort(), [...LISTING_STATES].sort(),
    "a state this module can return that no fixture here reaches is a state nothing checks");
  assert.equal(LISTING_STATES.length, 3, "the floor: MIG-1's three derived states (`unlisted` is answered before them)");
});
