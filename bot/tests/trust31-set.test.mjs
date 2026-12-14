// A bot commit into TRUST-31's set is refused (contract 6.43.0, review F1).
//
// Since 6.43.0 a set change outside the trust root goes live on the service's
// automatic acknowledgement of a reviewed merge. A bot job pushes to `main`
// with no pull request, so its commit may not write a set path at all. Two
// askings, both held here against real repositories: `validate.mjs --writer`
// over the working tree before the commit, and `tools/lib/trust31-refuse.mjs
// --refuse-commit` over the commit after it. The case that matters is the
// signer: a staged `tools/signer/run.mjs` is refused by both.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { fixtureEnv } from "../../tools/lib/git-env.mjs";
import {
  CannotRead, LEGACY_SET_FILE, SET_FILE, TOKEN_FILE, entriesBesideMe, listsAt, parseLists, setPathsAmong,
} from "../../tools/lib/trust31-set.mjs";
import { main, setPathsInCommit } from "../../tools/lib/trust31-refuse.mjs";
import { checkWriterLeavesSet } from "../../tools/validate.mjs";

const TOOL = path.resolve(import.meta.dirname, "..", "..", "tools", "lib", "trust31-refuse.mjs");
const roots = [];
test.after(() => { for (const r of roots) fs.rmSync(r, { recursive: true, force: true }); });

const listsText = (set, root = ["tools/signer/run.mjs"]) => `${JSON.stringify({ set, root }, null, 2)}\n`;
const SET = listsText([".github/workflows/plugins-ingest.yml", "bot/lib/", "tools/signer/run.mjs"]);
/** The same set as LEGACY_SET_FILE carried it before contract 6.48.0. */
const LEGACY = [
  "const WORKFLOWS = [\".github/workflows/plugins-ingest.yml\"];",
  "export const ENTRIES = [...WORKFLOWS, \"bot/lib/\", \"tools/signer/run.mjs\"];",
  "",
].join("\n");

/** A registry in miniature with one commit on `main`. */
function registry() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "trust31-set-"));
  roots.push(root);
  const git = (...args) => execFileSync("git", ["-C", root, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
    "-c", "commit.gpgsign=false", ...args], { encoding: "utf8", env: fixtureEnv(root) }).trim();
  const write = (rel, text) => {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  };
  git("init", "-q", "-b", "main");
  write(SET_FILE, SET);
  write(TOKEN_FILE, "{}\n");
  write(".github/workflows/plugins-ingest.yml", "name: ingest\n");
  write("bot/lib/a.mjs", "export const a = 1;\n");
  write("tools/signer/run.mjs", "// the signer\n");
  write("state/seen.json", "{}\n");
  git("add", "-A");
  git("commit", "-q", "-m", "base");
  return { root, git, write };
}

function reportOf() {
  const errors = [];
  return { errors, ctx: (root) => ({ root, report: { error: (file, msg) => errors.push(`${file}: ${msg}`), warn() {}, note() {} } }) };
}

test("the paths a bot commit may not write: under an entry, and the lists' definition files", () => {
  const entries = [".github/workflows/plugins-ingest.yml", "bot/lib/", "tools/signer/run.mjs"];
  assert.deepEqual(setPathsAmong([
    "tools/signer/run.mjs", "bot/lib/x/y.mjs", "bot/library/z.mjs", "tools/signer/run.mjs.bak",
    "state/seen.json", SET_FILE, LEGACY_SET_FILE, TOKEN_FILE,
  ], entries), ["bot/lib/x/y.mjs", SET_FILE, LEGACY_SET_FILE, TOKEN_FILE, "tools/signer/run.mjs"].sort());
});

test("the lists are read whole: exactly {set, root}, each by the grammar, the root files inside the set", () => {
  assert.deepEqual(parseLists(listsText(["b/", "a.mjs"], ["b/c.mjs"])), { set: ["a.mjs", "b/"], root: ["b/c.mjs"] });
  assert.deepEqual(parseLists(JSON.stringify({ $comment: "why", set: ["a.mjs"], root: ["a.mjs"] })).root, ["a.mjs"]);
  const refused = {
    "not JSON": "export const ENTRIES = [];",
    "an array": "[]",
    "no root": JSON.stringify({ set: ["a.mjs"] }),
    "a member more": JSON.stringify({ set: ["a.mjs"], root: ["a.mjs"], extra: [] }),
    "a pattern": listsText(["bot/**"], ["bot/x.mjs"]),
    "an entry twice": listsText(["a.mjs", "a.mjs"], ["a.mjs"]),
    "a number": JSON.stringify({ set: ["a.mjs", 5], root: ["a.mjs"] }),
    "a root directory": listsText(["bot/"], ["bot/"]),
    "a root file outside the set": listsText(["bot/"], ["tools/x.mjs"]),
    "an empty root": listsText(["bot/"], []),
  };
  for (const [what, text] of Object.entries(refused)) assert.throws(() => parseLists(text), CannotRead, what);
});

test("a tree is read at SET_FILE, and a tree from before contract 6.48.0 at LEGACY_SET_FILE", () => {
  const at = (files) => listsAt((rel) => files[rel] ?? null);
  assert.deepEqual(at({ [SET_FILE]: SET, [LEGACY_SET_FILE]: "not read" }).file, SET_FILE);
  const legacy = at({ [LEGACY_SET_FILE]: LEGACY });
  assert.deepEqual([legacy.file, legacy.set, legacy.root],
    [LEGACY_SET_FILE, [".github/workflows/plugins-ingest.yml", "bot/lib/", "tools/signer/run.mjs"], null]);
  assert.deepEqual(at({ [LEGACY_SET_FILE]: `${LEGACY}export const ROOT = ["tools/signer/run.mjs"];\n` }).root, ["tools/signer/run.mjs"]);
  assert.equal(at({}), null);
});

test("validate --writer: a staged tools/signer/run.mjs is refused, a record is not", () => {
  const r = registry();
  r.write("tools/signer/run.mjs", "// the signer, bent\n");
  r.git("add", "tools/signer/run.mjs");
  const bad = reportOf();
  checkWriterLeavesSet(bad.ctx(r.root), "moderation");
  assert.equal(bad.errors.length, 1, bad.errors.join("\n"));
  assert.match(bad.errors[0], /^--writer moderation: this tree writes 1 path\(s\) in TRUST-31's set: tools\/signer\/run\.mjs\./);

  r.git("checkout", "-q", "--", ".");
  r.git("reset", "-q", "--hard");
  r.write("state/seen.json", "{\"x\":1}\n");
  r.write("state/new.json", "{}\n");
  const good = reportOf();
  checkWriterLeavesSet(good.ctx(r.root), "moderation");
  assert.deepEqual(good.errors, []);

  // An untracked file under a directory entry is refused too.
  r.write("bot/lib/new.mjs", "export {};\n");
  const untracked = reportOf();
  checkWriterLeavesSet(untracked.ctx(r.root), "moderation");
  assert.match(untracked.errors.join("\n"), /bot\/lib\/new\.mjs/);
});

test("--refuse-commit: a commit of tools/signer/run.mjs is refused, a commit of a record passes", () => {
  const r = registry();
  r.write("tools/signer/run.mjs", "// the signer, bent\n");
  r.git("commit", "-q", "-am", "a bot commit into the signer");
  const out = spawnSync(process.execPath, [TOOL, "--refuse-commit", "HEAD"], { cwd: r.root, encoding: "utf8", env: fixtureEnv(r.root) });
  assert.equal(out.status, 1, out.stdout + out.stderr);
  assert.match(out.stdout, /^::error title=TRUST-31 set::commit [0-9a-f]{40} writes 1 path\(s\) in TRUST-31's set: tools\/signer\/run\.mjs\./);

  r.write("state/seen.json", "{\"x\":1}\n");
  r.git("commit", "-q", "-am", "a record");
  const ok = spawnSync(process.execPath, [TOOL, "--refuse-commit", "HEAD"], { cwd: r.root, encoding: "utf8", env: fixtureEnv(r.root) });
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /writes no path in TRUST-31's set/);
});

test("--refuse-commit judges by the parent's set, so a commit cannot shrink the set it is judged by", () => {
  const r = registry();
  r.write(SET_FILE, listsText([".github/workflows/plugins-ingest.yml", "bot/lib/"], ["bot/lib/a.mjs"]));
  r.write("tools/signer/run.mjs", "// the signer, bent\n");
  r.git("commit", "-q", "-am", "narrow the set and edit the signer");
  const { paths } = setPathsInCommit(r.root, "HEAD");
  assert.deepEqual(paths, [SET_FILE, "tools/signer/run.mjs"]);
});

test("--refuse-commit: a set that does not read, or no commit, is exit 2; a tree with no set file has none to keep", () => {
  const r = registry();
  r.write(SET_FILE, "{\"set\": [\"bot/**\"], \"root\": []}\n");
  r.git("commit", "-q", "-am", "an unreadable set");
  r.write("state/seen.json", "{\"x\":2}\n");
  r.git("commit", "-q", "-am", "a record over a tree whose set does not read");
  let said = "";
  assert.equal(main(["--refuse-commit", "HEAD"], { root: r.root, write: (s) => { said += s; } }), 2);
  assert.match(said, /cannot be read/);
  assert.equal(main(["--refuse-commit", "nope"], { root: r.root, write: () => {} }), 2);
  assert.equal(main([], { root: r.root, write: () => {} }), 2);

  // No SET_FILE at the parent at all: not this registry (a fixture), nothing to keep.
  const bare = registry();
  bare.git("rm", "-q", SET_FILE);
  bare.git("commit", "-q", "-m", "no set");
  bare.write("tools/signer/run.mjs", "// anything\n");
  bare.git("commit", "-q", "-am", "a commit over a tree with no set");
  let note = "";
  assert.equal(main(["--refuse-commit", "HEAD"], { root: bare.root, write: (s) => { note += s; } }), 0);
  assert.match(note, /carries no tools\/lib\/trust31-lists\.json, so there is no set to keep/);
  // But the commit that REMOVES it is judged by the parent that had it.
  const removing = registry();
  removing.git("rm", "-q", SET_FILE);
  removing.git("commit", "-q", "-m", "remove the set");
  assert.equal(main(["--refuse-commit", "HEAD"], { root: removing.root, write: () => {} }), 1);
});

test("the set beside this file is this repository's, and names the signer", () => {
  const entries = entriesBesideMe();
  assert.ok(entries.includes("tools/signer/"));
  assert.ok(entries.includes(".github/workflows/sign.yml"));
});

test("--refuse-commit reads a parent from before contract 6.48.0 at LEGACY_SET_FILE", () => {
  const r = registry();
  r.git("rm", "-q", SET_FILE);
  r.write(LEGACY_SET_FILE, LEGACY);
  r.git("add", "-A");
  r.git("commit", "-q", "-m", "a tree from before the lists moved");
  r.write("tools/signer/run.mjs", "// the signer, bent\n");
  r.git("commit", "-q", "-am", "a bot commit into the signer");
  assert.deepEqual(setPathsInCommit(r.root, "HEAD").paths, ["tools/signer/run.mjs"]);
});
