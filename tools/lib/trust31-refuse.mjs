#!/usr/bin/env node
// The refusal of a bot commit into TRUST-31's set, after `git commit`.
//
//   node tools/lib/trust31-refuse.mjs --refuse-commit <rev>    exit 1 when <rev> writes a set path
//
// Run next to `tools/lib/tree-modes.mjs HEAD` by every bot job that pushes to
// `main`, and by bot/publish-apply.mjs. The set is read from the commit's
// PARENT, the tree the run started from, so a commit cannot shrink the set it
// is judged by. Why a bot commit is refused at all: tools/lib/trust31-set.mjs.

import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

import { cleanEnv } from "./git-env.mjs";
import { LEGACY_SET_FILE, SET_FILE, listsAt, refusal, setPathsAmong } from "./trust31-set.mjs";

const run = (root, args) =>
  execFileSync("git", ["-C", root, ...args], { encoding: "utf8", env: cleanEnv(), maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
const git = (root, args) => run(root, args).trimEnd();

/**
 * The set as `treeish` carries it, read out of git objects (SET_FILE, or
 * LEGACY_SET_FILE on a tree from before contract 6.48.0; `listsAt`). Null when
 * the tree has neither: such a tree is not this registry (a fixture), and
 * there is no set to keep. This registry's `main` always carries it, and a bot
 * commit that removes it is refused, because the refusal reads the parent.
 * A lists file that is there and does not read is a CannotRead, never a pass.
 */
export function entriesAt(root, treeish) {
  const listed = new Set(run(root, ["ls-tree", "--name-only", treeish, "--", SET_FILE, LEGACY_SET_FILE]).split("\n").filter(Boolean));
  return listsAt((rel) => (listed.has(rel) ? run(root, ["show", `${treeish}:${rel}`]) : null))?.set ?? null;
}

/**
 * The set paths commit `rev` writes, judged by the set of its first parent
 * unless `entries` is given. `noSet` is true when there was no set to judge by
 * (entries null: see `entriesAt`).
 */
export function setPathsInCommit(root, rev, { entries } = {}) {
  const commit = git(root, ["rev-parse", "--verify", `${rev}^{commit}`]).trim();
  const parent = git(root, ["rev-parse", "--verify", `${commit}^1`]).trim();
  const set = entries === undefined ? entriesAt(root, parent) : entries;
  if (set === null) return { commit, parent, paths: [], noSet: true };
  const files = git(root, ["diff-tree", "-r", "--no-renames", "--name-only", "-z", parent, commit]).split("\0").filter(Boolean);
  return { commit, parent, paths: setPathsAmong(files, set), noSet: false };
}

export function main(argv = process.argv.slice(2), { root = process.cwd(), write = (s) => process.stdout.write(s) } = {}) {
  if (argv.length !== 2 || argv[0] !== "--refuse-commit") {
    write("usage: node tools/lib/trust31-refuse.mjs --refuse-commit <rev>\n");
    return 2;
  }
  try {
    const { commit, paths, noSet } = setPathsInCommit(root, argv[1]);
    if (noSet) {
      write(`ok    commit ${commit}: its parent carries no ${SET_FILE}, so there is no set to keep\n`);
      return 0;
    }
    if (paths.length) {
      write(`::error title=TRUST-31 set::${refusal(paths, `commit ${commit}`)}\n`);
      return 1;
    }
    write(`ok    commit ${commit} writes no path in TRUST-31's set\n`);
    return 0;
  } catch (e) {
    write(`::error title=TRUST-31 set::the set or the commit cannot be read: ${String(e?.message ?? e).split("\n")[0]}\n`);
    return 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(main());
