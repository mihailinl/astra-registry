#!/usr/bin/env node
// TRUST-31's set as data, and the refusal of a bot commit into it.
//
//   node tools/lib/trust31-set.mjs --refuse-commit <rev>    exit 1 when <rev> changes a set path
//
// The set is `ENTRIES` in `bot/tests/code-paths.test.mjs`, the registry's copy
// of the contract's fenced block, held to `trust31_tracked_set_sha256` there.
// It is read here as TEXT and never imported: that file is a test suite, and
// a reader that ran it would run the suite. The reader, its grammar and the
// digest's recipe were `tools/trust31-pr-check.mjs`'s; they moved here so the
// bot's writers refuse a commit into the set with the same reading.
//
// ── why a bot commit into the set is refused (contract 6.43.0, review F1) ───
//
// Since 6.43.0 a change to the set outside the trust root goes live on the
// service's automatic acknowledgement, which is given to a merge of a
// reviewed pull request. A bot job holding `contents: write` pushes to `main`
// directly, with no pull request, so a run bent to write a set path would
// change what the next bot run executes with nobody reading it. No bot job
// writes one when it works (code-paths.test.mjs (a)), so the refusal costs
// nothing on an honest run. It is asked twice: by `validate.mjs --writer`
// before the commit, of the working tree against HEAD, and by this command
// after it, of the commit against its parent, next to `tree-modes.mjs HEAD`.
// The set is read from the PARENT, the tree the run started from, so a commit
// cannot shrink the set it is judged by; the set's two definition files are
// refused as well, for the same reason.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// git through git-env's gitBytes (cleanEnv, no shell). This module starts no
// child of its own, so code-paths.test.mjs's spawn scanner does not read the
// SET_FILE literal below as a script it runs.
import { gitBytes } from "./git-env.mjs";

/** The registry's copy of TRUST-31's list, and the contract's token file. */
export const SET_FILE = "bot/tests/code-paths.test.mjs";
export const TOKEN_FILE = "schema/contract-tokens-v1.json";

const sha256 = (text) => createHash("sha256").update(text).digest("hex");

/** A refusal to answer: exit 2, and never a verdict. */
export class CannotRead extends Error {}

// ── the set ─────────────────────────────────────────────────────────────────

/**
 * `ENTRIES` out of the text of `bot/tests/code-paths.test.mjs`, as data. The
 * text is never run: it is the pull request's.
 *
 * A list here is `const NAME = [` up to its `]`, holding quoted strings,
 * comments, commas and `...OTHER` where OTHER is such a list in the same
 * text. Anything else is refused, because a member this reader skipped would
 * be an entry the digest silently lacks.
 */
export function parseEntries(source, name = "ENTRIES") {
  const open = new Set();
  const list = (id) => {
    if (open.has(id)) throw new CannotRead(`${SET_FILE}: \`${id}\` spreads itself`);
    const found = [...source.matchAll(new RegExp(`^(?:export )?const ${id.replace(/\$/g, "\\$")} = \\[`, "gm"))];
    if (found.length !== 1) {
      throw new CannotRead(`${SET_FILE}: ${found.length} declarations of \`const ${id} = [\` at the start of a line, and this reader needs exactly one`);
    }
    open.add(id);
    const out = [];
    let i = found[0].index + found[0][0].length;
    const where = () => `line ${source.slice(0, i).split("\n").length}`;
    for (;;) {
      const c = source[i];
      if (c === undefined) throw new CannotRead(`${SET_FILE}: \`${id}\` never closes`);
      if (c === "]") break;
      if (c === "," || /\s/.test(c)) { i += 1; continue; }
      if (source.startsWith("//", i)) {
        const end = source.indexOf("\n", i);
        if (end < 0) throw new CannotRead(`${SET_FILE}: \`${id}\` never closes`);
        i = end;
        continue;
      }
      if (source.startsWith("/*", i)) {
        const end = source.indexOf("*/", i + 2);
        if (end < 0) throw new CannotRead(`${SET_FILE}: a comment in \`${id}\` never closes`);
        i = end + 2;
        continue;
      }
      if (c === '"' || c === "'") {
        const end = source.indexOf(c, i + 1);
        const value = end < 0 ? "\n" : source.slice(i + 1, end);
        if (/[\\\n]/.test(value)) throw new CannotRead(`${SET_FILE}: a string in \`${id}\` at ${where()} is not a plain one`);
        out.push(value);
        i = end + 1;
        continue;
      }
      if (source.startsWith("...", i)) {
        const other = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(source.slice(i + 3));
        if (!other) throw new CannotRead(`${SET_FILE}: \`${id}\` spreads something that is not a name, at ${where()}`);
        out.push(...list(other[0]));
        i += 3 + other[0].length;
        continue;
      }
      throw new CannotRead(
        `${SET_FILE}: \`${id}\` holds something at ${where()} that is neither a quoted path nor a spread of a list ` +
        "in the same file, so the set cannot be read as data");
    }
    open.delete(id);
    return out;
  };
  const entries = list(name);
  const problems = entryProblems(entries);
  if (problems.length) throw new CannotRead(`${SET_FILE}: ${problems.join("; ")}`);
  return entries;
}

const SEGMENT = /^[A-Za-z0-9._-]+$/;

/** The grammar `bot/tests/code-paths.test.mjs` states for an entry, and no entry twice. */
export function entryProblems(entries) {
  const problems = [];
  if (!entries.length) problems.push("the set is empty");
  const seen = new Set();
  for (const e of entries) {
    const segments = entryPath(e).split("/");
    if (!segments.every((s) => SEGMENT.test(s) && s !== "." && s !== "..")) problems.push(`${JSON.stringify(e)} is not a literal path`);
    if (seen.has(entryPath(e))) problems.push(`${JSON.stringify(e)} is in the set twice`);
    seen.add(entryPath(e));
  }
  return problems;
}

/** The path git is asked for: the entry, less the `/` that marks a directory. */
export const entryPath = (entry) => entry.replace(/\/$/, "");

/** Sorted by BYTES. A locale's order puts `.github/` after `bot/` and moves the digest. */
export const sortEntries = (entries) =>
  [...entries].sort((a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")));

/** `tracked_set_sha256`: every entry followed by a newline, the last one too. */
export const setDigest = (entries) => sha256(sortEntries(entries).map((e) => `${e}\n`).join(""));

/**
 * Is this path at or beneath the entry? By path component, for both kinds of
 * entry: git resolves `bot/ingest.mjs` to that path and to nothing else, so
 * `bot/ingest.mjs.bak` is outside, and `bot/library/x` is outside `bot/lib/`.
 */
export function covers(entry, p) {
  const at = entryPath(entry);
  return p === at || p.startsWith(`${at}/`);
}


// ── the refusal of a bot commit into the set ────────────────────────────────

/** The paths among `files` a bot commit may not write: under a set entry, or one of the set's two definition files. */
export function setPathsAmong(files, entries) {
  return files.filter((f) => f === SET_FILE || f === TOKEN_FILE || entries.some((e) => covers(e, f))).sort();
}

const git = (root, args) => gitBytes(args, { root }).trimEnd();

/**
 * The set as `treeish` carries it, read out of git objects. Null when the tree
 * has no SET_FILE at all: such a tree is not this registry (a fixture), and
 * there is no set to keep. This registry's `main` always carries it, and a bot
 * commit that removes it is refused, because the refusal reads the parent.
 * A SET_FILE that is there and does not read is a CannotRead, never a pass.
 */
export function entriesAt(root, treeish) {
  const listed = gitBytes(["ls-tree", "--name-only", treeish, "--", SET_FILE], { root }).trim();
  if (listed !== SET_FILE) return null;
  return parseEntries(gitBytes(["show", `${treeish}:${SET_FILE}`], { root }));
}

/**
 * The set as the checkout this code runs from carries it: for a writer whose
 * target is another tree (a test's toy repository). Null when the checkout has
 * no SET_FILE at all; see `entriesAt`.
 */
export function entriesBesideMe() {
  const here = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const file = path.join(here, SET_FILE);
  return fs.existsSync(file) ? parseEntries(fs.readFileSync(file, "utf8")) : null;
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

/** Why a bot commit is refused, one sentence; shared by both askings. */
export const refusal = (paths, where) =>
  `${where} writes ${paths.length} path(s) in TRUST-31's set: ${paths.slice(0, 20).join(", ")}${paths.length > 20 ? ", …" : ""}. ` +
  "A bot job pushes to main with no pull request, and since contract 6.43.0 a set change goes live on the service's " +
  "acknowledgement of a reviewed merge: bot code changes only through one";

export function main(argv = process.argv.slice(2), { root = process.cwd(), write = (s) => process.stdout.write(s) } = {}) {
  if (argv.length !== 2 || argv[0] !== "--refuse-commit") {
    write("usage: node tools/lib/trust31-set.mjs --refuse-commit <rev>\n");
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
