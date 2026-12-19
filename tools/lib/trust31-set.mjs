// TRUST-31's set and trust root as data, and what a bot commit into the set is
// refused for.
//
// The refusal of a commit, which runs git, is tools/lib/trust31-refuse.mjs.
// This module starts no child process: validate.mjs imports it, and
// code-paths.test.mjs's spawn scanner reads every quoted script path in a
// module that does as a script it may run, the file names below included.
//
// The two lists are `tools/lib/trust31-lists.json` (contract 6.48.0, the
// narrowing plan's step 3 (d)): the registry's copy of the contract's two
// fenced blocks, held to `trust31_tracked_set_sha256` and
// `trust31_root_set_sha256` in the token file. Until 6.48.0 they were
// `ENTRIES` and `ROOT` in `bot/tests/code-paths.test.mjs`, read here as text;
// the lists left the test so that adding a test no longer touches a root file,
// and the JSON is a root file because this module, which root code imports,
// reads it. `parseEntries` still reads the old text, because a pull request's
// base can be a tree from before the move (`listsAt`).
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
// before the commit, of the working tree against HEAD, and by
// trust31-refuse.mjs after it, of the commit against its parent, next to
// `tree-modes.mjs HEAD`.
// The set is read from the PARENT, the tree the run started from, so a commit
// cannot shrink the set it is judged by; the lists' definition files are
// refused as well, for the same reason.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";


/** The registry's copy of TRUST-31's two lists (contract 6.48.0), and the contract's token file. */
export const SET_FILE = "tools/lib/trust31-lists.json";
export const TOKEN_FILE = "schema/contract-tokens-v1.json";
/** Where the lists were until 6.48.0, as `ENTRIES` and `ROOT`; read only from trees that predate the move. */
export const LEGACY_SET_FILE = "bot/tests/code-paths.test.mjs";

const sha256 = (text) => createHash("sha256").update(text).digest("hex");

/** A refusal to answer: exit 2, and never a verdict. */
export class CannotRead extends Error {}

// ── the set ─────────────────────────────────────────────────────────────────

/**
 * `ENTRIES` (or `ROOT`) out of the text of LEGACY_SET_FILE, as data, for a
 * tree from before contract 6.48.0. The text is never run: it is the pull
 * request's.
 *
 * A list here is `const NAME = [` up to its `]`, holding quoted strings,
 * comments, commas and `...OTHER` where OTHER is such a list in the same
 * text. Anything else is refused, because a member this reader skipped would
 * be an entry the digest silently lacks.
 */
export function parseEntries(source, name = "ENTRIES") {
  const open = new Set();
  const list = (id) => {
    if (open.has(id)) throw new CannotRead(`${LEGACY_SET_FILE}: \`${id}\` spreads itself`);
    const found = [...source.matchAll(new RegExp(`^(?:export )?const ${id.replace(/\$/g, "\\$")} = \\[`, "gm"))];
    if (found.length !== 1) {
      throw new CannotRead(`${LEGACY_SET_FILE}: ${found.length} declarations of \`const ${id} = [\` at the start of a line, and this reader needs exactly one`);
    }
    open.add(id);
    const out = [];
    let i = found[0].index + found[0][0].length;
    const where = () => `line ${source.slice(0, i).split("\n").length}`;
    for (;;) {
      const c = source[i];
      if (c === undefined) throw new CannotRead(`${LEGACY_SET_FILE}: \`${id}\` never closes`);
      if (c === "]") break;
      if (c === "," || /\s/.test(c)) { i += 1; continue; }
      if (source.startsWith("//", i)) {
        // A line comment ends at JavaScript's every line terminator, not only
        // `\n`: `// x\r"tools/evil.mjs",` is an entry to Node, and skipping it
        // here would leave the digest without it.
        const end = source.slice(i).search(/[\n\r\u2028\u2029]/);
        if (end < 0) throw new CannotRead(`${LEGACY_SET_FILE}: \`${id}\` never closes`);
        i += end;
        continue;
      }
      if (source.startsWith("/*", i)) {
        const end = source.indexOf("*/", i + 2);
        if (end < 0) throw new CannotRead(`${LEGACY_SET_FILE}: a comment in \`${id}\` never closes`);
        i = end + 2;
        continue;
      }
      if (c === '"' || c === "'") {
        const end = source.indexOf(c, i + 1);
        const value = end < 0 ? "\n" : source.slice(i + 1, end);
        if (/[\\\n\r\u2028\u2029]/.test(value)) throw new CannotRead(`${LEGACY_SET_FILE}: a string in \`${id}\` at ${where()} is not a plain one`);
        out.push(value);
        i = end + 1;
        continue;
      }
      if (source.startsWith("...", i)) {
        const other = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(source.slice(i + 3));
        if (!other) throw new CannotRead(`${LEGACY_SET_FILE}: \`${id}\` spreads something that is not a name, at ${where()}`);
        out.push(...list(other[0]));
        i += 3 + other[0].length;
        continue;
      }
      throw new CannotRead(
        `${LEGACY_SET_FILE}: \`${id}\` holds something at ${where()} that is neither a quoted path nor a spread of a list ` +
        "in the same file, so the set cannot be read as data");
    }
    open.delete(id);
    return out;
  };
  const entries = list(name);
  const problems = entryProblems(entries);
  if (problems.length) throw new CannotRead(`${LEGACY_SET_FILE}: ${problems.join("; ")}`);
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


// ── the two lists, as SET_FILE carries them ─────────────────────────────────

const LIST_MEMBERS = ["$comment", "root", "set"];

/**
 * SET_FILE's text, as `{set, root}`, each sorted by bytes. Refused whole, never
 * read in part: a member this reader does not know, a list that is not a list
 * of entries by the grammar, an entry twice, a root entry that is a directory
 * (the root is files, so that "is this root" is never a question of where a
 * file sits), and a root file no set entry covers (it would be compared by
 * nothing), each throw CannotRead.
 */
export function parseLists(text) {
  let doc;
  try { doc = JSON.parse(text); } catch (e) { throw new CannotRead(`${SET_FILE} is not JSON (${e.message})`); }
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) throw new CannotRead(`${SET_FILE} is not a JSON object`);
  const keys = Object.keys(doc).sort();
  if (!keys.includes("set") || !keys.includes("root") || keys.some((k) => !LIST_MEMBERS.includes(k))) {
    throw new CannotRead(`${SET_FILE} holds {${keys.join(", ")}}, and this reader reads exactly {set, root} and a \`$comment\``);
  }
  for (const name of ["set", "root"]) {
    if (!Array.isArray(doc[name]) || doc[name].some((e) => typeof e !== "string")) {
      throw new CannotRead(`${SET_FILE}: \`${name}\` is not a list of strings`);
    }
    const problems = entryProblems(doc[name]);
    if (problems.length) throw new CannotRead(`${SET_FILE}: \`${name}\`: ${problems.join("; ")}`);
  }
  const dirs = doc.root.filter((e) => e.endsWith("/"));
  if (dirs.length) throw new CannotRead(`${SET_FILE}: \`root\` names directories (${dirs.join(", ")}); the trust root is files`);
  const bare = doc.root.filter((r) => !doc.set.some((e) => covers(e, r)));
  if (bare.length) throw new CannotRead(`${SET_FILE}: root files no set entry covers: ${bare.join(", ")}`);
  return { set: sortEntries(doc.set), root: sortEntries(doc.root) };
}

/**
 * The lists one tree carries, through `show(path)` (the file's text at that
 * tree, or null where it has none): SET_FILE where the tree has it, and
 * otherwise LEGACY_SET_FILE's `ENTRIES` and `ROOT` (null where it declares no
 * ROOT, as a tree before contract 6.43.0 does). Null when the tree has
 * neither: not this registry.
 */
export function listsAt(show) {
  const json = show(SET_FILE);
  if (json !== null && json !== undefined) return { file: SET_FILE, ...parseLists(json) };
  const legacy = show(LEGACY_SET_FILE);
  return legacy === null || legacy === undefined ? null : legacyLists(legacy);
}

/** LEGACY_SET_FILE's text as `{file, set, root}`; `root` is null where the text declares no `ROOT`. */
export function legacyLists(text) {
  const root = /^(?:export )?const ROOT = \[/m.test(text) ? sortEntries(parseEntries(text, "ROOT")) : null;
  return { file: LEGACY_SET_FILE, set: sortEntries(parseEntries(text)), root };
}

// ── the refusal of a bot commit into the set ────────────────────────────────

/** The paths among `files` a bot commit may not write: under a set entry, or one of the lists' definition files. */
export function setPathsAmong(files, entries) {
  const definitions = [SET_FILE, LEGACY_SET_FILE, TOKEN_FILE];
  return files.filter((f) => definitions.includes(f) || entries.some((e) => covers(e, f))).sort();
}

/**
 * The set as the checkout this code runs from carries it: for a writer whose
 * target is another tree (a test's toy repository). Null when the checkout has
 * neither lists file; see `entriesAt`.
 */
export function entriesBesideMe() {
  const here = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const show = (rel) => (fs.existsSync(path.join(here, rel)) ? fs.readFileSync(path.join(here, rel), "utf8") : null);
  return listsAt(show)?.set ?? null;
}

/** Why a bot commit is refused, one sentence; shared by both askings. */
export const refusal = (paths, where) =>
  `${where} writes ${paths.length} path(s) in TRUST-31's set: ${paths.slice(0, 20).join(", ")}${paths.length > 20 ? ", …" : ""}. ` +
  "A bot job pushes to main with no pull request, and since contract 6.43.0 a set change goes live on the service's " +
  "acknowledgement of a reviewed merge: bot code changes only through one";

