// The transitive closure of local imports from a set of entry files.
//
// One walker for the questions `bot/tests/code-paths.test.mjs` asks: which
// modules a bot workflow can reach (TRUST-31's set, test (b)), and which files
// the trust root has to name (contract 6.43.0: the signer's key-holding job
// and the verifier of the owner's acts, with everything they load). The root
// is a fixed list in the contract; this walk is what turns a new import into
// the signer red until the file is rooted.
//
// A local import is a relative specifier (`./`, `../`) in a static import, a
// bare side-effect import, a re-export, or a dynamic `import("…")` with a
// literal argument. Package and `node:` specifiers are not files of this
// repository and are not followed. A non-module entry (a JSON pin) is part
// of the closure and has no imports.
//
// Reading is passed in, so the same walk runs over the working tree or over a
// commit (`git show <ref>:<path>`).

import path from "node:path";

/**
 * Every literal module specifier, wherever the grammar can put one: after a
 * `from` (any import or re-export clause, however it is spelt or spaced:
 * `import{a}from"x"`, `export*from"x"`, `import {"a" as b} from "x"`), after a
 * bare `import` (a side-effect import), and in `import("x")`. Run over the
 * source with comments removed and strings kept, so a comment inside a clause
 * (`from /* x *\/ "y"`, a `;` in one) neither hides an import nor adds one.
 * Over-inclusive on purpose: a closure that follows one load too many is red
 * for a file that should not be there; one that follows one too few is green
 * over code beside the key.
 */
const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s*)(['"`])([^'"`$\n]*)\1/g;

/** The specifiers in `src`, comments removed. */
function specifiers(src) {
  return [...stripCommentsAndStrings(src, { keepStrings: true }).matchAll(SPECIFIER)].map((m) => m[2]);
}

/** The repository-relative files `rel`'s source imports locally, in source order. */
export function localImports(rel, src) {
  return specifiers(src)
    .filter((spec) => /^\.{1,2}\//.test(spec))
    .map((spec) => path.posix.normalize(path.posix.join(path.posix.dirname(rel), spec)));
}

/**
 * The loads in `src` this walk cannot follow, each as a short description:
 * an `import(` whose argument is not one literal string, `require(`, and
 * `createRequire`. A closure that passed over one of them would call a module
 * outside the root rooted, so a caller that holds a closure to a list fails
 * on any (contract 6.48.0's review, F3). Comments and the text of string
 * literals are not code, and are skipped.
 */
export function unfollowableLoads(src) {
  const code = stripCommentsAndStrings(src);
  const out = [];
  for (const m of code.matchAll(/\bimport\s*\(\s*([^)]{0,40})/g)) {
    if (!/^(?:'S'|"S"|`S`)\s*$/.test(m[1].trim().replace(/\s*,[\s\S]*$/, ""))) out.push(`import(${m[1].trim().slice(0, 30)}…)`);
  }
  if (/\brequire\s*\(/.test(code)) out.push("require(");
  if (/\bcreateRequire\b/.test(code)) out.push("createRequire");
  return out;
}

/** The Node builtins a root module may import: what root code uses, and nothing that loads or runs other code. */
export const ROOT_BUILTINS = Object.freeze(["child_process", "crypto", "fs", "path", "url"]);

/**
 * Every import specifier in `src` that is not a file of this repository or one
 * of ROOT_BUILTINS as `node:<name>`: a bare package name, a bare builtin (`fs`
 * for `node:fs`), a `#` imports-map name, a `file:` URL, or a builtin outside
 * the list (`node:module`, `node:vm`, `node:worker_threads`). Each resolves
 * through, or loads code by, something other than the path the walk follows,
 * so a root module that used one could run code the closure never reads (the
 * contract review's root canary). Comments are not code.
 */
export function foreignSpecifiers(src) {
  return specifiers(src)
    .filter((spec) => !/^\.{1,2}\//.test(spec) && !ROOT_BUILTINS.some((b) => spec === `node:${b}`))
    .map((spec) => spec.slice(0, 60));
}

/** The child_process functions, each of which starts a process. */
const LAUNCHERS = "execFileSync|execFile|spawnSync|spawn|execSync|exec|fork";

/**
 * The ways `src` can run code the walk never reads, each as a short
 * description. A root module may start `git` and nothing else: every mention
 * of a launcher name (LAUNCHERS) must be a direct call with the literal
 * `"git"` first, or a name in a `{ … } from "node:child_process"` import; any
 * other mention is flagged, so an alias (`const g = execFileSync`), a
 * `.call`/`.apply`, a variable command or `fork` cannot pass. Also flagged: a
 * child_process import that is a namespace, a default or a rename, any
 * reference to `process.execPath`/`process.argv0`, `process.getBuiltinModule`,
 * `process.dlopen` or `process.binding` (a builtin, an addon or an internal
 * binding reached without an import), a `Worker`, a module
 * loader hook (`_load`, `.register(`), and `Function(` (`new Function(`
 * included) and `eval(`. Each would run a file, or a string, where the key is
 * without that code entering the closure. Comments are not code; a string's
 * text is read only where it is the command or the module name.
 */
export function hiddenRuns(src) {
  const code = stripCommentsAndStrings(src, { keepStrings: true });
  const bare = stripCommentsAndStrings(src);
  const out = [];
  const importClause = /import\s*\{([^}]*)\}\s*from\s*(['"`])(?:node:)?child_process\2/g;
  for (const m of code.matchAll(/import\s*([^'"`;]*?)\s*from\s*(['"`])(?:node:)?child_process\2/g)) {
    if (!/^\{[^}]*\}$/.test(m[1].trim()) || /\bas\b/.test(m[1])) out.push(`child_process imported as ${m[1].trim().slice(0, 40)}`);
  }
  if (/import\s*\(\s*(['"`])(?:node:)?child_process\1/.test(code)) out.push("child_process imported dynamically");
  const calls = code.replace(importClause, (m) => " ".repeat(m.length));
  for (const m of calls.matchAll(new RegExp(`(?<![.\\w$])(${LAUNCHERS})(?![\\w$])`, "g"))) {
    const after = calls.slice(m.index + m[1].length, m.index + m[1].length + 40);
    if (!/^\s*\(\s*(['"`])git\1\s*[,)]/.test(after)) out.push(`${m[1]} ${after.trim().slice(0, 24)}…`);
  }
  if (/\bprocess\s*\.\s*(?:execPath|argv0)\b/.test(bare)) out.push("process.execPath");
  // A builtin, a native addon or an internal binding reached without an import.
  for (const m of bare.matchAll(/\bprocess\s*\.\s*(getBuiltinModule|dlopen|binding|_linkedBinding)\b/g)) out.push(`process.${m[1]}`);
  if (/\bWorker\b/.test(bare)) out.push("Worker");
  if (/\b_load\b/.test(bare)) out.push("_load");
  if (/\.\s*register\s*\(/.test(bare)) out.push(".register(");
  if (/\bFunction\s*\(/.test(bare)) out.push("Function(");
  if (/\beval\s*\(/.test(bare)) out.push("eval(");
  return out;
}

/**
 * `src` with comments removed and every string literal's text replaced by `S`
 * (template literals with no `${`, too), or kept as written with `keepStrings`.
 */
function stripCommentsAndStrings(src, { keepStrings = false } = {}) {
  let out = "";
  for (let i = 0; i < src.length;) {
    const c = src[i];
    const n = src[i + 1];
    if (c === "/" && n === "/") { const e = src.indexOf("\n", i); i = e < 0 ? src.length : e; continue; }
    if (c === "/" && n === "*") { const e = src.indexOf("*/", i + 2); i = e < 0 ? src.length : e + 2; continue; }
    if (c === "'" || c === '"' || c === "`") {
      let j = i + 1;
      let dynamic = false;
      while (j < src.length && src[j] !== c) {
        if (src[j] === "\\") j += 1;
        else if (c === "`" && src[j] === "$" && src[j + 1] === "{") dynamic = true;
        j += 1;
      }
      out += keepStrings ? src.slice(i, j + 1) : dynamic ? `${c}\${D}${c}` : `${c}S${c}`;
      i = j + 1;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

/**
 * @param {string[]} entries  repository-relative paths
 * @param {(rel: string) => string|null} read  a file's text, or null when it does not exist
 * @returns {{modules: string[], missing: string[], unfollowable: string[], foreign: string[], runs: string[]}}
 *   every file reached, entries included, sorted; those that could not be
 *   read; every load in a reached module the walk cannot follow
 *   (`unfollowableLoads`); every specifier that is not a repository file or a
 *   `node:` builtin (`foreignSpecifiers`); and every way a reached module runs
 *   code the walk does not read (`hiddenRuns`)
 */
export function importClosure(entries, read) {
  const seen = new Set();
  const missing = [];
  const unfollowable = [];
  const foreign = [];
  const runs = [];
  const queue = [...entries];
  while (queue.length) {
    const rel = queue.shift();
    if (seen.has(rel)) continue;
    seen.add(rel);
    const src = read(rel);
    if (src === null || src === undefined) { missing.push(rel); continue; }
    if (!/\.(?:mjs|js|cjs)$/.test(rel)) continue;
    queue.push(...localImports(rel, src));
    for (const what of unfollowableLoads(src)) unfollowable.push(`${rel}: ${what}`);
    for (const what of foreignSpecifiers(src)) foreign.push(`${rel}: ${what}`);
    for (const what of hiddenRuns(src)) runs.push(`${rel}: ${what}`);
  }
  return {
    modules: [...seen].sort(), missing: missing.sort(), unfollowable: unfollowable.sort(), foreign: foreign.sort(), runs: runs.sort(),
  };
}
