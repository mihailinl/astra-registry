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

const LOCAL_IMPORT =
  /(?:import\s[^'"`;]*?from\s*|import\s*\(\s*|export\s[^'"`;]*?from\s*|import\s*)(['"`])(\.{1,2}\/[^'"`$]+)\1/g;

/** The repository-relative files `rel`'s source imports locally, in source order. */
export function localImports(rel, src) {
  const out = [];
  for (const m of src.matchAll(LOCAL_IMPORT)) {
    out.push(path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[2])));
  }
  return out;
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

/**
 * The ways `src` can run code the walk never reads, each as a short
 * description: a node child (`fork`, any reference to `process.execPath` or
 * `process.argv0`, or an `exec`/`execFile`/`spawn` whose command is the literal
 * `node`), the `vm` module, `Function(` (`new Function(` included) and
 * `eval(`. Each would run a file, or a string, where the key is without that
 * code ever entering the closure, so a caller that holds a closure to a list
 * holds these to an allow-list naming what each one runs (TRUST-31's root
 * canary, bot/tests/code-paths.test.mjs). Comments are not code; a string's
 * text is read only where it is the command.
 */
export function hiddenRuns(src) {
  const code = stripCommentsAndStrings(src, { keepStrings: true });
  const bare = stripCommentsAndStrings(src);
  const out = [];
  if (/\bfork\s*\(/.test(bare)) out.push("fork(");
  if (/\bprocess\s*\.\s*(?:execPath|argv0)\b/.test(bare)) out.push("process.execPath");
  if (/\b(?:execFileSync|execFile|spawnSync|spawn|execSync|exec)\s*\(\s*(['"`])node(?:\1|\s)/.test(code)) out.push("a node command");
  if (/(?:from\s*|import\s*\(\s*|import\s*)(['"`])(?:node:)?vm\1/.test(code)) out.push("vm");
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
 * @returns {{modules: string[], missing: string[], unfollowable: string[], runs: string[]}}  every
 *   file reached, entries included, sorted; those that could not be read;
 *   every load in a reached module the walk cannot follow (`unfollowableLoads`);
 *   and every way a reached module runs code the walk does not read (`hiddenRuns`)
 */
export function importClosure(entries, read) {
  const seen = new Set();
  const missing = [];
  const unfollowable = [];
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
    for (const what of hiddenRuns(src)) runs.push(`${rel}: ${what}`);
  }
  return { modules: [...seen].sort(), missing: missing.sort(), unfollowable: unfollowable.sort(), runs: runs.sort() };
}
