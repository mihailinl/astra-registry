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

/** Any import, re-export or dynamic import with a literal specifier, the specifier second. */
const ANY_IMPORT =
  /(?:import\s[^'"`;]*?from\s*|import\s*\(\s*|export\s[^'"`;]*?from\s*|import\s*)(['"`])([^'"`$]*)\1/g;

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
 * Every import specifier in `src` that is not a file of this repository or a
 * Node builtin: anything but `./…`, `../…` and `node:…` — a bare package
 * name, a bare builtin (`fs` for `node:fs`), a `#` imports-map name, a
 * `file:` URL. Each resolves through something other than the path the walk
 * follows, so a root module that used one could load code the closure never
 * reads (the contract review's root canary). Comments are not code.
 */
export function foreignSpecifiers(src) {
  const code = stripCommentsAndStrings(src, { keepStrings: true });
  const out = [];
  for (const m of code.matchAll(ANY_IMPORT)) {
    if (!/^(?:\.{1,2}\/|node:)/.test(m[2])) out.push(m[2].slice(0, 60));
  }
  return out;
}

/** The child_process functions, each of which starts a process. */
const LAUNCHERS = "execFileSync|execFile|spawnSync|spawn|execSync|exec|fork";

/**
 * The ways `src` can run code the walk never reads, each as a short
 * description. A root module may start `git` and nothing else, called by name
 * with the literal `"git"` first: any other launch (a variable command,
 * `process.execPath`, `fork`, a shell string), a child_process import that is
 * a namespace, a default or a rename (which would hide a launch from that
 * rule), any reference to `process.execPath`/`process.argv0`, the `vm`
 * module, `Function(` (`new Function(` included) and `eval(`. Each would run
 * a file, or a string, where the key is without that code entering the
 * closure (the contract review's root canary). Comments are not code; a
 * string's text is read only where it is the command or the module name.
 */
export function hiddenRuns(src) {
  const code = stripCommentsAndStrings(src, { keepStrings: true });
  const bare = stripCommentsAndStrings(src);
  const out = [];
  for (const m of code.matchAll(new RegExp(`(?<![.\\w$])(${LAUNCHERS})\\s*\\(\\s*([^,)]{0,40})`, "g"))) {
    if (!/^(['"`])git\1\s*$/.test(m[2].trim())) out.push(`${m[1]}(${m[2].trim().slice(0, 30)}…)`);
  }
  for (const m of code.matchAll(/import\s+([^'"`;]*?)\s+from\s*(['"`])(?:node:)?child_process\2/g)) {
    if (!/^\{[^}]*\}$/.test(m[1].trim()) || /\bas\b/.test(m[1])) out.push(`child_process imported as ${m[1].trim().slice(0, 40)}`);
  }
  if (/import\s*\(\s*(['"`])(?:node:)?child_process\1/.test(code)) out.push("child_process imported dynamically");
  if (/\bprocess\s*\.\s*(?:execPath|argv0)\b/.test(bare)) out.push("process.execPath");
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
