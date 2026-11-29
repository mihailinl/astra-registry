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
  /(?:import\s[^'"`;]*?from\s*|import\s*\(\s*|export\s[^'"`;]*?from\s*|import\s*)(['"])(\.{1,2}\/[^'"]+)\1/g;

/** The repository-relative files `rel`'s source imports locally, in source order. */
export function localImports(rel, src) {
  const out = [];
  for (const m of src.matchAll(LOCAL_IMPORT)) {
    out.push(path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[2])));
  }
  return out;
}

/**
 * @param {string[]} entries  repository-relative paths
 * @param {(rel: string) => string|null} read  a file's text, or null when it does not exist
 * @returns {{modules: string[], missing: string[]}}  every file reached, entries
 *   included, sorted; and those that could not be read
 */
export function importClosure(entries, read) {
  const seen = new Set();
  const missing = [];
  const queue = [...entries];
  while (queue.length) {
    const rel = queue.shift();
    if (seen.has(rel)) continue;
    seen.add(rel);
    const src = read(rel);
    if (src === null || src === undefined) { missing.push(rel); continue; }
    if (!/\.(?:mjs|js|cjs)$/.test(rel)) continue;
    queue.push(...localImports(rel, src));
  }
  return { modules: [...seen].sort(), missing: missing.sort() };
}
