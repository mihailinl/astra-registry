// TRUST-31's hashed set, as the registry's copy of it states it, for the test
// modules that hold something to it. Not a test module: it exports no `run()`.
// astra-plugins-ops' tools/check-trust31-copies.mjs reads the same copy.
//
// Two readers and one definition. `primitives.mjs` holds the schemas to the set,
// and `publishers.mjs` holds the daily re-check's commit outside it (dev/couplings.md
// entry 109). The reader lived in `primitives.mjs` until the second needed it,
// and `publishers.mjs` did not import that module, because it imports
// `tools/make-fixtures.mjs`, which was outside the set until contract 0.38.0
// put every module the selftest loads inside it (pending item 19); the one
// reader stays here, because one definition read one way is the point.

import fs from "node:fs";
import path from "node:path";

import { REPO_ROOT } from "../lib/sources.mjs";
import { parseLists } from "../lib/trust31-set.mjs";

/** The registry's copy of TRUST-31's set and root (contract 6.48.0; until then `ENTRIES` in bot/tests/code-paths.test.mjs). */
export const TRUST31_COPY = "tools/lib/trust31-lists.json";

/**
 * The set in the TRUST-31 copy, read with `tools/lib/trust31-set.mjs`'s
 * `parseLists`, the reader the bot's writers and the pull-request check use,
 * so that the readers of one list cannot disagree about what it holds.
 */
export function trust31Entries() {
  return parseLists(fs.readFileSync(path.join(REPO_ROOT, ...TRUST31_COPY.split("/")), "utf8")).set;
}

/**
 * Does the set cover `p`? A directory entry covers everything beneath it. For a
 * DIRECTORY `p` (a trailing `/`) the answer is also yes when an entry lies
 * beneath it: a commit that stages the whole directory can stage that entry.
 */
export function trust31Covers(entries, p) {
  if (entries.some((e) => (e.endsWith("/") ? p.startsWith(e) : p === e))) return true;
  return p.endsWith("/") && entries.some((e) => e.startsWith(p));
}
