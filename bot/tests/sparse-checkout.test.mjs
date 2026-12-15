// A sparse checkout is a list somebody has to keep equal to the files its job
// runs, and nothing but the job notices when it is not.
//
// Sixteen workflows check out a handful of paths and run `node bot/...` on
// them, and so do the composite actions they call. The list goes stale in two
// ways, and both fail only when the job runs — which for the alarm jobs is on a
// schedule, and for the keepalive is once a month, where the first reader is
// whoever eventually opens the red run:
//
//   - a script gains an import, or a file moves, and the NEW path is not in
//     the list: Node dies four lines into the job on a resolver error about a
//     file nobody asked for;
//   - a file the list names is deleted or renamed: `git sparse-checkout` takes
//     the line without complaint, and the job that depended on it learns it
//     when it runs.
//
// `bot/tests/workflows.test.mjs` already holds this rule for
// `plugins-ingest.yml` alone, and says in its own comment that the rule is
// general ("every job with a sparse checkout owes it") and was narrowed only
// because the file it was written for was deleted. This is the rule for every
// workflow, and for the composite actions a job calls, so that a list nobody
// remembered to change is a red test here and not a red run in the Actions tab.
// That file is inside TRUST-31's set and this one is not, which is why this is
// a file of its own and not an edit to that one.
//
// Line-oriented, with no YAML parser, like the rest of the repository's
// workflow tests.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

const REPO = path.resolve(import.meta.dirname, "..", "..");
const WORKFLOWS = path.join(".github", "workflows");

/** What the checker asks of a tree: a file's text (or null), and whether a path is there at all. */
const repoTree = {
  read(rel) {
    try {
      return fs.readFileSync(path.join(REPO, rel), "utf8");
    } catch {
      return null;
    }
  },
  exists: (rel) => fs.existsSync(path.join(REPO, rel)),
};

/**
 * A non-cone sparse list names files and directories; a directory covers
 * everything beneath it.
 */
const covers = (listed, file) => listed.some((p) => file === p || file.startsWith(p.endsWith("/") ? p : `${p}/`));

/** `{name, line, body}` for every job: two-space keys under `jobs:`. */
function jobsOf(text) {
  const lines = text.split("\n");
  const at = lines.findIndex((l) => /^jobs:\s*$/.test(l));
  if (at < 0) return [];
  const starts = [];
  for (let i = at + 1; i < lines.length; i++) {
    if (/^\S/.test(lines[i])) break;
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(lines[i]);
    if (m) starts.push({ name: m[1], line: i + 1, from: i });
  }
  return starts.map((s, k) => ({
    name: s.name,
    line: s.line,
    // Comments dropped: prose in this repository names scripts it does not run.
    body: lines
      .slice(s.from, k + 1 < starts.length ? starts[k + 1].from : lines.length)
      .filter((l) => !l.trim().startsWith("#")),
  }));
}

/**
 * The sparse lists in one job's body, as `{paths, cone, foreign}`: each
 * `sparse-checkout: |` block runs to the line that says
 * `sparse-checkout-cone-mode`, or to the first line that is not indented deeper
 * than the key. `foreign` is a checkout of another repository, or into another
 * directory (`repository:` or `path:` in the same step): its list is paths in
 * somebody else's tree, and the job's own scripts do not run from it.
 */
function sparseLists(body) {
  const out = [];
  const stepOf = (at) => {
    // The step is the `- ` item that encloses the key, to the next item at its depth.
    let from = at;
    while (from > 0 && !(/^\s*- /.test(body[from]) && body[from].search(/\S/) < body[at].search(/\S/))) from--;
    const depth = body[from].search(/\S/);
    let to = at + 1;
    while (to < body.length && !(/^\s*- /.test(body[to]) && body[to].search(/\S/) <= depth)) to++;
    return body.slice(from, to);
  };
  for (let i = 0; i < body.length; i++) {
    const key = /^(\s*)(?:- )?sparse-checkout:\s*\|\s*$/.exec(body[i]);
    if (!key) continue;
    const indent = key[1].length;
    const paths = [];
    let cone = null;
    for (let j = i + 1; j < body.length; j++) {
      const m = /^(\s*)(\S.*?)\s*$/.exec(body[j]);
      if (!m) continue;
      const mode = /^sparse-checkout-cone-mode:\s*(\S+)/.exec(m[2]);
      if (mode) { cone = mode[1] !== "false"; break; }
      if (m[1].length <= indent) break;
      paths.push(m[2]);
    }
    out.push({ paths, cone: cone ?? true, foreign: stepOf(i).some((l) => /^\s*(?:repository|path):\s*\S/.test(l)) });
  }
  return out;
}

/**
 * Every repository file a script needs to start, itself included: the closure of
 * its relative `import` / `export … from` / literal `import()` specifiers.
 * `missing` collects an import that resolves to no file.
 */
function closure(entry, read, missing) {
  const seen = new Set();
  const stack = [entry];
  while (stack.length) {
    const file = stack.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    const src = read(file);
    if (src === null) {
      if (file !== entry) missing.push(file);
      continue;
    }
    const specs = [
      ...src.matchAll(/^\s*(?:import|export)\s+[\s\S]*?\bfrom\s+"([^"]+)"/gm),
      ...src.matchAll(/^\s*import\s+"([^"]+)"/gm),
      ...src.matchAll(/\bimport\(\s*"([^"]+)"\s*\)/g),
    ].map((m) => m[1]);
    for (const spec of specs) {
      if (!/^\.\.?\//.test(spec)) continue;
      stack.push(path.posix.normalize(path.posix.join(path.posix.dirname(file), spec)));
    }
  }
  return seen;
}

const NODE_SCRIPT = /\bnode\s+(?:--[\w=-]+\s+)*((?:bot|tools)\/[\w./-]+\.mjs)/g;

/**
 * What is wrong with the sparse lists of one workflow file, against `tree`
 * (`read(rel)`: a file's text or null; `exists(rel)`: a file or a directory).
 * Returns `{problems, lists, scripts}`: the
 * counts are for the floors below, which keep a parser that reads nothing from
 * agreeing with every assertion.
 */
function sparseProblems(file, text, tree) {
  const { read, exists } = tree;
  const problems = [];
  let lists = 0;
  let scripts = 0;
  for (const job of jobsOf(text)) {
    const where = `${file}:${job.line} (job ${job.name})`;
    const blocks = sparseLists(job.body).filter((b) => !b.foreign);
    if (!blocks.length) continue;
    const listed = [];
    for (const b of blocks) {
      lists++;
      if (b.cone) {
        problems.push(`${where}: a sparse checkout without \`sparse-checkout-cone-mode: false\` reads its list as directories, ` +
          "and this test reads it as paths; either state the mode or teach the test the cone rules");
      }
      listed.push(...b.paths);
    }
    // A listed path that is not in the tree is the move nobody followed.
    for (const p of new Set(listed)) {
      if (!exists(p)) {
        problems.push(`${where}: its sparse checkout lists ${p}, which is not in the repository`);
      }
    }
    const body = job.body.join("\n");
    const runs = new Map(); // script -> why this job runs it
    for (const m of body.matchAll(NODE_SCRIPT)) runs.set(m[1], `runs ${m[1]}`);
    for (const m of body.matchAll(/uses:\s*\.\/(\.github\/actions\/[\w-]+)/g)) {
      const dir = m[1];
      if (!covers(listed, dir)) problems.push(`${where}: uses ${dir}, and its sparse checkout omits it`);
      for (const s of (read(`${dir}/action.yml`) ?? "").matchAll(NODE_SCRIPT)) runs.set(s[1], `calls ${dir}, which runs ${s[1]}`);
    }
    for (const [script, why] of runs) {
      scripts++;
      if (read(script) === null) {
        problems.push(`${where} ${why}, and there is no such file`);
        continue;
      }
      const missing = [];
      for (const need of closure(script, read, missing)) {
        if (!covers(listed, need)) problems.push(`${where} ${why}, which needs ${need}, and its sparse checkout omits it`);
      }
      for (const gone of missing) problems.push(`${where} ${why}, which imports ${gone}, and there is no such file`);
    }
  }
  return { problems, lists, scripts };
}

// ── the repository, as it is ───────────────────────────────────────────────────

test("every sparse checkout in .github/workflows holds what its job runs, and names only files that exist", () => {
  const problems = [];
  let lists = 0;
  let scripts = 0;
  for (const name of fs.readdirSync(path.join(REPO, WORKFLOWS)).filter((n) => /\.ya?ml$/.test(n))) {
    const r = sparseProblems(name, repoTree.read(path.join(WORKFLOWS, name)), repoTree);
    problems.push(...r.problems);
    lists += r.lists;
    scripts += r.scripts;
  }
  // The floors: 51 lists and 76 script runs on 2026-12-14. A parser that stopped
  // finding them would agree with everything below, so a drop well under that
  // is a failure of this test and not a clean tree. Retiring a workflow lowers
  // the count honestly; lower the floor with it.
  assert.ok(lists >= 40, `only ${lists} sparse-checkout list(s) read from the workflows; there are more than that, so this parser has stopped seeing them`);
  assert.ok(scripts >= 55, `only ${scripts} script(s) checked against a sparse list; the jobs run more than that`);
  assert.equal(problems.join("\n"), "", "a job will die on a file its checkout did not fetch, or lists a file that is gone");
});

// ── the checker, on trees written for the purpose ──────────────────────────────

const tree = (files) => ({
  read: (rel) => (Object.hasOwn(files, rel) ? files[rel] : null),
  exists: (rel) => Object.keys(files).some((f) => f === rel || f.startsWith(`${rel}/`)),
});

const job = (sparse, run = "node bot/a.mjs") => [
  "jobs:",
  "  work:",
  "    steps:",
  "      - uses: actions/checkout@0000000000000000000000000000000000000000",
  "        with:",
  "          sparse-checkout: |",
  ...sparse.map((p) => `            ${p}`),
  "          sparse-checkout-cone-mode: false",
  "      - run: |",
  `          ${run}`,
  "",
].join("\n");

const FILES = {
  "bot/a.mjs": 'import { b } from "./lib/b.mjs";\n',
  "bot/lib/b.mjs": 'export { c } from "../../tools/lib/c.mjs";\n',
  "tools/lib/c.mjs": "export const c = 1;\n",
};

test("the checker: a list that holds the whole import closure is clean", () => {
  const r = sparseProblems("w.yml", job(["bot/a.mjs", "bot/lib/b.mjs", "tools/lib/c.mjs"]), tree(FILES));
  assert.deepEqual(r.problems, []);
  assert.equal(r.lists, 1);
  assert.equal(r.scripts, 1);
});

test("the checker: a directory entry covers what is beneath it, and only that", () => {
  const ok = sparseProblems("w.yml", job(["bot/a.mjs", "bot/lib", "tools/lib"]), tree(FILES));
  assert.deepEqual(ok.problems, []);
  // `bot/lib` is not `bot/library`: a prefix of the text is not a parent.
  const files = { ...FILES, "bot/library/b.mjs": "export const b = 1;\n", "bot/a.mjs": 'import "./library/b.mjs";\n' };
  const bad = sparseProblems("w.yml", job(["bot/a.mjs", "bot/lib"]), tree(files));
  assert.match(bad.problems.join("\n"), /needs bot\/library\/b\.mjs, and its sparse checkout omits it/);
});

test("the checker: an import one hop down that the list forgot is named, with the script that needs it", () => {
  const r = sparseProblems("w.yml", job(["bot/a.mjs", "bot/lib/b.mjs"]), tree(FILES));
  assert.equal(r.problems.length, 1);
  assert.match(r.problems[0], /w\.yml:2 \(job work\) runs bot\/a\.mjs, which needs tools\/lib\/c\.mjs, and its sparse checkout omits it/);
});

test("the checker: a composite action's script is held to the same list", () => {
  const files = {
    ...FILES,
    ".github/actions/step/action.yml": "runs:\n  using: composite\n  steps:\n    - run: node bot/a.mjs\n      shell: bash\n",
  };
  const text = job(["bot/a.mjs", "bot/lib/b.mjs", "tools/lib/c.mjs"], "echo no script of its own")
    .replace("      - run: |", "      - uses: ./.github/actions/step\n      - run: |");
  const omitted = sparseProblems("w.yml", text, tree(files));
  assert.match(omitted.problems.join("\n"), /uses \.github\/actions\/step, and its sparse checkout omits it/);
  const held = sparseProblems("w.yml", text.replace("            bot/a.mjs", "            .github/actions/step\n            bot/a.mjs"), tree(files));
  assert.deepEqual(held.problems, []);
  assert.equal(held.scripts, 1);
});

test("the checker: a listed path that is not in the tree is the move nobody followed", () => {
  const r = sparseProblems("w.yml", job(["bot/a.mjs", "bot/lib/b.mjs", "tools/lib/c.mjs", "tools/lib/moved.mjs"]), tree(FILES));
  assert.equal(r.problems.length, 1);
  assert.match(r.problems[0], /lists tools\/lib\/moved\.mjs, which is not in the repository/);
});

test("the checker: an import that resolves to no file is reported, not skipped", () => {
  const files = { ...FILES, "bot/lib/b.mjs": 'export { c } from "../../tools/lib/gone.mjs";\n' };
  const r = sparseProblems("w.yml", job(["bot/a.mjs", "bot/lib/b.mjs", "tools/lib/gone.mjs"]), tree(files));
  assert.match(r.problems.join("\n"), /imports tools\/lib\/gone\.mjs, and there is no such file/);
});

test("the checker: a checkout of another repository is not this repository's list", () => {
  const text = job(["bot/a.mjs", "bot/lib/b.mjs", "tools/lib/c.mjs"]) + [
    "      - uses: actions/checkout@0000000000000000000000000000000000000000",
    "        with:",
    "          repository: someone/else",
    "          path: _else",
    "          sparse-checkout: |",
    "            spec",
    "            testdata/locales",
    "",
  ].join("\n");
  const r = sparseProblems("w.yml", text, tree(FILES));
  assert.deepEqual(r.problems, []);
  assert.equal(r.lists, 1);
});

test("the checker: cone mode is refused, because its list means something else", () => {
  const text = job(["bot/a.mjs"]).replace("sparse-checkout-cone-mode: false", "sparse-checkout-cone-mode: true");
  assert.match(sparseProblems("w.yml", text, tree(FILES)).problems.join("\n"), /without `sparse-checkout-cone-mode: false`/);
});

test("the checker: a script named only in a comment is not a script the job runs", () => {
  const text = job(["bot/a.mjs", "bot/lib/b.mjs", "tools/lib/c.mjs"], "echo hi").replace("      - run: |", "      # node tools/never.mjs\n      - run: |");
  const r = sparseProblems("w.yml", text, tree(FILES));
  assert.deepEqual(r.problems, []);
  assert.equal(r.scripts, 0);
});
