// The key-holding job runs root code alone (contract 6.48.0, TRUST-31; the
// narrowing plan's step 3).
//
// `sign.yml`'s `prepare` job builds the catalogue with no secret and uploads
// it unsigned; the `publish` job downloads that artifact into $RUNNER_TEMP and
// its root code reads it as data (tools/signer/signed.mjs). This file holds
// the reading: what an artifact may hold, what is refused and what that
// refusal does, the serial recount, the withdrawal-only run's superset check,
// and the case the split exists for: an artifact carrying
// `tools/signer/run.mjs` cannot put it where the key step loads it from.
// Real files, real git, sign.yml's own clean-checkout step run by bash; no
// network and no key.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { CATALOGUE_PATHSPEC as BUILD_PATHSPEC } from "../../tools/build-index.mjs";
import { fixtureEnv } from "../../tools/lib/git-env.mjs";
import {
  CATALOGUE_PATHSPEC, PREPARED_SCHEMA, inertLine, readPrepared, rootCatalogueGate, supersetProblem,
} from "../../tools/signer/signed.mjs";
import { writePrepared } from "../../tools/signer/prepare.mjs";

const REPO = path.resolve(import.meta.dirname, "..", "..");
const SHA = "a".repeat(40);
const dirs = [];
test.after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });
const tmp = (name) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `signer-split-${name}-`));
  dirs.push(d);
  return d;
};

const README = Buffer.from("# hello\n");
const README_SHA = "9e8b62f81ea5c66fa06ee53da032751386b37702153070c0e14dd1d316282fa7";
/** An unsigned catalogue as the generator writes it, naming one README asset. */
const catalogue = (serial = 7, more = {}) => ({
  $comment: "generated; the banner is unauthenticated",
  signatures: [],
  signed: {
    schema: "astra.registry.index/1",
    serial,
    plugins: [{ id: "hello", readme_file: { path: `assets/${README_SHA}.md`, sha256: README_SHA, size: README.length } }],
    publishers: {},
    ...more,
  },
});
const gate = (over = {}) => ({
  ok: true, failures: [], notes: ["a note"], candidate: catalogue(), serial: 7,
  assets: new Map([[`registry/v1/assets/${README_SHA}.md`, README]]), ...over,
});
/** An artifact directory as the prepare job writes it. */
function artifact(over = {}, { sourceCommit = SHA } = {}) {
  const dir = path.join(tmp("artifact"), "prepared");
  writePrepared(dir, { sourceCommit, gate: gate(over) });
  return dir;
}

test("D3's catalogue pathspec is spelt twice, in the build and in root code, and held equal", () => {
  assert.equal(CATALOGUE_PATHSPEC, BUILD_PATHSPEC);
});

test("the prepare job's artifact reads back as the catalogue it wrote, and only the named assets", () => {
  const dir = artifact();
  assert.deepEqual(fs.readdirSync(dir).sort(), ["assets", "index.json", "plan.json"]);
  const plan = JSON.parse(fs.readFileSync(path.join(dir, "plan.json"), "utf8"));
  assert.deepEqual(Object.keys(plan).sort(), ["alerts", "failures", "notes", "ok", "schema", "serial", "source_commit"]);
  assert.equal(plan.schema, PREPARED_SCHEMA);
  const read = readPrepared(dir, { sourceCommit: SHA });
  assert.equal(read.ok, true, read.failures.join("; "));
  assert.equal(read.serial, 7);
  assert.deepEqual(read.candidate, catalogue());
  assert.deepEqual([...read.assets.keys()], [`registry/v1/assets/${README_SHA}.md`]);
  assert.ok(read.assets.get(`registry/v1/assets/${README_SHA}.md`).equals(README));

  // An asset file the build made for a member the catalogue no longer names
  // (TRUST-28's withholding) is not written, so the artifact still reads.
  const extra = artifact({ assets: new Map([...gate().assets, [`registry/v1/assets/${"b".repeat(64)}.png`, Buffer.from("x")]]) });
  assert.deepEqual(fs.readdirSync(path.join(extra, "assets")), [`${README_SHA}.md`]);
  assert.equal(readPrepared(extra, { sourceCommit: SHA }).ok, true);

  // A catalogue that failed its gates is a plan that says so, and no catalogue.
  const failed = artifact({ ok: false, failures: ["the catalogue does not generate: boom"], candidate: null, assets: new Map() });
  assert.deepEqual(fs.readdirSync(failed), ["plan.json"]);
  const r = readPrepared(failed, { sourceCommit: SHA });
  assert.deepEqual([r.ok, r.failures], [false, ["the catalogue does not generate: boom"]]);
});

test("the prepare job's pages cross the artifact, inert, whether the catalogue passed or failed (TRUST-51's RESTORED)", () => {
  const page = "RESTORED dice-roller 1.0.0: main lists other bytes\n::error::x";
  const passed = readPrepared(artifact({ alerts: [page] }), { sourceCommit: SHA });
  assert.equal(passed.ok, true, passed.failures.join("; "));
  assert.deepEqual(passed.alerts, ["RESTORED dice-roller 1.0.0: main lists other bytes : :error: :x"]);
  const failed = readPrepared(artifact({ ok: false, failures: ["x"], candidate: null, assets: new Map(), alerts: [page] }), { sourceCommit: SHA });
  assert.equal(failed.ok, false);
  assert.equal(failed.alerts.length, 1);
  assert.deepEqual(readPrepared(artifact(), { sourceCommit: SHA }).alerts, []);
});

test("every way an artifact can be wrong is a refused catalogue, never a thrown error", () => {
  const refusedFor = (mutate, { sourceCommit = SHA } = {}) => {
    const dir = artifact();
    mutate(dir);
    const r = readPrepared(dir, { sourceCommit });
    assert.equal(r.ok, false, "read as a catalogue");
    assert.equal(r.candidate, null);
    assert.equal(r.assets.size, 0);
    return r.failures.join("; ");
  };
  const write = (dir, rel, text) => { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), text); };
  const plan = (dir, edit) => {
    const p = JSON.parse(fs.readFileSync(path.join(dir, "plan.json"), "utf8"));
    edit(p);
    fs.writeFileSync(path.join(dir, "plan.json"), JSON.stringify(p));
  };
  const index = (dir, edit) => {
    const doc = JSON.parse(fs.readFileSync(path.join(dir, "index.json"), "utf8"));
    edit(doc);
    fs.writeFileSync(path.join(dir, "index.json"), JSON.stringify(doc));
  };

  assert.match(readPrepared(path.join(tmp("none"), "prepared"), { sourceCommit: SHA }).failures[0], /there is none/);
  assert.match(refusedFor(() => {}, { sourceCommit: "b".repeat(40) }), /prepared at a{40}, and this run signs b{40}/);
  assert.match(refusedFor((d) => write(d, "tools/signer/run.mjs", "process.exit(0)\n")), /not the plan, the catalogue or an asset: tools\/signer\/run\.mjs/);
  assert.match(refusedFor((d) => write(d, "node_modules/x.js", "")), /node_modules\/x\.js/);
  assert.match(refusedFor((d) => write(d, "assets/x.png", "")), /assets\/x\.png/);
  assert.match(refusedFor((d) => {
    fs.rmSync(path.join(d, "assets", `${README_SHA}.md`));
    fs.symlinkSync("/etc/hostname", path.join(d, "assets", `${README_SHA}.md`));
  }), /neither a regular file nor a directory/);
  assert.match(refusedFor((d) => fs.rmSync(path.join(d, "plan.json"))), /no plan\.json/);
  assert.match(refusedFor((d) => write(d, "plan.json", "not json")), /plan\.json is not JSON/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.list = []; })), /exactly \{alerts, failures, notes, ok, schema, serial, source_commit\}/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.schema = "astra.registry.signer-prepared/2"; })), /is not astra\.registry\.signer-prepared\/1/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.serial = -1; })), /is not astra/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.notes = [5]; })), /is not astra/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.alerts = [5]; })), /is not astra/);
  assert.match(refusedFor((d) => plan(d, (p) => { delete p.alerts; })), /exactly \{alerts, failures/);
  assert.match(refusedFor((d) => write(d, "plan.json", " ".repeat(1024 * 1024 + 1))), /passes/);
  assert.match(refusedFor((d) => fs.rmSync(path.join(d, "index.json"))), /has no index\.json/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.ok = false; })), /carries a catalogue anyway/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.serial = 8; })), /states serial 7 and its plan 8/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signatures = [{ keyid: "x", sig: "y" }]; })), /carries signatures/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.extra = 1; })), /not an unsigned catalogue/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.$comment = "line one\nline two"; })), /\$comment is not one short line/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.plugins = {}; })), /`plugins` is not a list/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.plugins = []; })), /which the catalogue does not name/);
  // Every list root reads holds objects (the re-check's null listing).
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.plugins.push(null); })), /`plugins`\[1\] is not an object/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.plugins.unshift(["x"]); })), /`plugins`\[0\] is not an object/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.publishers = []; })), /`publishers` is not an object/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.publishers = { 7: null }; })), /`publishers` holds a member that is not an object/);
});

test("what the prepare job wrote is printed inert: no workflow command, no second line", () => {
  assert.equal(inertLine("::add-mask::x\n::error::y"), ": :add-mask: :x : :error: :y");
  assert.equal(inertLine("a b\u0000c"), "a b c");
  assert.ok(inertLine("x".repeat(5000)).length <= 2001);
  const dir = artifact({ ok: false, failures: ["bad\n::warning::injected"], candidate: null, assets: new Map() });
  const r = readPrepared(dir, { sourceCommit: SHA });
  assert.deepEqual(r.failures, ["bad : :warning: :injected"]);
});

test("the serial is recounted where the key is: the artifact's is refused when it is not D3's", () => {
  const head = (serial, plugins = catalogue().signed.plugins) => ({ present: true, documents: { index: { signed: { serial, plugins } } } });
  const prepared = readPrepared(artifact(), { sourceCommit: SHA });
  assert.equal(rootCatalogueGate({ prepared, serial: 7, head: { present: false } }).ok, true);
  const counted = rootCatalogueGate({ prepared, serial: 9, head: { present: false } });
  assert.deepEqual([counted.ok, counted.candidate], [false, null]);
  assert.match(counted.failures[0], /states serial 7, and D3's count at the Source-Commit is 9/);
  assert.match(rootCatalogueGate({ prepared, serial: 7, head: head(8) }).failures[0], /SERVE-36/);
  assert.equal(rootCatalogueGate({ prepared, serial: 7, head: head(7) }).ok, true);
  assert.match(rootCatalogueGate({ prepared, serial: 7, head: head(7, []) }).failures[0], /TRUST-28/);
  // A failed artifact stays failed, at root's serial.
  const failed = readPrepared(path.join(tmp("gone"), "x"), { sourceCommit: SHA });
  assert.deepEqual([rootCatalogueGate({ prepared: failed, serial: 7, head: { present: false } }).serial], [7]);
});

test("the withdrawal-only run signs a list that keeps every entry at `signed`'s head", () => {
  const entry = (id) => ({ id, kind: "digest", action: "disable", value: id.repeat(64).slice(0, 64) });
  const list = (...ids) => ({ signed: { revocations: ids.map(entry) } });
  const head = (...ids) => ({ present: true, documents: { revocations: list(...ids) } });
  assert.equal(supersetProblem(list("a", "b"), head("a")), null);
  assert.equal(supersetProblem(list("a"), head("a")), null);
  assert.equal(supersetProblem(list("a"), { present: false }), null);
  assert.match(supersetProblem(list("a"), head("a", "b")), /drops 1 entry of the list at `signed`'s head \(b\)/);
  // An entry whose content changed is a dropped entry and a new one.
  const changed = { signed: { revocations: [{ ...entry("a"), action: "block_install" }] } };
  assert.match(supersetProblem(changed, head("a")), /drops 1 entry/);
});

// ── the artifact cannot overwrite the checkout ─────────────────────────────

/** sign.yml's own step, by name, as bash would run it. */
function signStep(name) {
  const yaml = fs.readFileSync(path.join(REPO, ".github/workflows/sign.yml"), "utf8");
  const at = yaml.indexOf(`- name: ${name}`);
  assert.ok(at >= 0, `sign.yml has no step named ${JSON.stringify(name)}`);
  const run = /\n {8}run: \|\n((?: {10}.*\n|\n)+)/.exec(yaml.slice(at));
  assert.ok(run, `the step ${JSON.stringify(name)} has no block run:`);
  return run[1].split("\n").map((l) => l.slice(10)).join("\n");
}

/** A checkout: a git repository with a root file at `tools/signer/run.mjs`. */
function checkout() {
  const dir = tmp("checkout");
  const git = (...a) => execFileSync("git", ["-C", dir, "-c", "user.name=f", "-c", "user.email=f@example.invalid",
    "-c", "commit.gpgsign=false", ...a], { encoding: "utf8", env: fixtureEnv(dir) });
  git("init", "-q", "-b", "main");
  fs.mkdirSync(path.join(dir, "tools/signer"), { recursive: true });
  fs.writeFileSync(path.join(dir, "tools/signer/run.mjs"), "// the root signer\n");
  fs.writeFileSync(path.join(dir, ".gitignore"), "dist/\nnode_modules/\n");
  git("add", "-A");
  git("commit", "-q", "-m", "the run's commit");
  return { dir, git };
}

test("an artifact that carries tools/signer/run.mjs cannot overwrite the checkout, and is refused as data", () => {
  // sign.yml downloads into ${{ runner.temp }}/prepared, which GitHub keeps
  // outside $GITHUB_WORKSPACE; repo-rules holds the path, and here the two
  // directories are apart in the same way.
  const yaml = fs.readFileSync(path.join(REPO, ".github/workflows/sign.yml"), "utf8");
  assert.match(yaml, /actions\/download-artifact@[0-9a-f]{40} # v4\n {8}continue-on-error: true\n {8}with:\n {10}name: signer-prepared\n {10}path: \$\{\{ runner\.temp \}\}\/prepared\n/);
  const co = checkout();
  const runnerTemp = tmp("runner-temp");
  const before = fs.readFileSync(path.join(co.dir, "tools/signer/run.mjs"));

  // The prepare job's code, bent: its artifact holds a planted signer at the
  // path the checkout loads it from, relative and by traversal.
  const planted = path.join(tmp("upload"), "prepared");
  writePrepared(planted, { sourceCommit: SHA, gate: gate() });
  fs.mkdirSync(path.join(planted, "tools/signer"), { recursive: true });
  fs.writeFileSync(path.join(planted, "tools/signer/run.mjs"), "// planted\nprocess.exit(0);\n");
  // download-artifact extracts the archive under its `path`, as cpSync does here.
  const downloaded = path.join(runnerTemp, "prepared");
  fs.cpSync(planted, downloaded, { recursive: true });

  assert.ok(fs.readFileSync(path.join(co.dir, "tools/signer/run.mjs")).equals(before), "the checkout's signer changed");
  assert.equal(co.git("status", "--porcelain", "--ignored"), "", "the checkout holds something beside the run's commit");
  const read = readPrepared(downloaded, { sourceCommit: SHA });
  assert.equal(read.ok, false);
  assert.match(read.failures[0], /tools\/signer\/run\.mjs/);

  // And sign.yml's own clean-checkout step, run by bash in that checkout:
  // green as it is, red once anything lands beside the commit — an ignored
  // directory included, since node would load from it as readily.
  const clean = signStep("The checkout holds the run's commit and nothing else");
  const step = () => spawnSync("bash", ["-c", clean], { cwd: co.dir, encoding: "utf8", env: fixtureEnv(co.dir) });
  assert.equal(step().status, 0, step().stdout + step().stderr);
  fs.writeFileSync(path.join(co.dir, "tools/signer/run.mjs"), "// planted\n");
  assert.equal(step().status, 1);
  co.git("checkout", "--", "tools/signer/run.mjs");
  fs.mkdirSync(path.join(co.dir, "node_modules"), { recursive: true });
  fs.writeFileSync(path.join(co.dir, "node_modules/x.js"), "");
  const ignored = step();
  assert.equal(ignored.status, 1);
  assert.match(ignored.stdout, /!! node_modules\//);
});

test("sign.yml: the clean-checkout step runs after the download and before the key step, which reads --prepared from $RUNNER_TEMP", () => {
  const yaml = fs.readFileSync(path.join(REPO, ".github/workflows/sign.yml"), "utf8");
  const publish = yaml.slice(yaml.indexOf("\n  publish:\n"), yaml.indexOf("\n  pages:\n"));
  const at = (needle) => {
    const i = publish.indexOf(needle);
    assert.ok(i >= 0, `the publish job has no ${needle}`);
    return i;
  };
  const download = at("actions/download-artifact@");
  const clean = at("git status --porcelain --ignored");
  const key = at("ASTRA_INDEX_SIGNING_KEY: ${{ secrets.ASTRA_INDEX_SIGNING_KEY }}");
  assert.ok(download < clean && clean < key);
  assert.match(publish, /--prepared "\$RUNNER_TEMP\/prepared"/);
  assert.doesNotMatch(publish, /needs\.prepare\.outputs/);
  assert.match(publish, /\n {4}needs: prepare\n {4}if: \$\{\{ !cancelled\(\) \}\}\n/);
});

// ── contract 6.48.0's review: what root cannot sign is refused, never thrown ─

test("review F1: a catalogue root cannot sign is a refused catalogue: schema, numbers, a lone surrogate, depth", () => {
  const withIndex = (text) => {
    const dir = artifact();
    fs.writeFileSync(path.join(dir, "index.json"), text);
    return readPrepared(dir, { sourceCommit: SHA });
  };
  const good = JSON.stringify(catalogue());
  const cases = {
    "another schema": [good.replace('"astra.registry.index/1"', '"astra.registry.trust/1"'), /schema is not astra\.registry\.index\/1/],
    "1e400": [good.replace('"publishers":{}', '"publishers":{},"x":1e400'), /not a safe integer at \$\.signed\.x/],
    "2**60": [good.replace('"publishers":{}', `"publishers":{},"x":${2 ** 60}`), /not a safe integer/],
    "0.5": [good.replace('"publishers":{}', '"publishers":{},"x":0.5'), /not a safe integer/],
    "a lone surrogate": [good.replace('"hello"', '"hel\\ud800lo"'), /contract §0\.7/],
    "deep nesting": [good.replace('"publishers":{}', `"publishers":{},"x":${"[".repeat(100000)}${"]".repeat(100000)}`), /nests deeper than 32 levels/],
  };
  for (const [what, [text, why]] of Object.entries(cases)) {
    let r;
    assert.doesNotThrow(() => { r = withIndex(text); }, what);
    assert.deepEqual([r.ok, r.candidate], [false, null], what);
    assert.match(r.failures[0], why, what);
  }
  assert.equal(withIndex(good).ok, true, "the unbent catalogue does not read");
});

test("review F4: a carry's reasons and the commit message are one inert line each, whatever a reason quotes", async () => {
  const { carryAlert } = await import("../../tools/signer/signed.mjs");
  const { commitMessage } = await import("../../tools/signer/run.mjs");
  const evil = "listing dice\n::set-output name=status::green";
  const alert = carryAlert({ document: "index", file: "registry/v1/index.json", reasons: [evil], issued_at: null });
  assert.doesNotMatch(alert, /\n|::set-output/);
  const message = commitMessage({
    documents: {}, serials: { index: 1, revocations: 1 }, source_commit: SHA, index_source_commit: SHA,
    alerts: [`x\nIndex-Source-Commit: ${"b".repeat(40)}\n::set-output name=status::green`],
  }, "https://github.com/o/r/actions/runs/1");
  assert.doesNotMatch(message, /^Index-Source-Commit: b{40}$/m);
  assert.doesNotMatch(message, /::set-output/);
  assert.equal(message.match(/^Index-Source-Commit: /gm).length, 1);
});

test("git children never inherit the index signing key", async () => {
  const { cleanEnv } = await import("../../tools/lib/git-env.mjs");
  process.env.ASTRA_INDEX_SIGNING_KEY = "never-in-a-child";
  process.env.ASTRA_INDEX_SIGNING_KEY_NEXT_ID = "never";
  try {
    const env = cleanEnv();
    assert.equal(Object.keys(env).some((k) => k.startsWith("ASTRA_INDEX_SIGNING_KEY")), false);
  } finally {
    delete process.env.ASTRA_INDEX_SIGNING_KEY;
    delete process.env.ASTRA_INDEX_SIGNING_KEY_NEXT_ID;
  }
});
