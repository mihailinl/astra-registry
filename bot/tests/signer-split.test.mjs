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
import { cleanEnv, fixtureEnv } from "../../tools/lib/git-env.mjs";
import { stableStringify } from "../../tools/lib/canonical.mjs";
import { FLAT_PROJECTION_KEYS, SYSTEM_KEYS } from "../../tools/lib/platform.mjs";
import { restoreServedBytes } from "../../tools/lib/served-restore.mjs";
import { signedHistoryFrom } from "../../tools/lib/signed-versions.mjs";
import { NOARCH_FLAT_KEYS, SYSTEM_ARTIFACT_KEYS, mayServeInPlace, newestReleaseMembers, servedRecordKey } from "../../tools/lib/signed-shape.mjs";
import {
  CATALOGUE_PATHSPEC, PREPARED_SCHEMA, inertLine, readPrepared, rootCatalogueGate, rootListGate, servedRecordProblem,
  supersetProblem,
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
/** An unsigned withdrawal list as tools/lib/revocations.mjs builds it, at serial 3. */
const ENTRY = {
  action: "disable", advisory_url: "https://astra.minice.ai/plugins/_/advisories/ASTRA-2026-0002", id: "ASTRA-2026-0002",
  kind: "id_version", reason: "Sends a request every minute.", severity: "moderate", value: "hello@0.1.1",
};
const unsignedList = (serial = 3, revocations = [ENTRY]) => ({
  $comment: "generated; the banner is unauthenticated", signatures: [],
  signed: { revocations, schema: "astra.registry.revocations/1", serial },
});
const listGateOf = (over = {}) => ({ ok: true, failures: [], notes: ["a list note"], candidate: unsignedList(), serial: 3, ...over });
/** An artifact directory as the prepare job writes it. */
function artifact(over = {}, { sourceCommit = SHA, list = {}, headSha = null } = {}) {
  const dir = path.join(tmp("artifact"), "prepared");
  writePrepared(dir, { sourceCommit, gate: gate(over), list: listGateOf(list), headSha });
  return dir;
}

test("D3's catalogue pathspec is spelt twice, in the build and in root code, and held equal", () => {
  assert.equal(CATALOGUE_PATHSPEC, BUILD_PATHSPEC);
});

test("the prepare job's artifact reads back as the catalogue it wrote, and only the named assets", () => {
  const dir = artifact();
  assert.deepEqual(fs.readdirSync(dir).sort(), ["assets", "index.json", "plan.json", "revocations.json"]);
  const plan = JSON.parse(fs.readFileSync(path.join(dir, "plan.json"), "utf8"));
  assert.deepEqual(Object.keys(plan).sort(), ["catalogue", "head_sha", "list", "schema", "source_commit"]);
  assert.deepEqual(Object.keys(plan.catalogue).sort(), ["alerts", "failures", "largest", "notes", "serial", "verdict"]);
  assert.deepEqual(Object.keys(plan.list).sort(), ["failures", "largest", "notes", "serial", "verdict"]);
  assert.deepEqual([plan.catalogue.verdict, plan.list.verdict, plan.head_sha], ["pass", "pass", null]);
  assert.equal(plan.schema, PREPARED_SCHEMA);
  const read = readPrepared(dir, { sourceCommit: SHA });
  assert.equal(read.ok, true, read.failures.join("; "));
  assert.equal(read.serial, 7);
  assert.deepEqual(read.candidate, catalogue());
  assert.deepEqual([...read.assets.keys()], [`registry/v1/assets/${README_SHA}.md`]);
  assert.ok(read.assets.get(`registry/v1/assets/${README_SHA}.md`).equals(README));

  // The list reads back too, as data apart from the catalogue.
  assert.deepEqual([read.list.ok, read.list.serial], [true, 3]);
  assert.deepEqual(read.list.candidate, unsignedList());

  // Which files the catalogue names is the prepare job's check (catalogueGate
  // keeps those alone); root holds each file to its name, its sha256.
  const named = artifact({ assets: new Map([...gate().assets, [`registry/v1/assets/${"b".repeat(64)}.png`, Buffer.from("x")]]) });
  assert.match(readPrepared(named, { sourceCommit: SHA }).failures[0], /bbbb.*\.png.*not the sha256 its name is/);

  // A catalogue that failed its checks is a plan that says so, and no catalogue; the list still reads.
  const failed = artifact({ ok: false, failures: ["the catalogue does not generate: boom"], candidate: null, assets: new Map() });
  assert.deepEqual(fs.readdirSync(failed).sort(), ["plan.json", "revocations.json"]);
  const r = readPrepared(failed, { sourceCommit: SHA });
  assert.deepEqual([r.ok, r.failures, r.list.ok], [false, ["the catalogue does not generate: boom"], true]);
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
  assert.match(refusedFor((d) => write(d, "tools/signer/run.mjs", "process.exit(0)\n")), /not the plan, the catalogue, the list or an asset: tools\/signer\/run\.mjs/);
  assert.match(refusedFor((d) => write(d, "node_modules/x.js", "")), /node_modules\/x\.js/);
  assert.match(refusedFor((d) => write(d, "assets/x.png", "")), /assets\/x\.png/);
  assert.match(refusedFor((d) => {
    fs.rmSync(path.join(d, "assets", `${README_SHA}.md`));
    fs.symlinkSync("/etc/hostname", path.join(d, "assets", `${README_SHA}.md`));
  }), /neither a regular file nor a directory/);
  assert.match(refusedFor((d) => fs.rmSync(path.join(d, "plan.json"))), /no plan\.json/);
  assert.match(refusedFor((d) => write(d, "plan.json", "not json")), /plan\.json is not JSON/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.ok = true; })), /exactly \{catalogue, head_sha, list, schema, source_commit\}/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.schema = "astra.registry.signer-prepared/1"; })), /is not astra\.registry\.signer-prepared\/2/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.catalogue.serial = -1; })), /is not astra/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.catalogue.notes = [5]; })), /is not astra/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.catalogue.alerts = [5]; })), /is not astra/);
  assert.match(refusedFor((d) => plan(d, (p) => { delete p.catalogue.alerts; })), /the catalogue exactly \{alerts, failures/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.list.alerts = []; })), /the list exactly \{failures, largest/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.head_sha = "HEAD"; })), /is not astra/);
  // The checks' verdict: missing, or anything but "pass", signs nothing.
  assert.match(refusedFor((d) => plan(d, (p) => { delete p.catalogue.verdict; })), /the catalogue exactly \{alerts, failures, largest, notes, serial, verdict\}/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.catalogue.verdict = "passed"; })), /check verdict for the catalogue is "passed", not "pass"/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.catalogue.verdict = null; })), /check verdict for the catalogue is null, not "pass"/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.catalogue.verdict = true; })), /check verdict for the catalogue is true, not "pass"/);
  assert.match(refusedFor((d) => write(d, "plan.json", " ".repeat(1024 * 1024 + 1))), /passes/);
  assert.match(refusedFor((d) => fs.rmSync(path.join(d, "index.json"))), /has no index\.json/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.catalogue.verdict = "fail"; })), /carries a catalogue anyway/);
  assert.match(refusedFor((d) => plan(d, (p) => { p.catalogue.serial = 8; })), /states serial 7 and its plan 8/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signatures = [{ keyid: "x", sig: "y" }]; })), /carries signatures/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.extra = 1; })), /not an unsigned catalogue/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.$comment = "line one\nline two"; })), /\$comment is not one short line/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.plugins = {}; })), /`plugins` is not a list/);
  assert.match(refusedFor((d) => write(d, `assets/${README_SHA}.md`, "# not hello\n")), /not the sha256 its name is/);
  // Every list root reads holds objects (the re-check's null listing).
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.plugins.push(null); })), /`plugins`\[1\] is not an object/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.plugins.unshift(["x"]); })), /`plugins`\[0\] is not an object/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.publishers = []; })), /`publishers` is not an object/);
  assert.match(refusedFor((d) => index(d, (doc) => { doc.signed.publishers = { 7: null }; })), /`publishers` holds a member that is not an object/);
});

test("the withdrawal list is data from the prepare job: its verdict, its shape and its serial are root's to refuse, apart from the catalogue", () => {
  const listOf = (mutate, { list = {} } = {}) => {
    const dir = artifact({}, { list });
    if (mutate) mutate(dir);
    const r = readPrepared(dir, { sourceCommit: SHA });
    assert.equal(r.ok, true, `the catalogue was refused with the list: ${r.failures.join("; ")}`);
    return r.list;
  };
  const edit = (dir, file, fn) => {
    const doc = JSON.parse(fs.readFileSync(path.join(dir, file), "utf8"));
    fn(doc);
    fs.writeFileSync(path.join(dir, file), JSON.stringify(doc));
  };
  const refused = (r) => { assert.deepEqual([r.ok, r.candidate], [false, null]); return r.failures.join("; "); };
  assert.equal(listOf().ok, true);
  // A list that failed its checks in the prepare job is no list, and says why.
  assert.match(refused(listOf(null, { list: { ok: false, failures: ["the withdrawal list does not generate: boom"], candidate: null } })), /does not generate: boom/);
  assert.equal(fs.existsSync(path.join(artifact({}, { list: { ok: false, candidate: null } }), "revocations.json")), false);
  // The verdict: anything but "pass" refuses the list.
  assert.match(refused(listOf((d) => edit(d, "plan.json", (p) => { p.list.verdict = "ok"; }))), /check verdict for the withdrawal list is "ok", not "pass"/);
  assert.match(refused(listOf((d) => edit(d, "plan.json", (p) => { p.list.verdict = "fail"; }))), /carries a list anyway/);
  assert.match(refused(listOf((d) => fs.rmSync(path.join(d, "revocations.json")))), /has no revocations\.json/);
  assert.match(refused(listOf((d) => edit(d, "plan.json", (p) => { p.list.serial = 4; }))), /states serial 3 and its plan 4/);
  // Its shape, with root code alone (tools/lib/signed-shape.mjs).
  const shaped = (fn, why) => assert.match(refused(listOf((d) => edit(d, "revocations.json", fn))), why);
  shaped((l) => { l.signed.schema = "astra.registry.index/1"; }, /schema is "astra\.registry\.index\/1"/);
  shaped((l) => { l.signatures = [{ key_id: "x", sig: "y" }]; }, /carries signatures/);
  shaped((l) => { l.signed.issued_at = "2026-01-01T00:00:00Z"; }, /not \{schema, serial, revocations\}/);
  shaped((l) => { l.signed.revocations = {}; }, /`revocations` is not a list/);
  shaped((l) => { l.signed.revocations[0].kind = "url"; }, /revocations\[0\] has the kind "url"/);
  shaped((l) => { l.signed.revocations[0].value = "hello@one"; }, /revocations\[0\] has the value "hello@one", which is not "<id>@<semver>"/);
  shaped((l) => { l.signed.revocations[0].value = "Hello@0.1.1"; }, /which is not "<id>@<semver>"/);
  shaped((l) => { Object.assign(l.signed.revocations[0], { kind: "digest", value: "ABC" }); }, /which is not a sha256/);
  shaped((l) => { l.signed.revocations[0].id = "ADV-1"; }, /advisory id "ADV-1"/);
  shaped((l) => { l.signed.revocations[0].action = "delete"; }, /action "delete"/);
  shaped((l) => { l.signed.revocations[0].severity = "urgent"; }, /severity "urgent"/);
  shaped((l) => { delete l.signed.revocations[0].reason; }, /has no string reason/);
  shaped((l) => { l.signed.revocations[0].reason = "a\u202eb"; }, /reason that contains a zero-width or bidirectional-control character/);
  shaped((l) => { l.signed.revocations[0].advisory_url = "https://example.com/x"; }, /not MOD-13's page/);
  shaped((l) => { l.signed.revocations[0].extra = 1; }, /carries "extra"/);
  shaped((l) => { l.signed.revocations[0].versions = { fixed: "1.0.0" }; }, /takes no versions window/);
  shaped((l) => { Object.assign(l.signed.revocations[0], { kind: "version_range", value: "hello", versions: { introduced: "1.0" } }); }, /versions\.introduced "1\.0", which is not semver/);
  shaped((l) => { Object.assign(l.signed.revocations[0], { kind: "version_range", value: "hello", versions: { introduced: "1.0.0", fixed: "1.0.0" } }); }, /covers nothing/);
  // A well-formed version window passes.
  assert.equal(listOf((d) => edit(d, "revocations.json", (l) => {
    Object.assign(l.signed.revocations[0], { kind: "version_range", value: "hello", versions: { introduced: "1.0.0", fixed: "1.2.0-rc.1" } });
  })).ok, true);

  // Root's gate is exercised over real git in the next test: it builds the
  // list itself, and takes from the prepare job only its verdict.
});

/** A git tree holding the advisory ENTRY was built from, and what else a test writes. */
function advisoryTree(extra = {}) {
  const co = checkout();
  const advisory = {
    id: ENTRY.id, published: "2026-12-01", severity: ENTRY.severity, action: ENTRY.action, reason: `  ${ENTRY.reason}  `,
    advisory_url: ENTRY.advisory_url, entries: [{ kind: ENTRY.kind, value: ENTRY.value }],
  };
  fs.mkdirSync(path.join(co.dir, "tools/revocations"), { recursive: true });
  fs.writeFileSync(path.join(co.dir, `tools/revocations/${ENTRY.id}.json`), JSON.stringify(advisory));
  fs.writeFileSync(path.join(co.dir, "tools/revocations/README.md"), "not an advisory\n");
  for (const [rel, text] of Object.entries(extra)) fs.writeFileSync(path.join(co.dir, rel), text);
  co.git("add", "-A");
  co.git("commit", "-q", "-m", "an advisory");
  return { ...co, sha: co.git("rev-parse", "HEAD").trim() };
}

test("the list's content is root's own build from tools/revocations/* at the Source-Commit; the prepare job's list is only its verdict", () => {
  const t = advisoryTree();
  const read = readPrepared(artifact(), { sourceCommit: SHA }).list;
  const gate = (prepared, over = {}) => rootListGate({ root: t.dir, sourceCommit: t.sha, prepared, serial: 3, head: { present: false }, ...over });
  const ok = gate(read);
  assert.equal(ok.ok, true, ok.failures.join("; "));
  // The banner and the trimmed reason are buildRevocations' bytes.
  assert.equal(ok.bytes, stableStringify({ ...unsignedList(), $comment: ok.candidate.$comment }));
  assert.match(ok.candidate.$comment, /^GENERATED FILE/);

  // A prepare job that ADDS an entry (a publisher disabled with no advisory file) or DROPS one changes nothing root signs.
  const added = { ...read, candidate: unsignedList(3, [ENTRY, { ...ENTRY, kind: "publisher_key", value: "someone-else" }]) };
  const dropped = { ...read, candidate: unsignedList(3, []) };
  for (const [what, prepared] of [["added", added], ["dropped", dropped]]) {
    const r = gate(prepared);
    assert.equal(r.bytes, ok.bytes, `an entry the prepare job ${what} reached the signed bytes`);
    assert.ok(r.notes.some((n) => n.includes("is not root's build")), `the difference is not noted when the prepare job ${what} an entry`);
  }
  // The verdict gates: a list the prepare job's checks failed, or none at all, is no new list.
  assert.match(gate({ ...read, ok: false, failures: ["MOD-41: the reason carries a link"], candidate: null }).failures[0], /MOD-41/);
  assert.match(gate(undefined).failures[0], /handed over no withdrawal list/);
  // SERVE-36's floor, against root's own count.
  assert.match(gate(read, { head: { present: true, verified: true, documents: { revocations: { signed: { serial: 4 } } } } }).failures[0], /SERVE-36/);
  assert.equal(gate(read, { serial: 5 }).candidate.signed.serial, 5, "root's build is not at root's serial");

  // An entry disappears only with its file; a file root cannot read is a refused list, never a guess.
  const gone = advisoryTree();
  gone.git("rm", "-q", `tools/revocations/${ENTRY.id}.json`);
  gone.git("commit", "-q", "-m", "taken back");
  const back = rootListGate({ root: gone.dir, sourceCommit: gone.git("rev-parse", "HEAD").trim(), prepared: read, serial: 4, head: { present: false } });
  assert.deepEqual(back.candidate.signed.revocations, []);
  const broken = advisoryTree({ "tools/revocations/ASTRA-2026-0003.json": "{ not json" });
  assert.match(rootListGate({ root: broken.dir, sourceCommit: broken.sha, prepared: read, serial: 3, head: { present: false } }).failures[0], /cannot build the withdrawal list/);
  const badKind = advisoryTree({ "tools/revocations/ASTRA-2026-0003.json": JSON.stringify({ id: "ASTRA-2026-0003", severity: "low", action: "warn", reason: "A fixture reason.", entries: [{ kind: "url", value: "x" }] }) });
  assert.match(rootListGate({ root: badKind.dir, sourceCommit: badKind.sha, prepared: read, serial: 3, head: { present: false } }).failures[0], /has the kind "url"/);
});

test("root holds the catalogue's asset files to exactly the members it names, and refuses the catalogue alone", async () => {
  const { createHash } = await import("node:crypto");
  const prepared = readPrepared(artifact(), { sourceCommit: SHA });
  assert.equal(rootCatalogueGate({ prepared, serial: 7, head: { present: false } }).ok, true);
  const refused = (over) => {
    const r = rootCatalogueGate({ prepared: { ...prepared, ...over }, serial: 7, head: { present: false } });
    assert.deepEqual([r.ok, r.candidate], [false, null]);
    return r.failures[0];
  };
  // A file nobody names, well named by its own sha256.
  const stray = Buffer.from("stray");
  const strayRel = `registry/v1/assets/${createHash("sha256").update(stray).digest("hex")}.md`;
  assert.match(refused({ assets: new Map([...prepared.assets, [strayRel, stray]]) }), /does not name/);
  // A named file missing.
  assert.match(refused({ assets: new Map() }), /handed over no such file/);
  // A member whose size is not its file's length.
  const resized = catalogue();
  resized.signed.plugins[0].readme_file.size += 1;
  assert.match(refused({ candidate: resized }), /is 8 bytes, and its member says 9/);
  // A member that is not the grammar.
  const bent = catalogue();
  bent.signed.plugins[0].readme_file.sha256 = "c".repeat(64);
  assert.match(refused({ candidate: bent }), /not \{path: assets\/<sha256>/);
  // The member's kind: a README is .md, an icon a raster with its media type, each within its Table 5-A cap.
  const hex = (b) => createHash("sha256").update(b).digest("hex");
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const pngRel = `registry/v1/assets/${hex(png)}.png`;
  const withIcon = (icon) => { const c = catalogue(); c.signed.plugins[0].icon = { path: `assets/${hex(png)}.png`, sha256: hex(png), size: png.length, ...icon }; return c; };
  const iconAssets = new Map([...prepared.assets, [pngRel, png]]);
  assert.equal(rootCatalogueGate({ prepared: { ...prepared, candidate: withIcon({ media_type: "image/png" }), assets: iconAssets }, serial: 7, head: { present: false } }).ok, true);
  assert.match(refused({ candidate: withIcon({ media_type: "image/webp" }), assets: iconAssets }), /states "image\/webp" for a \.png file/);
  const mdAsIcon = catalogue();
  mdAsIcon.signed.plugins[0].icon = { ...mdAsIcon.signed.plugins[0].readme_file, media_type: "text/markdown" };
  assert.match(refused({ candidate: mdAsIcon }), /names a \.md file, and a icon is png\/webp\/jpg/);
  const pngAsReadme = catalogue();
  pngAsReadme.signed.plugins[0].readme_file = { path: `assets/${hex(png)}.png`, sha256: hex(png), size: png.length };
  assert.match(refused({ candidate: pngAsReadme, assets: new Map([[pngRel, png]]) }), /names a \.png file, and a readme_file is md/);
  const bigReadme = catalogue();
  bigReadme.signed.plugins[0].readme_file.size = 16_385;
  assert.match(refused({ candidate: bigReadme }), /16385 bytes, over the 16384/);
  const bigIcon = withIcon({ media_type: "image/png", size: 131_073 });
  assert.match(refused({ candidate: bigIcon, assets: iconAssets }), /131073 bytes, over the 131072/);
  const twice = catalogue();
  twice.signed.plugins.push({ id: "again", readme_file: { ...twice.signed.plugins[0].readme_file, size: 3 } });
  assert.match(refused({ candidate: twice }), /named with two sizes/);
});

test("root's list build and tools/lib/revocations.mjs's are byte-identical over the advisory fixtures", async () => {
  // Root signs rootListAt's bytes; the prepare job checks buildRevocations'.
  // They must be one function of tools/revocations/*, or root would sign a
  // list the checks never saw (and every regeneration on main would differ).
  const { buildRevocations } = await import("../../tools/lib/revocations.mjs");
  const { rootListAt } = await import("../../tools/signer/signed.mjs");
  const sha = (c) => c.repeat(64);
  const advisories = {
    "ASTRA-2026-0003": { severity: "critical", action: "block_install", reason: "  Steals the session token on start.  ",
      advisory_url: "https://astra.minice.ai/plugins/_/advisories/ASTRA-2026-0003",
      entries: [{ kind: "id", value: "token-thief" }, { kind: "digest", value: sha("a") }, { kind: "binary", value: sha("b") }] },
    "ASTRA-2026-0004": { severity: "low", action: "warn", reason: "Version two crashes the host on exit.",
      entries: [{ kind: "version_range", value: "crashy", versions: { introduced: "2.0.0", fixed: "2.1.0-rc.1" } },
        { kind: "id_version", value: "crashy-extra@2.0.3" }] },
    "ASTRA-2026-0005": { severity: "high", action: "disable", reason: "The publisher's key was lost to a third party.",
      entries: [{ kind: "publisher_key", value: "lost-key-1" }, { kind: "identity", value: "github:someone/repo" }, { kind: "id", value: "a-plugin" }] },
  };
  const co = checkout();
  fs.mkdirSync(path.join(co.dir, "tools/revocations"), { recursive: true });
  fs.writeFileSync(path.join(co.dir, "tools/revocations/README.md"), "the advisories\n");
  for (const [id, a] of Object.entries(advisories)) {
    fs.writeFileSync(path.join(co.dir, `tools/revocations/${id}.json`), JSON.stringify({ id, published: "2026-12-01", ...a }, null, 2));
  }
  co.git("add", "-A");
  co.git("commit", "-q", "-m", "three advisories");
  const head = co.git("rev-parse", "HEAD").trim();
  const ours = stableStringify(rootListAt({ root: co.dir, sha: head, serial: 9 }));
  assert.equal(ours, stableStringify(buildRevocations({ root: co.dir, serial: 9 })), "root's build differs from buildRevocations over the fixtures");
  assert.equal(JSON.parse(ours).signed.revocations.length, 8);
  // And over this repository's own advisories.
  const here = execFileSync("git", ["-C", REPO, "rev-parse", "HEAD"], { encoding: "utf8", env: cleanEnv() }).trim();
  assert.equal(stableStringify(rootListAt({ root: REPO, sha: here, serial: 3 })), stableStringify(buildRevocations({ root: REPO, serial: 3 })));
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
  const head = (serial, plugins = catalogue().signed.plugins) => ({ present: true, verified: true, documents: { index: { signed: { serial, plugins } } } });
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

test("#555's review: an artifact judged against another `signed` head than root's own is refused whole", () => {
  const HEAD = "c".repeat(40);
  const judged = artifact({}, { headSha: HEAD });
  assert.equal(JSON.parse(fs.readFileSync(path.join(judged, "plan.json"), "utf8")).head_sha, HEAD);
  const same = readPrepared(judged, { sourceCommit: SHA, headSha: HEAD });
  assert.deepEqual([same.ok, same.list.ok], [true, true], same.failures.join("; "));
  for (const [dir, headSha] of [[judged, "d".repeat(40)], [judged, null], [artifact(), HEAD]]) {
    const r = readPrepared(dir, { sourceCommit: SHA, headSha });
    assert.deepEqual([r.ok, r.list.ok, r.candidate, r.assets.size], [false, false, null, 0]);
    assert.match(r.failures[0], /judged against `signed`@(c{40}|none), and this job reads `signed`@(d{40}|none|c{40})/);
  }
});

test("#555's review: the prepare job's only page is TRUST-51's RESTORED; any other line refuses the whole artifact", () => {
  for (const page of ["Index-Source-Commit: " + "b".repeat(40), "RESTORED", "RESTORED ", " RESTORED x", "CARRY registry/v1/index.json", "restored x"]) {
    for (const over of [{}, { ok: false, failures: ["x"], candidate: null, assets: new Map() }]) {
      const r = readPrepared(artifact({ ...over, alerts: ["RESTORED fine 1.0.0", page] }), { sourceCommit: SHA });
      assert.deepEqual([r.ok, r.list.ok, r.alerts], [false, false, []], JSON.stringify(page));
      assert.match(r.failures[0], /the one page the prepare job may hand over is TRUST-51's `RESTORED …`/);
    }
  }
  assert.deepEqual(readPrepared(artifact({ alerts: ["RESTORED x 1.0.0: y"] }), { sourceCommit: SHA }).alerts, ["RESTORED x 1.0.0: y"]);
});

test("TRUST-51 is asked again where the key is: a served version with another record, or download members its newest record does not derive, refuses the catalogue; a review mark does not", () => {
  const rel = (sha256, more = {}) => ({
    version: "1.0.0", published_at: "2026-09-19T00:00:00Z", capabilities: ["tools"], permissions: ["storage"],
    release: { repo: "o/hello", tag: "v1.0.0" }, artifacts: { "linux-x64": { sha256, size: 1, url: "https://example.invalid/a" } }, ...more,
  });
  const withReleases = (releases, over = {}) => {
    const doc = catalogue();
    doc.signed.plugins[0] = { ...doc.signed.plugins[0], ...newestReleaseMembers(releases[0]), releases, ...over };
    return doc;
  };
  const head = (releases, verified = true) => ({ present: true, verified, documents: { index: { signed: { serial: 6, plugins: withReleases(releases).signed.plugins } } } });
  const prepared = (releases, over) => readPrepared(artifact({ candidate: withReleases(releases, over) }), { sourceCommit: SHA });
  const gate = (releases, headReleases, { over, verified } = {}) =>
    rootCatalogueGate({ prepared: prepared(releases, over), serial: 7, head: head(headReleases, verified) });
  const A = "a".repeat(64);
  const B = "b".repeat(64);
  assert.equal(gate([rel(A)], [rel(A)]).ok, true, gate([rel(A)], [rel(A)]).failures.join("; "));
  const raced = gate([rel(B)], [rel(A)]);
  assert.deepEqual([raced.ok, raced.candidate], [false, null]);
  assert.match(raced.failures[0], /lists 1 version\(s\) `signed`'s head serves with another release record \(hello@1\.0\.0\).*TRUST-51/);
  // The same digests with anything else of the record changed is another record (the review of #552).
  for (const more of [{ permissions: ["storage", "network"] }, { low_tools: true }, { staging: true },
    { artifacts: { "linux-x64": { sha256: A, size: 1, url: "https://evil.invalid/a" } } }, { protocol: 2 }]) {
    assert.equal(gate([rel(A, more)], [rel(A)]).ok, false, JSON.stringify(more));
  }
  // Same record, a moderator's mark moved: signed.
  assert.equal(gate([rel(A, { review: "reviewed" })], [rel(A, { review: "unreviewed" })]).ok, true);
  // The record kept and the flat download moved beside it.
  const flat = gate([rel(A)], [rel(A)], { over: { download_url: "https://evil.invalid/x", platform_downloads: { "linux-x64": "https://evil.invalid/x" } } });
  assert.match(flat.failures[0], /download members are not what a served newest release derives \(hello: its `download_url`/);
  assert.equal(gate([rel(A)], [rel(A)], { over: { capabilities: ["tools", "ui"] } }).ok, false);
  // A version the head does not list, and a head that does not verify, decide nothing here: the
  // prepare job's history refuses past an unverified head, and a refusal here would carry its bytes.
  assert.equal(gate([{ ...rel(B), version: "1.0.1" }], [rel(A)]).ok, true);
  const unverified = gate([rel(B)], [rel(A)], { verified: false });
  assert.equal(unverified.ok, true, unverified.failures.join("; "));
  assert.equal(rootCatalogueGate({ prepared: prepared([rel(B)]), serial: 7, head: { present: false } }).ok, true);
});

test("one predicate: root's TRUST-51 and the prepare job's restore answer alike, and the restore holds the head's record first", () => {
  const rel = (sha256, more = {}) => ({ version: "1.0.0", published_at: "2026-09-19T00:00:00Z", artifacts: { "linux-x64": { sha256, size: 1, url: "https://example.invalid/a" } }, ...more });
  const entry = (releases) => ({ id: "hello", ...newestReleaseMembers(releases[0]), releases });
  const A = "a".repeat(64);
  const headDoc = { signed: { plugins: [entry([rel(A)])] } };
  for (const r of [rel(A), rel(A, { review: "reviewed" }), rel(A, { permissions: ["network"] }), rel("b".repeat(64))]) {
    const restored = restoreServedBytes({ candidate: { signed: { plugins: [entry([r])] } }, headDoc, history: { ok: false, why: "test" } });
    assert.equal(restored.restored.length === 0, mayServeInPlace(r, rel(A)), JSON.stringify(r));
    // Whatever the restore hands on, root accepts.
    assert.equal(servedRecordProblem(restored.candidate, { present: true, verified: true, documents: { index: headDoc } }), null, JSON.stringify(r));
  }
  // The head lists it: its record decides, even where an older signed record in the history matches main's.
  const older = rel(A, { permissions: ["network"] });
  const history = { ok: true, records: new Map([["hello@1.0.0", new Set([servedRecordKey(older), servedRecordKey(rel(A))])]]) };
  const r = restoreServedBytes({ candidate: { signed: { plugins: [entry([older])] } }, headDoc, history });
  assert.deepEqual(r.restored, ["hello@1.0.0"]);
  // No head (it did not verify): nothing is put back, and the history refuses another record.
  const unverified = restoreServedBytes({ candidate: { signed: { plugins: [entry([rel(A, { low_tools: true })])] } }, headDoc: null, history });
  assert.deepEqual([unverified.restored, unverified.failures.length], [[], 1]);
  assert.match(unverified.failures[0], /signed with another release record.*`signed`'s head does not verify, so nothing is put back/);
  assert.equal(restoreServedBytes({ candidate: { signed: { plugins: [entry([rel(A)])] } }, headDoc: null, history }).failures.length, 0);
});

test("root's flat keys for a noarch artifact are tools/lib/platform.mjs's, held equal", () => {
  assert.deepEqual([...NOARCH_FLAT_KEYS], [...FLAT_PROJECTION_KEYS]);
  assert.deepEqual([...SYSTEM_ARTIFACT_KEYS], Object.values(SYSTEM_KEYS).sort());
});

// The one narrowing TRUST-51 takes in place: a noarch file whose record came to
// name `systems`. Asked of all three readers at once, the predicate, the
// prepare job's restore (against the head, and against the history alone) and
// root's re-check, so none can answer differently.
const NARROW = (() => {
  const file = { sha256: "a".repeat(64), size: 1, url: "https://example.invalid/hello-1.0.0-noarch.astraplugin", filename: "hello-1.0.0-noarch.astraplugin" };
  const rel = (keys, more = {}, of = file) => ({
    version: "1.0.0", published_at: "2026-09-19T00:00:00Z", capabilities: ["tools"], low_tools: [], permissions: {}, review: "unreviewed",
    release: { repo: "o/hello", tag: "v1.0.0" }, artifacts: Object.fromEntries(keys.map((k) => [k, of])), ...more,
  });
  const entry = (r) => ({ id: "hello", ...newestReleaseMembers(r), releases: [r] });
  const doc = (r) => ({ signed: { plugins: [entry(r)] } });
  const answers = (candidate, served) => {
    const byHead = restoreServedBytes({ candidate: doc(candidate), headDoc: doc(served), history: { ok: false, why: "test" } });
    const history = signedHistoryFrom([doc(served)]);
    return {
      predicate: mayServeInPlace(candidate, served),
      restore: byHead.restored.length === 0 && byHead.alerts.length === 0 && byHead.candidate.signed.plugins[0].releases[0] === candidate,
      history: restoreServedBytes({ candidate: doc(candidate), headDoc: null, history }).failures.length === 0,
      root: servedRecordProblem(doc(candidate), { present: true, verified: true, documents: { index: doc(served) } }) === null,
    };
  };
  return { file, rel, answers };
})();
const ALL_TAKE = { predicate: true, restore: true, history: true, root: true };
const ALL_REFUSE = { predicate: false, restore: false, history: false, root: false };

test("TRUST-51: the same file offered on fewer systems stands in place of the served record", () => {
  const { rel, answers } = NARROW;
  for (const [now, then] of [
    [["windows-x64"], ["noarch"]], [["linux-x64", "windows-x64"], ["noarch"]], [["macos-arm64"], ["noarch"]],
    [["windows-x64"], ["linux-x64", "windows-x64"]], [["macos-arm64"], ["linux-x64", "macos-arm64"]],
  ]) assert.deepEqual(answers(rel(now), rel(then)), ALL_TAKE, `${then} -> ${now}`);
});

test("TRUST-51: a system added, or put in another's place, is refused in place", () => {
  const { rel, answers } = NARROW;
  for (const [now, then] of [
    [["noarch"], ["windows-x64"]], [["noarch"], ["linux-x64", "windows-x64"]], [["linux-x64", "windows-x64"], ["windows-x64"]],
    [["linux-x64"], ["windows-x64"]], [["linux-x64", "macos-arm64"], ["linux-x64", "windows-x64"]],
  ]) assert.deepEqual(answers(rel(now), rel(then)), ALL_REFUSE, `${then} -> ${now}`);
});

test("TRUST-51: fewer systems with any other file is refused", () => {
  const { file, rel, answers } = NARROW;
  for (const over of [{ sha256: "b".repeat(64) }, { size: 2 }, { url: "https://evil.invalid/hello-1.0.0-noarch.astraplugin" }, { filename: "bye-1.0.0-noarch.astraplugin" }]) {
    assert.deepEqual(answers(rel(["windows-x64"], {}, { ...file, ...over }), rel(["noarch"])), ALL_REFUSE, JSON.stringify(over));
  }
  // Two files under two systems is not one file narrowed, whichever of them was served.
  const two = rel(["linux-x64", "windows-x64"]);
  two.artifacts["linux-x64"] = { ...file, sha256: "b".repeat(64) };
  assert.deepEqual(answers(two, rel(["noarch"])), ALL_REFUSE);
  // A bundle built for one system, its sibling dropped: a file is gone, and nothing was narrowed.
  const native = { ...file, url: "https://example.invalid/hello-1.0.0-windows-x64.astraplugin", filename: "hello-1.0.0-windows-x64.astraplugin" };
  const pair = rel(["windows-x64"], {}, native);
  assert.deepEqual(answers(pair, { ...pair, artifacts: { ...pair.artifacts, "linux-x64": native } }), ALL_REFUSE);
});

test("TRUST-51: a narrowing carries no other change with it", () => {
  const { rel, answers } = NARROW;
  for (const more of [{ permissions: { network: {} } }, { capabilities: ["tools", "client"] }, { low_tools: ["roll"] }, { protocol: 2 }, { min_astra_version: "9.9.9" }]) {
    assert.deepEqual(answers(rel(["windows-x64"], more), rel(["noarch"])), ALL_REFUSE, JSON.stringify(more));
  }
  // A review mark moves in place alone and not beside a narrowing. The history
  // holds no mark, so it cannot tell; the head's record can, and it is asked first.
  assert.deepEqual(answers(rel(["windows-x64"], { review: "reviewed" }), rel(["noarch"])), { ...ALL_REFUSE, history: true });
  assert.deepEqual(answers(rel(["windows-x64"], { review: "reviewed" }), rel(["windows-x64"])), ALL_TAKE);
});

test("the withdrawal-only run signs a list that keeps every entry at `signed`'s head", () => {
  const entry = (id) => ({ id, kind: "digest", action: "disable", value: id.repeat(64).slice(0, 64) });
  const list = (...ids) => ({ signed: { revocations: ids.map(entry) } });
  const head = (...ids) => ({ present: true, verified: true, documents: { revocations: list(...ids) } });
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

test("root's list shape accepts what tools/lib/revocations.mjs builds from this tree, and the two modules share one vocabulary", async () => {
  // A shape stricter than the builder would carry every list this registry
  // makes; one looser would let the prepare job hand root what no client reads.
  const { buildRevocations, KINDS, ACTIONS, SEVERITIES, SOURCE_DIR, SERIAL_PATHSPEC } = await import("../../tools/lib/revocations.mjs");
  const shape = await import("../../tools/lib/signed-shape.mjs");
  assert.equal(shape.revocationsShapeProblem(buildRevocations({ root: REPO, serial: 1 })), null);
  const committed = JSON.parse(fs.readFileSync(path.join(REPO, "registry/v1/revocations.json"), "utf8"));
  assert.equal(shape.revocationsShapeProblem(committed), null);
  assert.deepEqual([KINDS, ACTIONS, SEVERITIES], [shape.KINDS, shape.ACTIONS, shape.SEVERITIES]);
  // The serial counts the whole advisory directory (revocations.mjs, SERIAL_PATHSPEC's note).
  assert.equal(SERIAL_PATHSPEC, SOURCE_DIR);
  const { SEMVER_PATTERN } = await import("../../tools/lib/semver.mjs");
  assert.equal(SEMVER_PATTERN, shape.SEMVER_PATTERN);
});
