// A version is taken once a signed catalogue has listed it, and not before
// (owner, 2026-12-17). `tools/lib/signed-versions.mjs` is the one reader of the
// `signed` branch's history and the one judge of a submitted (id, version);
// the check job and the publish job both ask it.
//
//   node --test bot/tests/signed-versions.test.mjs

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { buildIndex } from "../../tools/build-index.mjs";
import { fixtureEnv } from "../../tools/lib/git-env.mjs";
import { LIMITS, SIGNED_INDEX_PATH, readSignedHistory, signedHistoryFrom, versionStanding } from "../../tools/lib/signed-versions.mjs";
import { applyRows, heldAsServed, unsignedPaths } from "../../tools/source-systems.mjs";

const scratch = [];
process.on("exit", () => {
  for (const d of scratch) fs.rmSync(d, { recursive: true, force: true });
});

const sha = (c) => c.repeat(64);
/** A version record as `main` carries it. */
const record = (id, version, digest, extra = {}) => ({
  doc: {
    schema: "astra.registry.version/1", id, version, review: "unreviewed",
    artifacts: { noarch: { sha256: digest, size: 1, filename: `${id}-${version}-noarch.astraplugin` } },
    ...extra,
  },
});
/** A signed catalogue listing `releases` of one plugin, as `signed.plugins[].releases[]` carries them. */
const catalogue = (id, releases) => ({
  signed: {
    schema: "astra.registry.index/1",
    plugins: [{ id, releases: releases.map(([version, digest]) => ({ version, artifacts: { noarch: { sha256: digest } } })) }],
  },
});
const digests = (d) => [`noarch:${d}`];

// ── the judge ───────────────────────────────────────────────────────────────

test("a version accepted on main and never signed is replaced by a re-cut with other bytes", () => {
  const listed = [record("p", "1.0.0", sha("a")), record("p", "1.1.0", sha("b"))];
  const signed = signedHistoryFrom([catalogue("p", [["1.0.0", sha("a")]])]);
  const s = versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("c")), listed, signed });
  assert.equal(s.verdict, "replace", s.message);
});

test("the same bytes again are the publication that already happened, before signing and after", () => {
  const listed = [record("p", "1.1.0", sha("b"))];
  const before = signedHistoryFrom([catalogue("p", [])]);
  assert.equal(versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("b")), listed, signed: before }).verdict, "same");
  const after = signedHistoryFrom([catalogue("p", [["1.1.0", sha("b")]])]);
  assert.equal(versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("b")), listed, signed: after }).verdict, "same");
  // And with no readable history at all, the rule before 2026-12-17 answers the same.
  assert.equal(versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("b")), listed, signed: { ok: false, why: "x" } }).verdict, "same");
});

test("the same bytes offered under the author's named systems are the publication that already happened", () => {
  // The catalogue lists a `noarch` bundle whose record names `systems` under
  // those systems' keys, and the submission still says `noarch`.
  const listed = [record("p", "1.1.0", sha("b"), { systems: ["linux", "windows"] })];
  const file = { sha256: sha("b"), filename: "p-1.1.0-noarch.astraplugin" };
  const signed = signedHistoryFrom([{ signed: { plugins: [{ id: "p", releases: [{ version: "1.1.0", artifacts: { "linux-x64": file, "windows-x64": file } }] }] } }]);
  const again = versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("b")), listed, signed });
  assert.equal(again.verdict, "same", again.message);
  assert.equal(versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("c")), listed, signed }).verdict, "taken");
});

test("a version any signed catalogue ever listed keeps its bytes for ever", () => {
  const listed = [record("p", "1.1.0", sha("b"))];
  // Listed by an OLD catalogue only: the newest no longer carries it, and it is still taken.
  const signed = signedHistoryFrom([catalogue("p", [["1.1.0", sha("b")]]), catalogue("p", [])]);
  const s = versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("c")), listed, signed });
  assert.equal(s.verdict, "taken", s.message);
  assert.match(s.message, /can never change/);
  // Signed and gone from main: never brought back, not even with its own bytes.
  const gone = versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("b")), listed: [], signed });
  assert.equal(gone.verdict, "taken", gone.message);
});

test("a version not newer than the highest signed one is refused, listed on main or not", () => {
  const signed = signedHistoryFrom([catalogue("p", [["1.0.0", sha("a")], ["2.0.0", sha("b")]])]);
  const listed = [record("p", "1.0.0", sha("a")), record("p", "2.0.0", sha("b"))];
  assert.equal(versionStanding({ id: "p", version: "1.5.0", digests: digests(sha("c")), listed, signed }).verdict, "older");
  // A never-signed record below the highest signed one (hand-placed, say) is not replaceable either.
  const odd = [...listed, record("p", "1.9.0", sha("d"))];
  assert.equal(versionStanding({ id: "p", version: "1.9.0", digests: digests(sha("e")), listed: odd, signed }).verdict, "older");
});

test("a new version must still be newer than every version on main, signed or not", () => {
  // 0.2.29 is accepted and waiting; 0.2.28.5 is neither on main nor newer than it.
  const signed = signedHistoryFrom([catalogue("p", [["0.2.26", sha("a")]])]);
  const listed = [record("p", "0.2.26", sha("a")), record("p", "0.2.29", sha("b"))];
  const s = versionStanding({ id: "p", version: "0.2.28", digests: digests(sha("c")), listed, signed });
  assert.equal(s.verdict, "older", s.message);
  assert.match(s.message, /waiting to be published/);
  assert.equal(versionStanding({ id: "p", version: "0.2.30", digests: digests(sha("c")), listed, signed }).verdict, "new");
});

test("a record a moderator or the author acted on, or a staging entry, is never replaced", () => {
  const signed = signedHistoryFrom([catalogue("p", [])]);
  for (const extra of [{ review: "reviewed" }, { yanked: true }, { staging: true }]) {
    const listed = [record("p", "1.0.0", sha("a"), extra)];
    const s = versionStanding({ id: "p", version: "1.0.0", digests: digests(sha("b")), listed, signed });
    assert.equal(s.verdict, "taken", `${JSON.stringify(extra)}: ${s.message}`);
  }
});

test("with no readable signed history, every version on main is taken (the rule before 2026-12-17)", () => {
  const listed = [record("p", "1.1.0", sha("b"))];
  for (const signed of [null, { ok: false, why: "no `signed` branch" }]) {
    const s = versionStanding({ id: "p", version: "1.1.0", digests: digests(sha("c")), listed, signed });
    assert.equal(s.verdict, "taken", s.message);
  }
});

test("dwertyfa-prime-ai, 2026-12-16/17: 0.2.27-0.2.29 accepted while the signer stalled, then re-cut in order", () => {
  // The shape of the incident: 0.2.26 is the newest version Astra users had,
  // and three releases were accepted into main and never signed. The author
  // deleted and recreated each GitHub release, so each came back with new bytes.
  const signed = signedHistoryFrom([
    catalogue("dwertyfa-prime-ai", [["0.2.25", sha("1")]]),
    catalogue("dwertyfa-prime-ai", [["0.2.25", sha("1")], ["0.2.26", sha("2")]]),
  ]);
  const listed = [
    record("dwertyfa-prime-ai", "0.2.25", sha("1")),
    record("dwertyfa-prime-ai", "0.2.26", sha("2")),
    record("dwertyfa-prime-ai", "0.2.27", sha("7")),
    record("dwertyfa-prime-ai", "0.2.28", sha("8")),
    record("dwertyfa-prime-ai", "0.2.29", sha("9")),
  ];
  for (const [version, recut] of [["0.2.27", "a"], ["0.2.28", "b"], ["0.2.29", "c"]]) {
    const s = versionStanding({ id: "dwertyfa-prime-ai", version, digests: digests(sha(recut)), listed, signed });
    assert.equal(s.verdict, "replace", `${version}: ${s.message}`);
    listed.find((v) => v.doc.version === version).doc.artifacts.noarch.sha256 = sha(recut);
  }
  // What users had stays theirs.
  assert.equal(versionStanding({ id: "dwertyfa-prime-ai", version: "0.2.26", digests: digests(sha("d")), listed, signed }).verdict, "taken");
  assert.equal(versionStanding({ id: "dwertyfa-prime-ai", version: "0.2.25", digests: digests(sha("1")), listed, signed }).verdict, "same");
});

// ── the reader ──────────────────────────────────────────────────────────────

const git = (cwd, ...args) =>
  execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(cwd) }).trim();

/** A repository whose `signed` branch carries `catalogues`, one commit each, oldest first. */
function repoWithSigned(catalogues) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-signed-history-"));
  scratch.push(dir);
  git(dir, "init", "--quiet", "--initial-branch=main");
  git(dir, "config", "user.email", "t@example.invalid");
  git(dir, "config", "user.name", "t");
  fs.writeFileSync(path.join(dir, "README.md"), "main\n");
  git(dir, "add", "-A");
  git(dir, "commit", "--quiet", "-m", "main");
  if (catalogues.length) {
    git(dir, "checkout", "--quiet", "--orphan", "signed");
    git(dir, "rm", "--quiet", "-rf", ".");
    for (const [i, doc] of catalogues.entries()) {
      fs.mkdirSync(path.join(dir, path.dirname(SIGNED_INDEX_PATH)), { recursive: true });
      fs.writeFileSync(path.join(dir, SIGNED_INDEX_PATH), JSON.stringify(doc));
      git(dir, "add", "-A");
      git(dir, "commit", "--quiet", "-m", `signed ${i}`);
    }
    git(dir, "checkout", "--quiet", "main");
  }
  return dir;
}

test("the reader counts every catalogue the branch ever carried, not only its head", () => {
  const dir = repoWithSigned([
    catalogue("p", [["1.0.0", sha("a")]]),
    catalogue("p", [["1.0.0", sha("a")], ["1.1.0", sha("b")]]),
    // The head dropped both (a removal): they stay taken.
    catalogue("p", []),
  ]);
  const h = readSignedHistory(dir);
  assert.equal(h.ok, true, h.why);
  assert.equal(h.ref, "refs/heads/signed");
  assert.equal(h.catalogues, 3);
  assert.deepEqual([...h.versions.keys()].sort(), ["p@1.0.0", "p@1.1.0"]);
  assert.deepEqual(h.byId.get("p").sort(), ["1.0.0", "1.1.0"]);
});

test("no `signed` branch is an unreadable history, never an empty one", () => {
  const h = readSignedHistory(repoWithSigned([]));
  assert.equal(h.ok, false);
  assert.match(h.why, /no `signed` branch/);
  // Outside any repository at all, the same.
  const bare = fs.mkdtempSync(path.join(os.tmpdir(), "astra-signed-none-"));
  scratch.push(bare);
  assert.equal(readSignedHistory(bare).ok, false);
});

test("a shallow `signed` is an unreadable history: a version signed before the cut would read as never signed", () => {
  const origin = repoWithSigned([catalogue("p", [["1.0.0", sha("a")]]), catalogue("p", [])]);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-signed-shallow-"));
  scratch.push(dir);
  git(path.dirname(dir), "clone", "--quiet", "--depth", "1", "--no-single-branch", `file://${origin}`, dir);
  const h = readSignedHistory(dir);
  assert.equal(h.ok, false, "a depth-1 clone read as a whole history");
  assert.match(h.why, /shallow/);
});

// ── what a replacement inherits: nothing bound to the old bytes ────────────

test("a re-cut never inherits a decision or an approval bound to the replaced bytes", async () => {
  const { terminalForSubmission } = await import("../lib/service-decide.mjs");
  const { alreadyPublished } = await import("../decide.mjs");
  const { submissionDigest, submissionFingerprint } = await import("../lib/policy/release.mjs");
  const facts = { repo: "SpherePrime/PrimeAi", tag: "v0.2.27", id: "dwertyfa-prime-ai", version: "0.2.27", commit: "1".repeat(40) };
  const old = { ...facts, digests: digests(sha("7")) };
  const recut = { ...facts, commit: "2".repeat(40), digests: digests(sha("a")) };
  // An approval binds the whole digest (BOT-26), and the digest covers the artifact bytes.
  assert.notEqual(submissionDigest(old), submissionDigest(recut));
  assert.notEqual(submissionFingerprint(old), submissionFingerprint(recut));
  // The replaced bytes' `published` record and a moderator's M_REJECT of them answer nothing for the re-cut.
  const records = [
    { state: "published", fingerprint: submissionFingerprint(old), plugin_id: facts.id, version: facts.version, decision_id: "d1", repo: facts.repo, tag: facts.tag },
    { state: "refused", reasons: ["M_REJECT"], fingerprint: submissionFingerprint(old), plugin_id: facts.id, version: facts.version, decision_id: "d2", repo: facts.repo, tag: facts.tag },
  ];
  assert.equal(terminalForSubmission({ records, submissionId: "s2", fingerprint: submissionFingerprint(recut), repo: facts.repo, tag: facts.tag }), null);
  // BOT-74 answers `published` only for the bytes main lists.
  assert.equal(alreadyPublished({ listed: { version: facts.version, artifact_digests: old.digests, decision_id: "d1" }, digests: recut.digests }), null);
  assert.equal(alreadyPublished({ listed: { version: facts.version, artifact_digests: old.digests, decision_id: "d1" }, digests: old.digests }).reported, "published");
});

// ── review of d778d7c3, S3 and S4: bounded, and strict about shape ─────────

test("a catalogue shape the reader does not know is an unreadable history, never a skipped release (S4)", () => {
  const bad = [
    ["a release with no version", { signed: { plugins: [{ id: "p", releases: [{ artifacts: { noarch: { sha256: sha("a") } } }] }] } }],
    ["a release whose artifacts carry no sha256", { signed: { plugins: [{ id: "p", releases: [{ version: "1.0.0", artifacts: { noarch: { size: 1 } } }] }] } }],
    ["an entry with no releases list", { signed: { plugins: [{ id: "p" }] } }],
    ["an entry with no id", { signed: { plugins: [{ releases: [] }] } }],
  ];
  for (const [what, doc] of bad) {
    assert.throws(() => signedHistoryFrom([doc]), undefined, what);
    const h = readSignedHistory(repoWithSigned([catalogue("q", [["1.0.0", sha("a")]]), doc]));
    assert.equal(h.ok, false, `${what} read as a history`);
  }
  // A staging release names bytes nobody pinned, and is the one release listed with no digest.
  const staging = { signed: { plugins: [{ id: "p", releases: [{ version: "1.0.0", staging: true, artifacts: { noarch: { url: "u" } } }] }] } };
  assert.equal(signedHistoryFrom([staging]).versions.has("p@1.0.0"), true);
});

test("the read is bounded: past a ceiling it is unreadable, and chunks of any size read the same history (S3)", () => {
  const dir = repoWithSigned([
    catalogue("p", [["1.0.0", sha("a")]]),
    catalogue("p", [["1.0.0", sha("a")], ["1.1.0", sha("b")]]),
    catalogue("p", [["1.0.0", sha("a")], ["1.1.0", sha("b")], ["1.2.0", sha("c")]]),
  ]);
  const whole = readSignedHistory(dir);
  assert.equal(whole.ok, true, whole.why);
  // One catalogue per `cat-file --batch` call reads exactly what one call does.
  const chunked = readSignedHistory(dir, { limits: { ...LIMITS, chunkBytes: 1 } });
  assert.equal(chunked.ok, true, chunked.why);
  assert.deepEqual([...chunked.versions.keys()].sort(), [...whole.versions.keys()].sort());
  assert.equal(chunked.catalogues, 3);
  for (const [what, limits, why] of [
    ["too many catalogues", { maxCatalogues: 2 }, /3 catalogues/],
    ["one catalogue too big", { maxCatalogueBytes: 10 }, /bytes, past/],
    ["too many bytes together", { maxTotalBytes: 100 }, /together/],
  ]) {
    const h = readSignedHistory(dir, { limits: { ...LIMITS, ...limits } });
    assert.equal(h.ok, false, what);
    assert.match(h.why, why, what);
  }
});

test("the restore's digest spelling is the bot's: served-restore's artifactDigests equals release.mjs's", async () => {
  const bot = (await import("../lib/policy/release.mjs")).artifactDigests;
  const lib = (await import("../../tools/lib/served-restore.mjs")).artifactDigests;
  for (const doc of [
    { artifacts: { noarch: { sha256: sha("a") } } },
    { artifacts: { "windows-x64": { sha256: sha("b") }, "linux-x64": { sha256: sha("c") } } },
    { artifacts: { noarch: { url: "staging, no digest" } } },
    {},
  ]) assert.deepEqual(lib(doc), bot(doc), JSON.stringify(doc));
});

// ── what the systems back-fill asks of `signed` before it pushes (BOT-116) ──

/** A listed noarch release under real history, the head that served it, and what each question answers. */
function backfillEstate() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "astra-backfill-"));
  scratch.push(root);
  git(root, "init", "--quiet", "--initial-branch=main");
  git(root, "config", "user.email", "t@example.invalid");
  git(root, "config", "user.name", "t");
  const file = "plugins/dice-roller/versions/1.0.0.json";
  const write = (rel, doc) => {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), `${JSON.stringify(doc, null, 2)}\n`);
  };
  const commit = (message) => {
    git(root, "add", "-A");
    git(root, "commit", "--quiet", "-m", message);
    return git(root, "rev-parse", "HEAD");
  };
  const name = "dice-roller-1.0.0-noarch.astraplugin";
  const noarch = { url: `https://github.com/someone/dice-roller/releases/download/v1.0.0/${name}`, filename: name, sha256: sha("a"), size: 1234 };
  const release = (over = {}) => write(file, {
    schema: "astra.registry.version/1", id: "dice-roller", version: "1.0.0", published_at: "2026-08-10T00:00:00Z",
    release: { kind: "github_release", repo: "someone/dice-roller", tag: "v1.0.0" }, protocol: 1, capabilities: ["tools"],
    review: "unreviewed", artifacts: { noarch }, ...over,
  });
  write("plugins/dice-roller/plugin.json", {
    schema: "astra.registry.plugin/1", id: "dice-roller", name: "dice roller", summary: "A listing that exists so the catalogue is not empty.",
    license: "MIT", source: { kind: "github", repo: "someone/dice-roller" }, added_at: "2026-08-10",
  });
  fs.cpSync(path.join(import.meta.dirname, "..", "..", "policy", "limits.json"), path.join(root, "policy", "limits.json"));
  release();
  const first = commit("a listing offered on every system");
  const index = buildIndex({ root, serial: 1 });
  /** `signed`'s head as `fetchSignedHead` returns a verified one, over a commit whose trailers are `lines`. */
  const headOver = (...lines) => ({
    present: true, reason: null, verified: true, verify_problems: [], ref: "refs/astra-signer/signed", bytes: {}, documents: { index },
    sha: git(root, "commit-tree", `${first}^{tree}`, "-m", `signed\n\n${lines.join("\n")}`),
  });
  return { root, file, noarch, write, release, commit, first, headOver };
}

const refusal = async (ask) => { try { await ask(); } catch (e) { return `${e.constructor.name}: ${e.message}`; } return "none"; };
const ROWS = [{ id: "dice-roller", version: "1.0.0", systems: ["windows"] }];

test("BOT-116: a change under plugins/ that no signed catalogue carries is named, and nothing else is", async () => {
  const { root, file, write, release, commit, first, headOver } = backfillEstate();
  const head = headOver(`Source-Commit: ${first}`, `Index-Source-Commit: ${first}`);
  write("docs/x.json", {});
  assert.deepEqual(unsignedPaths({ root, sourceCommit: commit("outside plugins/"), head }), []);
  release({ review: "reviewed" });
  const marked = commit("a review mark the signer has not served");
  assert.deepEqual(unsignedPaths({ root, sourceCommit: marked, head }), [file]);
  // A run that carried the catalogue names the new commit as its Source-Commit alone.
  const carried = headOver(`Source-Commit: ${marked}`, `Index-Source-Commit: ${first}`);
  assert.deepEqual(unsignedPaths({ root, sourceCommit: marked, head: carried }), [file], "a carried catalogue read as level");
  assert.match(await refusal(() => unsignedPaths({ root, sourceCommit: first, head: headOver(`Source-Commit: ${first}`) })), /^Refused: .*names no Index-Source-Commit/);
});

test("BOT-116: neither question is answered against a `signed` that is absent or does not verify", async () => {
  const { root, first, headOver } = backfillEstate();
  const head = headOver(`Index-Source-Commit: ${first}`);
  for (const bad of [{ present: false, reason: "no branch" }, { ...head, verified: false, verify_problems: ["forged"] }]) {
    assert.match(await refusal(() => unsignedPaths({ root, sourceCommit: first, head: bad })), /^Refused: `signed` cannot be compared with/);
    assert.match(await refusal(() => heldAsServed({ root, sourceCommit: first, rows: ROWS, head: bad })), /^Refused: `signed` cannot be compared with/);
  }
});

test("BOT-116: a record the signer would not serve as written is refused before the push", async () => {
  const { root, noarch, release, commit, first, headOver } = backfillEstate();
  const head = headOver(`Index-Source-Commit: ${first}`);
  const ask = (sourceCommit) => refusal(() => heldAsServed({ root, sourceCommit, rows: ROWS, head }));
  applyRows(root, ROWS);
  assert.equal(await ask(commit("systems alone")), "none");
  const node = [{ id: "dice-roller", version: "1.0.0", starts_with: "node" }];
  applyRows(root, node);
  const named = commit("the program");
  assert.equal(await refusal(() => heldAsServed({ root, sourceCommit: named, rows: node, head })), "none");
  assert.equal(await refusal(() => heldAsServed({ root, sourceCommit: named, rows: [{ ...node[0], starts_with: "python" }], head })),
    "Refused: dice-roller 1.0.0: the signer would name node, not python");
  // The mark and the systems at once: TRUST-51 puts the served record back.
  release({ review: "reviewed" });
  applyRows(root, ROWS);
  assert.equal(await ask(commit("systems on top of an unserved mark")),
    "Refused: dice-roller 1.0.0: the signer would offer it on noarch, not on windows-x64 (TRUST-51)");
  release({ systems: ["windows"], artifacts: { noarch: { ...noarch, size: -1 } } });
  assert.match(await ask(commit("a record the validator refuses")), /^Refused: the signer would not sign this catalogue: /);
});
