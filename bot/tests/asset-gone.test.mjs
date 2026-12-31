// A listed release whose archive is gone (bot/lib/asset-gone.mjs,
// tools/lib/withheld.mjs): detection, the act, the catalogue after it, the
// lift, and the notice, replayed on the two listings of 2026-12-17
// (bot/tests/fixtures/asset-gone/) against a fake network.
//
//   node --test bot/tests/asset-gone.test.mjs

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  CONFIRM_AFTER_MS, MAX_NEW_EPISODES_PER_RUN, MIRROR_BASES, STATE_FILE, SUSPECT_TTL_MS,
  applyObservations, checkObservations, newBudget, noticeText, probeBack, probeGone, runProbe, versionsPhrase,
} from "../lib/asset-gone.mjs";
import { main } from "../moderation-run.mjs";
import { buildIndex } from "../../tools/build-index.mjs";
import { catalogueStringify } from "../../tools/lib/canonical.mjs";
import { fixtureEnv } from "../../tools/lib/git-env.mjs";
import { OUTPUT_FILE as REVOCATIONS_FILE, buildRevocations } from "../../tools/lib/revocations.mjs";
import { stableStringify } from "../../tools/lib/canonical.mjs";
import { loadSources } from "../../tools/lib/sources.mjs";
import { checkWithheldRecords } from "../../tools/validate.mjs";
import { withheldPath, withheldProblems } from "../../tools/lib/withheld.mjs";

const REPO = path.resolve(import.meta.dirname, "..", "..");
const FIXTURE = path.join(import.meta.dirname, "fixtures", "asset-gone");
const DW = "dwertyfa-prime-ai";
const GB = "game-buddy";
const T0 = new Date("2026-12-17T10:00:00Z");
const later = (ms) => new Date(T0.getTime() + ms);
const isoOf = (d) => `${d.toISOString().slice(0, 19)}Z`;

const tmpRoots = [];
process.on("exit", () => { for (const d of tmpRoots) fs.rmSync(d, { recursive: true, force: true }); });
const sh = (args, cwd) => execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(cwd) });

/** The fixture tree in a fresh git repository, committed, so the catalogue serial counts. */
function estate() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "asset-gone-"));
  tmpRoots.push(root);
  fs.cpSync(path.join(FIXTURE, "plugins"), path.join(root, "plugins"), { recursive: true });
  sh(["init", "-q", "-b", "main"], root);
  sh(["config", "user.email", "fixture@example.invalid"], root);
  sh(["config", "user.name", "fixture"], root);
  sh(["config", "commit.gpgsign", "false"], root);
  sh(["add", "-A"], root);
  sh(["commit", "-q", "-m", "fixture"], root);
  return root;
}
const record = (root, id, v) => JSON.parse(fs.readFileSync(path.join(root, "plugins", id, "versions", `${v}.json`), "utf8"));
const shaOf = (root, id, v) => Object.values(record(root, id, v).artifacts).map((a) => a.sha256).sort();
const latest = (root, id) => buildIndex({ root }).signed.plugins.find((p) => p.id === id);
const readJson = (root, rel) => JSON.parse(fs.readFileSync(path.join(root, ...rel.split("/")), "utf8"));
const obs = (root, id, version, verdict, at) => ({ id, version, sha256: shaOf(root, id, version), verdict, at: isoOf(at) });

/**
 * A network where everything named in `gone` answers 404, `status` overrides
 * one URL (`null` is a timeout), a mirror serves every digest with the length
 * `sizes` gives it (from the fixture's records), and a GitHub download
 * redirects, then serves `bodies[url]` — or other bytes when none is given.
 */
function network({ gone = [], status = {}, bodies = {}, sizes = {} } = {}) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const method = init.method ?? "GET";
    calls.push(`${method} ${url}`);
    if (Object.hasOwn(status, url)) {
      const st = status[url];
      if (st === null) throw new DOMException("timed out", "TimeoutError");
      if (typeof st === "object") return new Response(method === "GET" ? st.body ?? null : null, { status: st.status, headers: st.headers });
      return new Response(null, { status: st });
    }
    if (gone.some((g) => url.includes(g))) return new Response(null, { status: 404 });
    if (MIRROR_BASES.some((m) => url.startsWith(m))) {
      const sha = url.slice(url.lastIndexOf("/") + 1);
      return new Response(null, { status: 200, headers: sizes[sha] === undefined ? {} : { "content-length": String(sizes[sha]) } });
    }
    if (url.startsWith("https://github.com/")) {
      if (method === "GET" && init.redirect === "follow") {
        const body = bodies[url] ?? Buffer.from("bytes nobody listed");
        return new Response(body, { status: 200, headers: { "content-length": String(body.length) } });
      }
      return new Response(null, { status: 302, headers: { location: "https://objects.example.invalid/x" } });
    }
    return new Response(null, { status: 200 });
  };
  return { fetchImpl, calls };
}
/** Every digest the fixture pins, with its size: what a mirror holding it would declare. */
const sizesOf = (root) => Object.fromEntries(
  loadSources(root).plugins.flatMap((p) => p.versions.flatMap((v) => Object.values(v.doc.artifacts ?? {}).map((a) => [a.sha256, a.size]))),
);
/**
 * What 2026-12-17 looked like from outside: the three dwertyfa releases and
 * game-buddy's one gone on GitHub and on both mirrors. 0.2.26 was on GitHub
 * and not on the mirror; a fake cannot serve bytes that hash to a real digest,
 * so here the mirror serves it, which reads the same: present as its own bytes.
 */
const DEC17 = (root) => [
  "/releases/download/v0.2.27/", "/releases/download/v0.2.28/", "/releases/download/v0.2.29/",
  "YaniChap/game-buddy/releases/",
  ...["0.2.27", "0.2.28", "0.2.29"].flatMap((v) => shaOf(root, DW, v)),
  ...shaOf(root, GB, "0.1.2"),
];
const dec17 = (root, over = {}) => network({ gone: DEC17(root), sizes: sizesOf(root), ...over });

/** A version record whose one artifact is `bytes`, so a fake can serve the pinned bytes. */
function synthetic(root, bytes) {
  const doc = structuredClone(record(root, DW, "0.2.29"));
  doc.artifacts.noarch.sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  doc.artifacts.noarch.size = bytes.length;
  return doc;
}

// ── detection ───────────────────────────────────────────────────────────────

test("the host behind the CDN is asked only about an archive the other host cannot vouch for", async () => {
  const doc = synthetic(estate(), Buffer.from("the bytes that were listed"));
  const { sha256: sha, size } = doc.artifacts.noarch;
  const direct = `https://registry.knice.tech/registry/v1/archives/${sha}`;
  const cdn = `https://registry.minice.ai/registry/v1/archives/${sha}`;
  const held = network({ sizes: { [sha]: size } });
  assert.equal(await probeGone(doc, { fetchImpl: held.fetchImpl }), "present");
  assert.deepEqual(held.calls, [`HEAD ${direct}`], "one question is enough when the first host has it");
  // No answer from the first host: the second serves the same files, so GitHub is asked instead.
  const github = doc.artifacts.noarch.url;
  for (const answer of [null, 429, 502, 503]) {
    const busy = network({ sizes: { [sha]: size }, status: { [direct]: answer }, bodies: { [github]: Buffer.from("the bytes that were listed") } });
    assert.equal(await probeGone(doc, { fetchImpl: busy.fetchImpl }), "present", `${answer}`);
    assert.ok(!busy.calls.some((c) => c.includes(cdn)), `${answer}: ${busy.calls}`);
    const both = network({ status: { [direct]: answer, [github]: 404 } });
    assert.equal(await probeGone(doc, { fetchImpl: both.fetchImpl }), "unknown", `${answer}: a silent mirror is never read as gone`);
    assert.ok(!both.calls.some((c) => c.includes(cdn)), `${answer}: ${both.calls}`);
  }
  const absent = network({ sizes: { [sha]: size }, status: { [direct]: 404 } });
  assert.equal(await probeGone(doc, { fetchImpl: absent.fetchImpl }), "present");
  assert.deepEqual(absent.calls, [`HEAD ${direct}`, `HEAD ${cdn}`], "a first host that says it has none is asked after");
});

test("a run asks at most four questions at once", async () => {
  const root = estate();
  for (let i = 0; i < 12; i += 1) fs.cpSync(path.join(root, "plugins", GB), path.join(root, "plugins", `${GB}-${i}`), { recursive: true });
  const { fetchImpl } = network({ sizes: sizesOf(root) });
  let open = 0;
  let most = 0;
  await runProbe({ root, fetchImpl: async (...args) => {
    most = Math.max(most, ++open);
    await new Promise((done) => setTimeout(done, 1));
    try { return await fetchImpl(...args); } finally { open -= 1; }
  } });
  assert.equal(most, 4);
});

test("a release is gone only when both mirrors and the GitHub download are 404 or other bytes", async () => {
  const root = estate();
  const bytes = Buffer.from("the bytes that were listed");
  const doc = synthetic(root, bytes);
  const { url } = doc.artifacts.noarch;
  const { sha256: sha, size } = doc.artifacts.noarch;
  const [m1, m2] = MIRROR_BASES.map((b) => `${b}${sha}`);
  const allGone = { [url]: 404, [m1]: 404, [m2]: 404 };
  const run = async (over) => probeGone(doc, { fetchImpl: network({ status: { ...allGone, ...over } }).fetchImpl });

  const net = network({ status: allGone });
  assert.equal(await probeGone(doc, { fetchImpl: net.fetchImpl }), "gone");
  for (const u of [url, m1, m2]) assert.ok(net.calls.includes(`HEAD ${u}`), u);
  assert.ok(!net.calls.some((c) => c.includes("api.github.com")), "GitHub's release API is not read: its 200 keeps nothing");

  const cases = [
    [{ [url]: 302 }, "gone", "the download redirects to other bytes (S3 review of #553)"],
    [{ [m1]: { status: 200, headers: { "content-length": String(size + 1) }, body: Buffer.alloc(size + 1, 1) } }, "gone", "a mirror serves another length, and other bytes"],
    [{ [m1]: { status: 200, headers: { "content-length": String(size) } } }, "present", "the first mirror has the bytes"],
    [{ [m2]: { status: 200, headers: { "content-length": String(size) } } }, "present", "the second mirror has the bytes"],
    [{ [url]: 503 }, "unknown", "a 5xx on the download"],
    [{ [url]: null }, "unknown", "a timeout on the download"],
    [{ [url]: 429 }, "unknown", "a rate limit on the download"],
    [{ [m2]: 502 }, "unknown", "a 5xx on a mirror"],
    [{ [m2]: null }, "unknown", "a mirror that times out"],
  ];
  for (const [over, want, why] of cases) assert.equal(await run(over), want, why);
  // The download redirecting to the pinned bytes is there.
  assert.equal(await probeGone(doc, { fetchImpl: network({ status: { [m1]: 404, [m2]: 404 }, bodies: { [url]: bytes } }).fetchImpl }), "present");
  // A release whose API answers 200 but whose download and mirrors are gone is gone.
  const api = "https://api.github.com/repos/SpherePrime/PrimeAi/releases/tags/v0.2.29";
  assert.equal(await run({ [api]: 200 }), "gone");
});

test("one gone read never acts; two gone reads half an hour apart do, and the previous version becomes latest", () => {
  const root = estate();
  assert.equal(latest(root, DW).version, "0.2.29");
  const gone = (at) => ["0.2.29", "0.2.28", "0.2.27"].map((v) => obs(root, DW, v, "gone", at)).concat(obs(root, DW, "0.2.26", "present", at));

  const first = applyObservations({ root, observations: gone(T0), now: T0 });
  assert.deepEqual(first.withheld, []);
  assert.deepEqual(first.paths, [STATE_FILE], "a first sighting writes the memory and nothing under plugins/");
  assert.equal(latest(root, DW).version, "0.2.29");

  const early = applyObservations({ root, observations: gone(later(CONFIRM_AFTER_MS - 60_000)), now: later(CONFIRM_AFTER_MS - 60_000) });
  assert.deepEqual(early.withheld, [], "two reads 29 minutes apart are not enough");
  assert.equal(latest(root, DW).version, "0.2.29");

  const second = applyObservations({ root, observations: gone(later(CONFIRM_AFTER_MS)), now: later(CONFIRM_AFTER_MS) });
  assert.deepEqual(second.withheld, [{ id: DW, versions: ["0.2.27", "0.2.28", "0.2.29"], stays_on: "0.2.26" }]);
  assert.deepEqual(second.paths, [withheldPath(DW), STATE_FILE].sort());
  assert.ok(!fs.existsSync(path.join(root, STATE_FILE)), "the memory empties once every sighting is acted on");
  const entry = latest(root, DW);
  assert.equal(entry.version, "0.2.26");
  assert.deepEqual(entry.releases.map((r) => r.version), ["0.2.26", "0.2.25"]);
  assert.deepEqual(checkWithheld(root), []);
});

test("5xx, rate limits and timeouts between two gone reads neither act nor forget; a found read forgets", () => {
  const root = estate();
  const one = (verdict, at) => [obs(root, DW, "0.2.29", verdict, at)];
  applyObservations({ root, observations: one("gone", T0), now: T0 });
  for (let i = 1; i <= 6; i += 1) {
    const r = applyObservations({ root, observations: one("unknown", later(i * 10 * 60_000)), now: later(i * 10 * 60_000) });
    assert.deepEqual(r.withheld, []);
  }
  assert.equal(readJson(root, STATE_FILE).suspects[0].first_gone_at, isoOf(T0), "an unknown read keeps the first sighting");
  // A read that found it in between: the next gone read is a first sighting again.
  applyObservations({ root, observations: one("present", later(70 * 60_000)), now: later(70 * 60_000) });
  assert.ok(!fs.existsSync(path.join(root, STATE_FILE)));
  const r = applyObservations({ root, observations: one("gone", later(80 * 60_000)), now: later(80 * 60_000) });
  assert.deepEqual(r.withheld, []);
  assert.deepEqual(r.suspected, [`${DW}@0.2.29`]);
});

test("a run of gone versions waits for its oldest, so the author is told once", () => {
  const root = estate();
  // 0.2.29 seen gone first; 0.2.28 only from the next run on.
  applyObservations({ root, observations: [obs(root, DW, "0.2.29", "gone", T0), obs(root, DW, "0.2.28", "unknown", T0)], now: T0 });
  const t1 = later(10 * 60_000);
  applyObservations({ root, observations: [obs(root, DW, "0.2.29", "gone", t1), obs(root, DW, "0.2.28", "gone", t1), obs(root, DW, "0.2.27", "present", t1)], now: t1 });
  const t2 = later(CONFIRM_AFTER_MS);
  const r2 = applyObservations({ root, observations: [obs(root, DW, "0.2.29", "gone", t2), obs(root, DW, "0.2.28", "gone", t2), obs(root, DW, "0.2.27", "present", t2)], now: t2 });
  assert.deepEqual(r2.withheld, [], "0.2.29 is confirmable, and waits for 0.2.28");
  const t3 = later(CONFIRM_AFTER_MS + 10 * 60_000);
  const r3 = applyObservations({ root, observations: [obs(root, DW, "0.2.29", "gone", t3), obs(root, DW, "0.2.28", "gone", t3), obs(root, DW, "0.2.27", "present", t3)], now: t3 });
  assert.deepEqual(r3.withheld, [{ id: DW, versions: ["0.2.28", "0.2.29"], stays_on: "0.2.27" }]);
  assert.equal(readJson(root, withheldPath(DW)).episodes.length, 1);
});

// ── the notice ──────────────────────────────────────────────────────────────

test("the notice is written once per episode, in en and ru, and not on the runs after it", () => {
  const root = estate();
  confirmDec17(root);
  const doc = readJson(root, withheldPath(DW));
  assert.equal(doc.episodes.length, 1);
  const { notice } = doc.episodes[0];
  assert.equal(notice.en, "Your releases 0.2.27–0.2.29 of dwertyfa-prime-ai were deleted on GitHub, so Astra can no " +
    "longer install them. Astra users stay on version 0.2.26. Publishing a new version works as usual, and nothing " +
    "else is needed from you.");
  assert.match(notice.ru, /^Релизы 0\.2\.27–0\.2\.29 плагина dwertyfa-prime-ai удалены на GitHub/);
  assert.match(notice.ru, /остаются на версии 0\.2\.26\./);
  const bytes = fs.readFileSync(path.join(root, withheldPath(DW)), "utf8");
  // Every later run still reads the three gone, and 0.2.26 present.
  for (let i = 1; i <= 5; i += 1) {
    const at = later(CONFIRM_AFTER_MS + i * 10 * 60_000);
    const r = applyObservations({
      root, now: at,
      observations: [...["0.2.27", "0.2.28", "0.2.29"].map((v) => obs(root, DW, v, "gone", at)), obs(root, DW, "0.2.26", "present", at)],
    });
    assert.deepEqual(r.withheld, []);
    assert.deepEqual(r.paths, []);
  }
  assert.equal(fs.readFileSync(path.join(root, withheldPath(DW)), "utf8"), bytes);
});

test("the notice's wording: one release, two, a run, and none left", () => {
  assert.equal(versionsPhrase(["0.2.29"], ["0.2.28", "0.2.29"]), "0.2.29");
  assert.equal(versionsPhrase(["0.2.29", "0.2.28"], ["0.2.28", "0.2.29"]), "0.2.28 and 0.2.29");
  assert.equal(versionsPhrase(["0.2.27", "0.2.29", "0.2.28"], ["0.2.26", "0.2.27", "0.2.28", "0.2.29"]), "0.2.27–0.2.29");
  assert.equal(versionsPhrase(["0.2.25", "0.2.27", "0.2.29"], ["0.2.25", "0.2.26", "0.2.27", "0.2.28", "0.2.29"]), "0.2.25, 0.2.27, 0.2.29");
  const none = noticeText({ id: GB, versions: ["0.1.2"], staysOn: null, ordered: ["0.1.2"] });
  assert.match(none.en, /^Your release 0\.1\.2 of game-buddy was deleted on GitHub, so Astra can no longer install it\. No version/);
  assert.match(none.en, /hidden from the Astra catalogue until one can\./);
  assert.match(none.ru, /^Релиз 0\.1\.2 плагина game-buddy удалён на GitHub/);
  assert.match(none.ru, /скрыт из каталога Astra/);
  const two = noticeText({ id: DW, versions: ["0.2.28", "0.2.29"], staysOn: "0.2.27", ordered: ["0.2.27", "0.2.28", "0.2.29"] });
  assert.match(two.ru, /Релизы 0\.2\.28 и 0\.2\.29 плагина/);
});

// ── no release left ─────────────────────────────────────────────────────────

test("game-buddy, with no other release, leaves the catalogue as a listing whose every version is yanked does", () => {
  const root = estate();
  assert.ok(latest(root, GB));
  const gone = (at) => [obs(root, GB, "0.1.2", "gone", at)];
  applyObservations({ root, observations: gone(T0), now: T0 });
  const r = applyObservations({ root, observations: gone(later(CONFIRM_AFTER_MS)), now: later(CONFIRM_AFTER_MS) });
  assert.deepEqual(r.withheld, [{ id: GB, versions: ["0.1.2"], stays_on: null }]);
  assert.equal(latest(root, GB), undefined);
  assert.ok(latest(root, DW), "the other listing is untouched");
  assert.ok(fs.existsSync(path.join(root, "plugins", GB, "plugin.json")), "its records stay on main");
});

// ── the lift ────────────────────────────────────────────────────────────────

test("a withheld release back on a mirror under its digest is lifted, and the catalogue is as before", async () => {
  const root = estate();
  const before = catalogueStringify(buildIndex({ root }));
  confirmDec17(root);
  assert.equal(latest(root, DW).version, "0.2.26");
  // The mirror now has all three under their digests; GitHub still has nothing.
  const net = network({ gone: DEC17(root).filter((g) => !/^[0-9a-f]{64}$/.test(g)), sizes: sizesOf(root) });
  const { observations } = await runProbe({ root, fetchImpl: net.fetchImpl, clock: () => later(CONFIRM_AFTER_MS + 600_000) });
  const back = observations.filter((o) => o.id === DW && o.verdict === "back").map((o) => o.version);
  assert.deepEqual(back, ["0.2.27", "0.2.28", "0.2.29"]);
  const at = later(CONFIRM_AFTER_MS + 600_000);
  const r = applyObservations({ root, observations: checkObservations(observations, { root, now: at }).observations, now: at });
  assert.deepEqual(r.lifted, [{ id: DW, versions: ["0.2.27", "0.2.28", "0.2.29"] }]);
  assert.ok(!fs.existsSync(path.join(root, withheldPath(DW))), "an empty record is deleted");
  assert.equal(latest(root, DW).version, "0.2.29");
  assert.equal(
    catalogueStringify(buildIndex({ root })).replace(/"serial":\d+/, ""),
    before.replace(/"serial":\d+/, ""),
    "the catalogue is what it was before the act, but for its serial",
  );
});

test("a GitHub download is back only when it hashes to the pinned digest", async () => {
  const root = estate();
  const doc = structuredClone(record(root, DW, "0.2.29"));
  const bytes = Buffer.from("the same bytes as were listed");
  doc.artifacts.noarch.sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  doc.artifacts.noarch.size = bytes.length;
  const url = doc.artifacts.noarch.url;
  const mirrorsGone = MIRROR_BASES.map((b) => b);
  assert.equal(await probeBack(doc, { fetchImpl: network({ gone: mirrorsGone, bodies: { [url]: bytes } }).fetchImpl }), "back");
  const other = Buffer.from("other bytes, same length!!!!!");
  assert.equal(other.length, bytes.length);
  assert.equal(await probeBack(doc, { fetchImpl: network({ gone: mirrorsGone, bodies: { [url]: other } }).fetchImpl }), "gone",
    "different bytes under the old name are not the withheld release");
  assert.equal(await probeBack(doc, { fetchImpl: network({ gone: [...mirrorsGone, url] }).fetchImpl }), "gone");
  assert.equal(await probeBack(doc, { fetchImpl: network({ gone: mirrorsGone, status: { [url]: 503 } }).fetchImpl }), "unknown");
});

test("the digest decides, not the record's size: a right sha with a wrong size reads present", async () => {
  const root = estate();
  const bytes = Buffer.from("the bytes the mirror holds");
  const doc = synthetic(root, bytes);
  doc.artifacts.noarch.size = bytes.length + 5; // the record's size is wrong; its sha256 is right
  const { url, sha256: sha } = doc.artifacts.noarch;
  const [m1, m2] = MIRROR_BASES.map((b) => `${b}${sha}`);
  const fetchImpl = network({
    status: { [m1]: { status: 200, headers: { "content-length": String(bytes.length) }, body: bytes }, [m2]: 404, [url]: 404 },
  }).fetchImpl;
  assert.equal(await probeGone(doc, { fetchImpl }), "present", "the GitHub release is deleted, and the mirror copy still installs");
  assert.equal(await probeBack(doc, { fetchImpl }), "back");
});

test("the hash budget is reserved before a download: past it a read is unknown, also for reads side by side", async () => {
  const root = estate();
  const bytes = Buffer.from("a release the mirror does not have");
  const doc = synthetic(root, bytes);
  const { url, sha256: sha } = doc.artifacts.noarch;
  const mirrorsGone = { [`${MIRROR_BASES[0]}${sha}`]: 404, [`${MIRROR_BASES[1]}${sha}`]: 404 };
  const served = network({ status: mirrorsGone, bodies: { [url]: bytes } }).fetchImpl;
  assert.equal(await probeGone(doc, { fetchImpl: served, budget: newBudget(bytes.length - 1) }), "unknown");
  assert.equal(await probeGone(doc, { fetchImpl: served, budget: newBudget(bytes.length) }), "present");
  // Two reads at once with room for one: the second must not start on bytes the first reserved.
  const slow = async (u, init) => {
    await new Promise((r) => setTimeout(r, 20));
    return served(u, init);
  };
  const budget = newBudget(bytes.length + Math.floor(bytes.length / 2));
  const both = await Promise.all([probeGone(doc, { fetchImpl: slow, budget }), probeGone(doc, { fetchImpl: slow, budget })]);
  assert.deepEqual(both.sort(), ["present", "unknown"]);
  assert.equal(budget.left, Math.floor(bytes.length / 2), "what was read is spent, and nothing more");
});

test("a mirror 200 lifts only when its length is the pinned size, or its body hashes to the digest", async () => {
  const root = estate();
  const bytes = Buffer.from("the same bytes as were listed");
  const doc = synthetic(root, bytes);
  const { url, sha256: sha, size } = doc.artifacts.noarch;
  const [m1, m2] = MIRROR_BASES.map((b) => `${b}${sha}`);
  const back = (m1Answer) => probeBack(doc, { fetchImpl: network({ status: { [m1]: m1Answer, [m2]: 404, [url]: 404 } }).fetchImpl });
  assert.equal(await back({ status: 200, headers: { "content-length": String(size) } }), "back");
  assert.equal(await back({ status: 200, headers: { "content-length": String(size + 7) }, body: Buffer.alloc(size + 7, 1) }), "gone",
    "another length, and the body is other bytes");
  assert.equal(await back({ status: 200, body: bytes }), "back", "no length: the body is hashed, and it is the digest");
  assert.equal(await back({ status: 200, body: Buffer.from("other bytes, same length!!!!!") }), "gone", "no length, other bytes");
});

test("a new version from the author is the latest at once, and the act neither holds it nor writes a second notice", () => {
  const root = estate();
  confirmDec17(root);
  const next = record(root, DW, "0.2.26");
  next.version = "0.2.30";
  next.release.tag = "v0.2.30";
  next.artifacts.noarch.url = next.artifacts.noarch.url.replaceAll("0.2.26", "0.2.30");
  next.artifacts.noarch.filename = next.artifacts.noarch.filename.replace("0.2.26", "0.2.30");
  next.artifacts.noarch.sha256 = "1".repeat(64);
  fs.writeFileSync(path.join(root, "plugins", DW, "versions", "0.2.30.json"), `${JSON.stringify(next, null, 2)}\n`);
  assert.equal(latest(root, DW).version, "0.2.30");
  assert.deepEqual(latest(root, DW).releases.map((r) => r.version), ["0.2.30", "0.2.26", "0.2.25"]);
  const at = later(2 * CONFIRM_AFTER_MS);
  const r = applyObservations({
    root, now: at,
    observations: [obs(root, DW, "0.2.30", "present", at), ...["0.2.27", "0.2.28", "0.2.29"].map((v) => obs(root, DW, v, "gone", at))],
  });
  assert.deepEqual(r.paths, []);
  assert.equal(readJson(root, withheldPath(DW)).episodes.length, 1);
});

// ── bounds and checks ───────────────────────────────────────────────────────

test(`more than ${MAX_NEW_EPISODES_PER_RUN} listings confirmed in one run: the ones seen first go now, the rest next run`, () => {
  const root = estate();
  // a4 is seen first, a1 last: the order of first sightings decides, not the ids.
  const ids = ["a4", "a3", "a2", "a1"].slice(0, MAX_NEW_EPISODES_PER_RUN + 1);
  for (const id of ids) {
    fs.cpSync(path.join(root, "plugins", GB), path.join(root, "plugins", id), { recursive: true });
    const p = readJson(root, `plugins/${id}/plugin.json`);
    p.id = id;
    fs.writeFileSync(path.join(root, "plugins", id, "plugin.json"), JSON.stringify(p));
    const v = readJson(root, `plugins/${id}/versions/0.1.2.json`);
    v.id = id;
    fs.writeFileSync(path.join(root, "plugins", id, "versions", "0.1.2.json"), JSON.stringify(v));
  }
  ids.forEach((id, i) => applyObservations({ root, observations: [obs(root, id, "0.1.2", "gone", later(i * 60_000))], now: later(i * 60_000) }));
  const gone = (at) => ids.map((id) => obs(root, id, "0.1.2", "gone", at));
  const t1 = later(CONFIRM_AFTER_MS + 10 * 60_000);
  const r = applyObservations({ root, observations: gone(t1), now: t1 });
  const first = ids.slice(0, MAX_NEW_EPISODES_PER_RUN);
  const last = ids[MAX_NEW_EPISODES_PER_RUN];
  assert.deepEqual(r.withheld.map((w) => w.id).sort(), [...first].sort());
  assert.deepEqual(r.capped, [last]);
  assert.deepEqual(readJson(root, STATE_FILE).suspects.map((x) => x.id), [last], "the one left over stays remembered");
  const t2 = later(CONFIRM_AFTER_MS + 20 * 60_000);
  const r2 = applyObservations({ root, observations: gone(t2), now: t2 });
  assert.deepEqual(r2.withheld.map((w) => w.id), [last], "and is withheld by the next run");
  assert.deepEqual(r2.capped, []);
});

test("a sighting followed only by unknown reads for six hours expires, and a gone read after it starts again", () => {
  const root = estate();
  const one = (verdict, at) => [obs(root, DW, "0.2.29", verdict, at)];
  applyObservations({ root, observations: one("gone", T0), now: T0 });
  for (let h = 1; h <= 5; h += 1) applyObservations({ root, observations: one("unknown", later(h * 3600_000)), now: later(h * 3600_000) });
  assert.equal(readJson(root, STATE_FILE).suspects.length, 1, "five hours of unknowns keep it");
  const t = later(SUSPECT_TTL_MS + 60_000);
  const r = applyObservations({ root, observations: one("unknown", t), now: t });
  assert.deepEqual(r.expired, [`${DW}@0.2.29`]);
  assert.ok(!fs.existsSync(path.join(root, STATE_FILE)));
  // A gone read after the expiry is a first sighting, not the second read.
  const t2 = later(SUSPECT_TTL_MS + 120_000);
  const r2 = applyObservations({ root, observations: one("gone", t2), now: t2 });
  assert.deepEqual(r2.withheld, []);
  assert.deepEqual(r2.suspected, [`${DW}@0.2.29`]);
  // And straight from a stale sighting: a gone read past the TTL starts again too.
  const root2 = estate();
  applyObservations({ root: root2, observations: [obs(root2, DW, "0.2.29", "gone", T0)], now: T0 });
  const t3 = later(SUSPECT_TTL_MS + 60_000);
  const r3 = applyObservations({ root: root2, observations: [obs(root2, DW, "0.2.29", "gone", t3)], now: t3 });
  assert.deepEqual(r3.withheld, []);
  assert.equal(readJson(root2, STATE_FILE).suspects[0].first_gone_at, isoOf(t3));
});

test("an observation that is not this run's read of this tree is dropped", () => {
  const root = estate();
  const good = obs(root, DW, "0.2.29", "gone", T0);
  const cases = [
    [{ ...good, at: isoOf(later(-3 * 60 * 60_000)) }, "stale"],
    [{ ...good, at: isoOf(later(60 * 60_000)) }, "from the future"],
    [{ ...good, sha256: ["0".repeat(64)] }, "other digests"],
    [{ ...good, verdict: "maybe" }, "no such verdict"],
    [{ ...good, id: "nobody" }, "no such listing"],
    [{ ...good, version: "9.9.9" }, "no such version"],
    [{ ...good, url: "https://example.invalid" }, "an extra member"],
  ];
  for (const [o, why] of cases) {
    const r = checkObservations([o], { root, now: T0 });
    assert.deepEqual(r.observations, [], why);
    assert.equal(r.problems.length, 1, why);
  }
  assert.deepEqual(checkObservations([good], { root, now: T0 }).observations, [good]);
});

test("the validator refuses a withheld record that is malformed or names other bytes", () => {
  const root = estate();
  confirmDec17(root);
  assert.deepEqual(checkWithheld(root), []);
  const file = path.join(root, withheldPath(DW));
  const doc = JSON.parse(fs.readFileSync(file, "utf8"));
  doc.versions[0].sha256 = ["0".repeat(64)];
  fs.writeFileSync(file, JSON.stringify(doc));
  assert.match(checkWithheld(root).join("\n"), /pins other digests/);
  assert.match(withheldProblems({ ...doc, episodes: [] }, DW).join("\n"), /episodes/);
  assert.match(withheldProblems({ ...doc, plugin_id: "other" }, DW).join("\n"), /plugin_id/);
  fs.writeFileSync(file, "{");
  assert.throws(() => buildIndex({ root }), /withheld\.json/);
});

// ── the two jobs ────────────────────────────────────────────────────────────

test("the `assets` job reads, and the `commit` job applies with no network and lists the act with the catalogue", async () => {
  const root = estate();
  // What the commit job reads by literal path, and the two documents `main` carries.
  fs.cpSync(path.join(REPO, "schema"), path.join(root, "schema"), { recursive: true });
  fs.mkdirSync(path.join(root, "registry", "v1"), { recursive: true });
  fs.writeFileSync(path.join(root, "registry", "v1", "index.json"), catalogueStringify(buildIndex({ root })));
  fs.writeFileSync(path.join(root, ...REVOCATIONS_FILE.split("/")), stableStringify(buildRevocations({ root })));
  sh(["add", "-A"], root);
  sh(["commit", "-q", "-m", "catalogue"], root);

  const runAssets = async (fetchImpl) => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "asset-gone-out-"));
    tmpRoots.push(out);
    const logs = [];
    const code = await main(["--job", "assets", "--registry-dir", root, "--out", out], {
      fetchImpl, log: { log: (m) => logs.push(m), error: (m) => logs.push(m) },
    });
    assert.equal(code, 0);
    return { text: fs.readFileSync(path.join(out, "observations.json"), "utf8"), logs };
  };
  const commit = async (observations, now) => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "asset-gone-commit-"));
    tmpRoots.push(out);
    const offline = () => { throw new Error("the commit job reached the network"); };
    const saved = globalThis.fetch;
    globalThis.fetch = offline;
    const logs = [];
    try {
      const code = await main(["--job", "commit", "--registry-dir", root, "--out", out], {
        env: {
          ASTRA_ENTRIES: "[]", ASTRA_SUBMISSIONS: "[]", ASTRA_SHADOW: "false", GITHUB_RUN_ID: "1",
          ASTRA_ASSET_OBSERVATIONS: observations,
        },
        log: { log: (m) => logs.push(String(m)), error: (m) => logs.push(String(m)) },
        fetchImpl: offline, now, coverage: () => ({ status: "green", codes: [] }),
      });
      assert.equal(code, 0, logs.join("\n"));
      return {
        paths: fs.readFileSync(path.join(out, "paths.txt"), "utf8").split("\n").filter(Boolean),
        results: JSON.parse(fs.readFileSync(path.join(out, "results.json"), "utf8")),
        logs,
      };
    } finally {
      globalThis.fetch = saved;
    }
  };

  const net = dec17(root);
  // The job reads now, so the clock is real; the commit job is told the same now.
  const first = await runAssets(net.fetchImpl);
  const seen = JSON.parse(first.text);
  assert.deepEqual(seen.filter((o) => o.verdict === "gone").map((o) => `${o.id}@${o.version}`),
    [`${DW}@0.2.27`, `${DW}@0.2.28`, `${DW}@0.2.29`, `${GB}@0.1.2`]);
  assert.deepEqual(seen.find((o) => o.id === DW && o.version === "0.2.26").verdict, "present");
  assert.ok(!first.text.includes("https://"), "observations carry no URL");
  const t1 = new Date(Date.parse(seen[0].at));
  const c1 = await commit(first.text, t1);
  assert.deepEqual(c1.paths, [STATE_FILE]);
  sh(["add", "-A"], root);
  sh(["commit", "-q", "-m", "sightings"], root);

  // Half an hour on: the same reads, timed then.
  const t2 = new Date(t1.getTime() + CONFIRM_AFTER_MS);
  const again = JSON.stringify(seen.map((o) => ({ ...o, at: isoOf(t2) })));
  const c2 = await commit(again, t2);
  assert.deepEqual(c2.paths, [withheldPath(DW), withheldPath(GB), "registry/v1/index.json", STATE_FILE].sort());
  assert.deepEqual(c2.results.assets.withheld.map((w) => [w.id, w.stays_on]), [[DW, "0.2.26"], [GB, null]]);
  const committed = JSON.parse(fs.readFileSync(path.join(root, "registry", "v1", "index.json"), "utf8"));
  assert.equal(committed.signed.plugins.find((p) => p.id === DW).version, "0.2.26");
  assert.equal(committed.signed.plugins.find((p) => p.id === GB), undefined);

  // Under shadow nothing is applied.
  sh(["checkout", "-q", "--", "."], root);
  sh(["clean", "-qfd"], root);
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "asset-gone-shadow-"));
  tmpRoots.push(out);
  await main(["--job", "commit", "--registry-dir", root, "--out", out], {
    env: { ASTRA_ENTRIES: "[]", ASTRA_SUBMISSIONS: "[]", ASTRA_SHADOW: "true", GITHUB_RUN_ID: "1", ASTRA_ASSET_OBSERVATIONS: again },
    log: { log: () => {}, error: () => {} }, fetchImpl: () => { throw new Error("network"); }, now: t2,
    coverage: () => ({ status: "green", codes: [] }),
  });
  assert.equal(fs.readFileSync(path.join(out, "paths.txt"), "utf8"), "");
});

// ── helpers that read like the day ──────────────────────────────────────────

/** 2026-12-17 in two reads: dwertyfa 0.2.27–0.2.29 gone, 0.2.26 there. */
function confirmDec17(root) {
  const reads = (at) => [...["0.2.29", "0.2.28", "0.2.27"].map((v) => obs(root, DW, v, "gone", at)), obs(root, DW, "0.2.26", "present", at)];
  applyObservations({ root, observations: reads(T0), now: T0 });
  const r = applyObservations({ root, observations: reads(later(CONFIRM_AFTER_MS)), now: later(CONFIRM_AFTER_MS) });
  assert.equal(r.withheld.length, 1);
}

function checkWithheld(root) {
  const errors = [];
  const report = { error: (file, message) => errors.push(`${file}: ${message}`), warn: () => {}, note: () => {} };
  const { plugins } = loadSources(root);
  checkWithheldRecords(plugins, { root, report });
  return errors;
}
