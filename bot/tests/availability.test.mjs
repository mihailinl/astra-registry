// Moderators' availability marks: read by the `list` job, laid over
// `plugins/<id>/availability.json` by the `commit` job
// (bot/lib/availability.mjs; contract 7.10.0, BOT-115).
//
//   node --test bot/tests/availability.test.mjs

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import { buildIndex } from "../../tools/build-index.mjs";
import { catalogueStringify, stableStringify } from "../../tools/lib/canonical.mjs";
import { fixtureEnv } from "../../tools/lib/git-env.mjs";
import { OUTPUT_FILE as REVOCATIONS_FILE, buildRevocations } from "../../tools/lib/revocations.mjs";
import { availabilityPath, readAvailability } from "../../tools/lib/sources.mjs";
import { applyMarks, marksOf, parseMarks } from "../lib/availability.mjs";
import { INDEX_FILE, main } from "../moderation-run.mjs";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const ID = "dice-roller";
const REL = availabilityPath(ID);
const DECISION = "0b9d2c6e-6a51-4d4e-9a44-1f7f3c5d2a10";
const tmpRoots = [];
after(() => { for (const d of tmpRoots) fs.rmSync(d, { recursive: true, force: true }); });
const tmpDir = (name) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `availability-${name}-`));
  tmpRoots.push(d);
  return d;
};
const sh = (args, cwd) => execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(cwd) });

/** One listing in a git repository of its own, with the two documents `main` carries. */
function estate() {
  const root = tmpDir("root");
  fs.cpSync(path.join(REPO, "tests/fixtures/id-collision/plugins", ID), path.join(root, "plugins", ID), { recursive: true });
  fs.cpSync(path.join(REPO, "schema"), path.join(root, "schema"), { recursive: true });
  fs.mkdirSync(path.join(root, "registry", "v1"), { recursive: true });
  sh(["init", "-q", "-b", "main"], root);
  sh(["config", "user.email", "fixture@example.invalid"], root);
  sh(["config", "user.name", "fixture"], root);
  sh(["config", "commit.gpgsign", "false"], root);
  fs.writeFileSync(path.join(root, INDEX_FILE), catalogueStringify(buildIndex({ root })));
  fs.writeFileSync(path.join(root, REVOCATIONS_FILE), stableStringify(buildRevocations({ root })));
  sh(["add", "-A"], root);
  sh(["commit", "-q", "-m", "fixture"], root);
  return root;
}
const mark = (over = {}) => ({ id: ID, place: "steam", state: "closed", at: "2026-12-30T10:00:00Z", decision: DECISION, ...over });
const marksText = (root) => fs.readFileSync(path.join(root, REL), "utf8");

test("a mark writes the record in its one form, and the same mark again writes nothing", () => {
  const root = estate();
  const first = applyMarks({ root, marks: [mark()] });
  assert.deepEqual(first, { paths: [REL], set: [{ id: ID, place: "steam", state: "closed" }], problems: [] });
  assert.deepEqual(readAvailability(root, ID).doc.places, { steam: { state: "closed", at: "2026-12-30T10:00:00Z", decision: DECISION } });
  assert.deepEqual(buildIndex({ root, serial: 1 }).signed.plugins[0].availability, { steam: "closed" });
  assert.deepEqual(applyMarks({ root, marks: [mark()] }), { paths: [], set: [], problems: [] });
});

test("the later decision wins, whichever side made it, and at the same second the service's does", () => {
  const root = estate();
  applyMarks({ root, marks: [mark()] });
  assert.equal(applyMarks({ root, marks: [mark({ state: "open", at: "2026-12-30T10:00:00Z" })] }).paths.length, 1, "same second");
  assert.equal(applyMarks({ root, marks: [mark({ state: "closed", at: "2026-12-30T11:00:00Z" })] }).paths.length, 1, "later");
  const before = marksText(root);
  const older = applyMarks({ root, marks: [mark({ state: "open", at: "2026-12-30T10:59:59Z" })] });
  assert.deepEqual(older.paths, []);
  assert.match(older.problems.join(), /decided later/);
  assert.equal(marksText(root), before);
});

test("what the answer does not name stays, and a bad mark is left out without stopping the others", () => {
  const root = estate();
  const reason = { state: "closed", at: "2026-12-30T09:00:00Z", reason: "Sells outside Steam" };
  fs.writeFileSync(path.join(root, REL), stableStringify({
    schema: "astra.registry.availability/1", plugin_id: ID, places: { steam: reason, intl: reason },
  }));
  assert.deepEqual(applyMarks({ root, marks: [] }), { paths: [], set: [], problems: [] });
  const r = applyMarks({ root, marks: [
    mark({ id: "no-such-plugin" }), mark({ id: "../../etc" }), mark({ id: undefined }), null,
    mark({ place: "ru" }), mark({ place: "moon" }), mark({ place: "__proto__" }),
    mark({ state: "rule" }), mark({ at: "2026-12-30" }), mark({ decision: undefined }), mark({ decision: "a b" }),
    mark({ state: "open" }),
  ] });
  assert.equal(r.problems.length, 11, r.problems.join("\n"));
  assert.deepEqual(r.paths, [REL]);
  const { places } = readAvailability(root, ID).doc;
  assert.deepEqual(places.intl, reason, "a place the answer does not name changed");
  assert.equal(places.steam.state, "open");
});

test("a record that does not read is named and left as it is", () => {
  const root = estate();
  fs.writeFileSync(path.join(root, REL), "{");
  const r = applyMarks({ root, marks: [mark()] });
  assert.deepEqual(r.paths, []);
  assert.match(r.problems.join(), /nothing is changed for it/);
  assert.equal(marksText(root), "{");
});

test("the answer becomes a sorted list, and a hand-over that is no list changes nothing", () => {
  const cell = (state) => ({ state, at: "2026-12-30T10:00:00Z", decision: "d" });
  assert.deepEqual(marksOf({ plugins: { b: { steam: cell("open") }, a: { steam: cell("closed"), ru: cell("open") }, c: 7 } }), {
    marks: [
      { id: "a", place: "ru", ...cell("open") }, { id: "a", place: "steam", ...cell("closed") }, { id: "b", place: "steam", ...cell("open") },
    ],
    problems: ["c is not an object of places"],
  });
  assert.equal(marksOf({ plugins: [] }).problems.length, 1);
  for (const text of [undefined, "", " "]) assert.deepEqual(parseMarks(text), { list: [], problems: [] });
  for (const text of ["{", "{}", "7"]) assert.equal(parseMarks(text).problems.length, 1, text);
});

// ── the two jobs ────────────────────────────────────────────────────────────

const jwt = (payload) => [{ alg: "RS256" }, payload].map((o) => Buffer.from(JSON.stringify(o)).toString("base64url")).join(".") + ".sig";

/** `--job availability` against a service that answers with `respond`. */
async function read(respond) {
  const out = tmpDir("read");
  const logs = [];
  const calls = [];
  const code = await main(["--job", "availability", "--out", out], {
    env: {
      ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.example.invalid/?x=1", ACTIONS_ID_TOKEN_REQUEST_TOKEN: "t",
      GITHUB_ACTIONS: "true",
    },
    log: { log: (m) => logs.push(String(m)), error: (m) => logs.push(String(m)) },
    fetchImpl: async (url) => {
      calls.push(String(url));
      if (String(url).startsWith("https://token.example.invalid/")) {
        return Response.json({ value: jwt({ aud: new URL(String(url)).searchParams.get("audience"), environment: "plugins-service", exp: 4102444800 }) });
      }
      return respond();
    },
  });
  return { code, text: fs.readFileSync(path.join(out, "availability.json"), "utf8").trim(), logs: logs.join("\n"), calls };
}
const answer = (over = {}) => ({
  schema: "astra.plugins.availability/1", shadow: false, revision: 7,
  plugins: { [ID]: { steam: { state: "closed", at: "2026-12-30T10:00:00Z", decision: DECISION } } }, ...over,
});

test("the `list` job hands on a good answer and nothing else, and never fails the run", async () => {
  const good = await read(() => Response.json(answer()));
  assert.equal(good.code, 0, good.logs);
  assert.deepEqual(JSON.parse(good.text), [mark()], good.logs);
  assert.ok(good.calls.includes("https://api.minice.ai/plugins/v1/bot/availability"), good.calls.join("\n"));

  const { shadow: _, ...noShadow } = answer();
  const refusal = (error, status) => () => Response.json({ schema: "astra.plugins.error/1", error, message: "no" }, { status });
  for (const [what, respond] of [
    ["a door that is not there", () => new Response("not found", { status: 404 })],
    ["a refused token", refusal("token_refused", 401)],
    ["an unavailable service", refusal("unavailable", 503)],
    ["no network", () => { throw new Error("ECONNREFUSED"); }],
    ["a redirect", () => new Response(null, { status: 302, headers: { location: "https://example.invalid/" } })],
    ["no JSON", () => new Response("<html>", { status: 200 })],
    ["another schema", () => Response.json(answer({ schema: "astra.plugins.availability/2" }))],
    ["no `shadow`", () => Response.json(noShadow)],
    ["shadow", () => Response.json(answer({ shadow: true }))],
    ["a list too long to hand on", () => Response.json(answer({
      plugins: Object.fromEntries(Array.from({ length: 2000 }, (_x, i) => [`plugin-${i}`, answer().plugins[ID]])),
    }))],
  ]) {
    const r = await read(respond);
    assert.equal(r.code, 0, `${what} failed the run`);
    assert.equal(r.text, "[]", `${what} handed something on`);
    assert.match(r.logs, /::(warning|error)::/, `${what} was not said`);
  }
});

test("the `commit` job writes the record beside its catalogue with no network, once, and nothing under shadow", async () => {
  const root = estate();
  const commit = async (over = {}) => {
    const out = tmpDir("commit");
    const offline = () => { throw new Error("the commit job reached the network"); };
    const logs = [];
    const code = await main(["--job", "commit", "--registry-dir", root, "--out", out], {
      env: {
        ASTRA_ENTRIES: "[]", ASTRA_SUBMISSIONS: "[]", ASTRA_SHADOW: "false", GITHUB_RUN_ID: "1",
        ASTRA_AVAILABILITY: JSON.stringify([mark(), mark({ id: "no-such-plugin" })]), ...over,
      },
      log: { log: (m) => logs.push(String(m)), error: (m) => logs.push(String(m)) },
      fetchImpl: offline, now: new Date("2026-12-30T10:01:00Z"), coverage: () => ({ status: "green", codes: [] }),
    });
    assert.equal(code, 0, logs.join("\n"));
    const message = path.join(out, "commit-message.txt");
    return {
      paths: fs.readFileSync(path.join(out, "paths.txt"), "utf8").split("\n").filter(Boolean),
      message: fs.existsSync(message) ? fs.readFileSync(message, "utf8") : null, logs: logs.join("\n"),
    };
  };
  assert.deepEqual((await commit({ ASTRA_SHADOW: "true" })).paths, []);
  assert.deepEqual((await commit({ ASTRA_AVAILABILITY: "" })).paths, []);
  assert.deepEqual((await commit({ ASTRA_AVAILABILITY: "{" })).paths, []);

  const done = await commit();
  assert.deepEqual(done.paths, [REL, INDEX_FILE].sort());
  assert.match(done.message, /^registry: moderation \(1 availability mark\(s\)\)/);
  assert.ok(!done.message.includes(DECISION), "the decision's id is in the message, where PRIV-2 allows it only in a trailer");
  assert.match(done.logs, /no-such-plugin/);
  const committed = JSON.parse(fs.readFileSync(path.join(root, INDEX_FILE), "utf8"));
  assert.deepEqual(committed.signed.plugins[0].availability, { steam: "closed" });

  sh(["add", "-A"], root);
  sh(["commit", "-q", "-m", "mark"], root);
  assert.deepEqual((await commit()).paths, [], "the same mark made a second commit");
});
