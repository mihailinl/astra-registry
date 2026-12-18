// TRUST-31's question before a signing (contract 6.43.0), one answer at a time.
//
// `tools/signer/verdict-read.mjs`'s `askVerdicts` reads the public verdict read for
// the Source-Commit and GITHUB_WORKFLOW_SHA and returns `live`, `refuse` or
// `unreadable`. What each outcome does to a run — sign, sign nothing, sign
// the withdrawal list alone — is `tools/selftest/signer-run.mjs`'s, over a
// real fixture tree. This file holds the reading of the answers: every status,
// every body, and the 300 s budget, with a fake clock, a fake sleep and no
// network.

import assert from "node:assert/strict";
import test from "node:test";

import {
  VERDICT_API_BASE, VERDICT_BUDGET_MS, VERDICT_STEP_MS, askVerdicts, fetchVerdict, readVerdictAnswer, verdictHold, verdictUrl,
} from "../../tools/signer/verdict-read.mjs";
import { API_BASE } from "../../bot/lib/service.mjs";

const A = "a".repeat(40);
const B = "b".repeat(40);
const SCHEMA = "astra.plugins.trust31-verdict/1";

const headers = (h = {}) => new Headers(h);
const ok = (sha, verdict, h = {}, more = {}) => ({ status: 200, headers: headers(h), body: JSON.stringify({ schema: SCHEMA, sha, verdict, ...more }) });
const rooted = (sha, verdict, ack) => ok(sha, verdict, {}, { root_acknowledged: ack });
const status = (code, body = "", h = {}) => ({ status: code, headers: headers(h), body });

/** A service scripted per sha; a function answer is called, a list is consumed one per ask. */
function service(script) {
  const asked = [];
  const ask = async (url) => {
    const sha = new URL(url).searchParams.get("sha");
    asked.push(sha);
    const next = script[sha];
    const answer = Array.isArray(next) ? (next.length > 1 ? next.shift() : next[0]) : next;
    if (answer instanceof Error) throw answer;
    return typeof answer === "function" ? answer() : answer;
  };
  return { ask, asked };
}

function fakeTime() {
  let t = 0;
  const slept = [];
  return { clock: () => t, sleep: async (ms) => { slept.push(ms); t += ms; }, slept };
}

const run = (script, shas = [A, B]) => {
  const s = service(script);
  const time = fakeTime();
  return askVerdicts({ shas, ask: s.ask, sleep: time.sleep, clock: time.clock }).then((v) => ({ ...v, asked: s.asked, slept: time.slept }));
};

test("the URL is the read under the compiled service base, and a malformed sha is never sent", () => {
  assert.equal(verdictUrl(A), `https://api.minice.ai/plugins/v1/trust31/verdict?sha=${A}`);
  for (const bad of ["A".repeat(40), "a".repeat(39), `${"a".repeat(40)}&x=1`, "", undefined]) {
    assert.throws(() => verdictUrl(bad), /40 lowercase hex/, `sent ${JSON.stringify(bad)}`);
  }
});

test("live for both commits signs; one commit is asked once", async () => {
  const v = await run({ [A]: ok(A, "live"), [B]: ok(B, "live") });
  assert.equal(v.outcome, "live");
  assert.deepEqual(v.asked, [A, B]);
  const same = await run({ [A]: ok(A, "live") }, [A, A]);
  assert.equal(same.outcome, "live");
  assert.deepEqual(same.asked, [A]);
  assert.equal(verdictHold(v), null);
});

test("shadow for either commit refuses, and the workflow commit is asked too", async () => {
  const first = await run({ [A]: ok(A, "shadow"), [B]: ok(B, "live") });
  assert.equal(first.outcome, "refuse");
  assert.deepEqual(first.asked, [A], "asked on after a refusal");
  const second = await run({ [A]: ok(A, "live"), [B]: ok(B, "shadow") });
  assert.equal(second.outcome, "refuse");
  assert.match(second.message, /bbbbbbbbbbbb \(shadow, no root_acknowledged\)/);
  assert.throws(() => verdictHold(second), /signs nothing/);
});

test("unjudged waits its Retry-After, capped at 30 s, and signs on a later live", async () => {
  const v = await run({ [A]: [ok(A, "unjudged", { "retry-after": "5" }), ok(A, "unjudged", { "retry-after": "120" }), ok(A, "live")], [B]: ok(B, "live") });
  assert.equal(v.outcome, "live");
  assert.deepEqual(v.slept, [5000, VERDICT_STEP_MS]);
});

test("unjudged past 300 s in all signs nothing", async () => {
  const v = await run({ [A]: ok(A, "unjudged", { "retry-after": "30" }), [B]: ok(B, "live") });
  assert.equal(v.outcome, "refuse");
  assert.match(v.message, /still unjudged after 300 s/);
  assert.equal(v.slept.reduce((a, b) => a + b, 0), VERDICT_BUDGET_MS);
  assert.ok(v.slept.every((ms) => ms <= VERDICT_STEP_MS));
});

test("no answer — a transport error, a 404, a 422 invalid, a 200 of another shape — is unreadable", async () => {
  const cases = [
    ["a transport error", new Error("connect ETIMEDOUT")],
    ["a 404", status(404)],
    ["a 422 invalid, the service without the route",
      status(422, JSON.stringify({ schema: "astra.plugins.error/1", error: "invalid", message: "The request did not match what this operation accepts." }))],
    ["a 200 with a member more", { status: 200, headers: headers(), body: JSON.stringify({ schema: SCHEMA, sha: A, verdict: "live", extra: 1 }) }],
    ["a 200 with another verdict word", { status: 200, headers: headers(), body: JSON.stringify({ schema: SCHEMA, sha: A, verdict: "ok" }) }],
    ["a 200 that is not JSON", status(200, "<html>")],
    ["a 200 with a schema of another form", { status: 200, headers: headers(), body: JSON.stringify({ schema: "verdict", sha: A, verdict: "live" }) }],
  ];
  for (const [what, answer] of cases) {
    const v = await run({ [A]: answer, [B]: ok(B, "live") });
    assert.equal(v.outcome, "hold", what);
    assert.deepEqual(v.slept, [], `${what} waited`);
    assert.match(verdictHold(v), /only the withdrawal list may be signed/, what);
  }
});

test("a 5xx is retried within the budget: live after it signs, a 5xx throughout is unreadable", async () => {
  const recovered = await run({ [A]: [status(503), status(502, "", { "retry-after": "2" }), ok(A, "live")], [B]: ok(B, "live") });
  assert.equal(recovered.outcome, "live");
  assert.deepEqual(recovered.slept, [10_000, 2000]);
  const down = await run({ [A]: status(500), [B]: ok(B, "live") });
  assert.equal(down.outcome, "hold");
  assert.match(down.message, /through every retry for 300 s/);
  assert.equal(down.slept.reduce((a, b) => a + b, 0), VERDICT_BUDGET_MS);
});

test("any other 4xx, and an answer about another commit, is an error that signs nothing", async () => {
  for (const [what, answer] of [
    ["a 422 that is not invalid", status(422, JSON.stringify({ error: "sha" }))],
    ["a 422 with no body", status(422)],
    ["a 400", status(400)],
    ["a 403", status(403)],
    ["a 301", status(301)],
    ["a 200 naming another commit", ok(B, "live")],
  ]) {
    const v = await run({ [A]: answer, [B]: ok(B, "live") });
    assert.equal(v.outcome, "refuse", what);
  }
});

test("a 429 waits like a 5xx", async () => {
  const v = await run({ [A]: [status(429, "", { "retry-after": "3" }), ok(A, "live")], [B]: ok(B, "live") });
  assert.equal(v.outcome, "live");
  assert.deepEqual(v.slept, [3000]);
});

test("a refusal wins over no answer, whichever commit gives which", async () => {
  const v = await run({ [A]: status(404), [B]: ok(B, "shadow") });
  assert.equal(v.outcome, "refuse");
  assert.deepEqual(v.answers.map((a) => a.kind), ["unreadable", "shadow"]);
});

test("root_acknowledged (6.43.0 fix round): shadow with the root acknowledged is the withdrawal-only run", async () => {
  // live: signs as planned, with or without the member.
  assert.equal((await run({ [A]: rooted(A, "live", true), [B]: rooted(B, "live", false) })).outcome, "live");
  // shadow, root acknowledged on every answer: hold, naming the cause.
  const held = await run({ [A]: rooted(A, "shadow", true), [B]: rooted(B, "live", true) });
  assert.equal(held.outcome, "hold");
  assert.deepEqual(held.asked, [A, B], "a shadow with the root acknowledged has to read the other answer too");
  assert.match(held.message, /in shadow for a cause outside the trust root/);
  assert.match(verdictHold(held), /only the withdrawal list may be signed/);
  assert.equal((await run({ [A]: rooted(A, "shadow", true), [B]: rooted(B, "shadow", true) })).outcome, "hold");
  // A live answer that does not carry the root is no reason to refuse: only a shadow's root is asked.
  assert.equal((await run({ [A]: rooted(A, "shadow", true), [B]: ok(B, "live") })).outcome, "hold");
  // shadow, root not acknowledged, or a service that predates the member: signs nothing.
  for (const [what, a] of [["false", rooted(A, "shadow", false)], ["missing", ok(A, "shadow")]]) {
    const v = await run({ [A]: a, [B]: ok(B, "live") });
    assert.equal(v.outcome, "refuse", what);
    assert.throws(() => verdictHold(v), /signs nothing/);
  }
  // One shadow with the root and one without: the one without wins.
  assert.equal((await run({ [A]: rooted(A, "shadow", true), [B]: rooted(B, "shadow", false) })).outcome, "refuse");
  // A shadow with the root and no answer for the other commit: both hold.
  assert.equal((await run({ [A]: rooted(A, "shadow", true), [B]: status(404) })).outcome, "hold");
  // A member that is not a boolean is not this read's shape: no answer.
  assert.equal(readVerdictAnswer(A, { status: 200, headers: headers(), body: JSON.stringify({ schema: SCHEMA, sha: A, verdict: "shadow", root_acknowledged: "true" }) }).kind, "unreadable");
});

test("readVerdictAnswer reads a plain-object header too", () => {
  const r = readVerdictAnswer(A, { status: 200, headers: { "retry-after": "7" }, body: JSON.stringify({ schema: SCHEMA, sha: A, verdict: "unjudged" }) });
  assert.deepEqual(r, { kind: "unjudged", detail: "unjudged", waitMs: 7000, rootAcknowledged: null });
});

test("the request is one GET with no credential, following no redirect", async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    return new Response(JSON.stringify({ schema: SCHEMA, sha: A, verdict: "live" }), { status: 200 });
  };
  const answer = await fetchVerdict(verdictUrl(A), { fetchImpl });
  assert.equal(answer.status, 200);
  assert.equal(readVerdictAnswer(A, answer).kind, "live");
  assert.equal(seen.length, 1);
  const { init } = seen[0];
  assert.equal(init.method, "GET");
  assert.equal(init.redirect, "manual");
  assert.deepEqual(Object.keys(init.headers), ["accept"]);
  assert.equal(init.body, undefined);
  assert.ok(init.signal instanceof AbortSignal);
});

test("the verdict read is asked under the bot's own API base, spelt twice and held equal", () => {
  // verdict-read.mjs is root and does not import bot/lib/service.mjs (the bot's
  // client, with its OIDC module); this is what keeps the two spellings one.
  assert.equal(VERDICT_API_BASE, API_BASE);
  assert.equal(verdictUrl(A), `${API_BASE}trust31/verdict?sha=${A}`);
});
