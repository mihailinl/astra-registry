#!/usr/bin/env node
// The alarm channel and the dead-man heartbeat, against a local stub.
//
// Two halves, and the second is the one that matters. The first asks that a
// working channel works: the message goes to the alarm chat — once, when that
// chat is the one group the owner and KNICE share (2026-09-23) — and to a
// separate copy chat only when one is set, and `delivered_at` comes back as
// the API's own time. The second asks what
// happens when it does not — a missing secret, a 500, `ok: false`, a 2xx with
// no time in it, a receiver that never answers — and every one of those has to
// end in a non-zero exit with no `delivered_at`, because the failure this
// whole area exists to prevent is an alarm that could not be sent looking
// exactly like nothing having gone wrong.
//
// No network: an http server on 127.0.0.1 stands in for api.telegram.org, and
// the receiver is a recording `fetch`. The heartbeat's stub is a function
// rather than a socket on purpose — what has to be true of it is WHICH URL it
// called, and a loopback server would have forced the https guard off to be
// testable at all.

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { spawnSync } from "node:child_process";

import {
  OPTIONAL_SECRETS,
  REQUIRED_SECRETS,
  TELEGRAM_API,
  copyChat,
  credentialProblems,
  ownerChat,
  ownerChatRefusal,
  routeOf,
  alertDecision,
  rfc3339,
  runAlert,
  signState,
  stepOutputs,
} from "../alert.mjs";
import { postHeartbeat } from "../heartbeat.mjs";
import {
  CREDENTIAL_FLOOR,
  HEALTHY,
  SERVICE_NAME_FLOOR,
  credentials,
  fingerprint,
  reach,
  serviceNames,
  verdictOf,
} from "../../tools/reach-assertion.mjs";
import { renderVerdict, verdictProblems, runUrl, CODE_PATTERN, VERDICT_SCHEMA } from "../lib/alert-verdict.mjs";
import {
  CHECKS,
  GITHUB_SCHEDULED_PARTIES,
  GITHUB_SCHEDULE_FLOOR_MINUTES,
  MIN_BOUND_MINUTES,
  PARTIES,
  alertsEnvironmentSecrets,
  CHECK_NAME_PATTERN,
  OWNER_CODE_PATTERN,
  boundMinutes,
  findCheck,
  ownerCodes,
  optionalAlertsSecrets,
  secretName,
  tableProblems,
} from "../lib/alert-checks.mjs";

const REPO = path.resolve(import.meta.dirname, "..", "..");

let failures = 0;
async function test(name, fn) {
  try {
    await fn();
    console.log(`  ok    ${name}`);
  } catch (e) {
    failures++;
    console.error(`  FAIL  ${name}\n        ${String(e.message).split("\n").join("\n        ")}`);
  }
}

const quiet = { log: () => {}, error: () => {} };

const TOKEN = "1234567:AAHtesttokenNOBODYSHOULDEVERSEEthis";
/** A channel with a SEPARATE copy chat: the arrangement before 2026-09-23, still supported. */
const ENV = {
  ASTRA_ALERT_TELEGRAM_TOKEN: TOKEN,
  ASTRA_ALERT_CHAT_ID: "-1001",
  ASTRA_ALERT_COPY_CHAT_ID: "-1002",
};

/** The owner's decision of 2026-09-23: one group, him and KNICE, and no copy chat at all. */
const ONE_GROUP = {
  ASTRA_ALERT_TELEGRAM_TOKEN: TOKEN,
  ASTRA_ALERT_CHAT_ID: "-1001",
};

const VERDICT = {
  schema: VERDICT_SCHEMA,
  check: "served-set",
  status: "red",
  codes: ["SERVE_85_DRIFT"],
  ids: ["astra-chess"],
  hexes: ["0123456789abcdef0123456789abcdef01234567"],
  run: "https://github.com/minice/astra-registry/actions/runs/42",
};

/**
 * A stand-in for api.telegram.org. `plan` decides what each call answers, so a
 * test can make the owner's chat work and KNICE's fail.
 */
function stubApi(plan = () => ({ status: 200, body: { ok: true, result: { date: 1789_000_000 } } })) {
  const calls = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const call = { url: req.url, body: JSON.parse(raw || "{}") };
      calls.push(call);
      const answer = plan(call, calls.length);
      res.writeHead(answer.status, { "Content-Type": "application/json" });
      res.end(answer.raw ?? JSON.stringify(answer.body));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        base: `http://127.0.0.1:${server.address().port}`,
        calls,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

console.log("\nthe verdict grammar — what may reach a person's phone\n");

await test("an unknown member is refused, because an unrendered member is one nobody sees", () => {
  const problems = verdictProblems({ ...VERDICT, detail: "the ingest run said something about a stranger" });
  assert.equal(problems.length, 1);
  assert.match(problems[0], /"detail" is not one this channel renders/);
});

await test("a code that is a sentence is not a code", () => {
  const problems = verdictProblems({ ...VERDICT, codes: ["the served list drifted from signed"] });
  assert.match(problems.join("\n"), /is not a fixed code/);
});

await test("§0.7's three hex lengths are carried and a fourth is not", () => {
  for (const n of [16, 40, 64]) {
    assert.deepEqual(verdictProblems({ ...VERDICT, hexes: ["a".repeat(n)] }), [],
      `${n} hex is a fingerprint, a commit or a digest and all three reach alerts`);
  }
  assert.match(verdictProblems({ ...VERDICT, hexes: ["a".repeat(41)] }).join(""), /41 hex characters/);
  assert.match(verdictProblems({ ...VERDICT, hexes: ["A".repeat(40)] }).join(""), /not lowercase hex/);
});

await test("a run URL that is not a github.com Actions run is refused", () => {
  for (const run of [
    "https://evil.example/minice/astra-registry/actions/runs/42",
    "https://github.com.attacker.net/a/b/actions/runs/42",
    "https://github.com/a/b/settings",
  ]) {
    assert.match(verdictProblems({ ...VERDICT, run }).join(""), /is not a github\.com Actions run URL/, run);
  }
});

await test("a plugin id is the one this repository already decides", () => {
  // Not a second copy of the pattern: `tools/lib/ids.mjs` says what an id is
  // here as everywhere else, so an id the registry refuses cannot be smuggled
  // into a message by way of the alarm path.
  assert.match(verdictProblems({ ...VERDICT, ids: ["../../etc"] }).join(""), /is not a plugin id/);
  assert.match(verdictProblems({ ...VERDICT, ids: ["Astra-Chess"] }).join(""), /is not a plugin id/);
});

await test("the rendered message holds the verdict's values and nothing else", () => {
  const text = renderVerdict(VERDICT);
  assert.equal(text, [
    "ASTRA REGISTRY ALARM",
    "check: served-set",
    "status: red",
    "codes: SERVE_85_DRIFT",
    "ids: astra-chess",
    "hex: 0123456789abcdef0123456789abcdef01234567",
    "run: https://github.com/minice/astra-registry/actions/runs/42",
  ].join("\n"));
});

await test("a forged GITHUB_SERVER_URL does not become a link in the message", () => {
  assert.equal(runUrl({
    GITHUB_SERVER_URL: "https://evil.example",
    GITHUB_REPOSITORY: "minice/astra-registry",
    GITHUB_RUN_ID: "42",
  }), null);
  assert.equal(runUrl({
    GITHUB_SERVER_URL: "https://github.com",
    GITHUB_REPOSITORY: "minice/astra-registry",
    GITHUB_RUN_ID: "42",
  }), "https://github.com/minice/astra-registry/actions/runs/42");
});

console.log("\nbot/alert.mjs — the channel, and every way it can fail to be one\n");

await test("one group and no copy chat: the alarm is sent once, to the alarm chat, and delivered_at stands", async () => {
  // The owner's decision of 2026-09-23. Until then the copy chat was a
  // required secret, so this environment — the one he is about to create —
  // was refused as half-configured and sent nothing at all.
  const api = await stubApi();
  try {
    assert.deepEqual(credentialProblems(ONE_GROUP), [],
      "an environment with the token and the alarm chat and no copy chat is the owner's chosen channel, not a broken one");
    const out = await runAlert({ verdict: VERDICT, env: ONE_GROUP, apiBase: api.base, log: quiet });
    assert.equal(out.code, 0, out.problems.join("; "));
    assert.equal(out.alerted, true);
    assert.equal(out.delivered_at, rfc3339(1789_000_000));
    assert.deepEqual(api.calls.map((c) => c.body.chat_id), ["-1001"], "one group is one message");
    assert.equal(out.copy_delivered, null, "no copy was asked for, so none failed");
  } finally {
    await api.close();
  }
});

await test("a copy chat that IS the alarm chat is sent once, not twice", async () => {
  // Two identical messages in one chat are not a copy; they are the noise a
  // reader learns to scroll past. Compared trimmed: a pasted id with a stray
  // space is the same chat. A blank copy chat is an absent one.
  for (const copy of ["-1001", " -1001 ", "-1001\n", "   ", ""]) {
    const api = await stubApi();
    try {
      const env = { ...ONE_GROUP, ASTRA_ALERT_COPY_CHAT_ID: copy };
      assert.equal(copyChat(env), null, `copy chat ${JSON.stringify(copy)} is not a second chat`);
      const out = await runAlert({ verdict: VERDICT, env, apiBase: api.base, log: quiet });
      assert.equal(out.code, 0, `copy chat ${JSON.stringify(copy)}: ${out.problems.join("; ")}`);
      assert.deepEqual(api.calls.map((c) => c.body.chat_id), ["-1001"],
        `copy chat ${JSON.stringify(copy)} paged the alarm chat ${api.calls.length} times`);
      assert.equal(out.copy_delivered, null);
    } finally {
      await api.close();
    }
  }
});

await test("a separate copy chat: the alarm reaches the alarm chat, then the copy chat", async () => {
  const api = await stubApi();
  try {
    const out = await runAlert({ verdict: VERDICT, env: ENV, apiBase: api.base, log: quiet });
    assert.equal(out.code, 0);
    assert.equal(out.delivered_at, rfc3339(1789_000_000));
    assert.equal(out.copy_delivered, true);
    assert.deepEqual(api.calls.map((c) => c.body.chat_id), ["-1001", "-1002"]);
    assert.equal(api.calls[0].body.text, api.calls[1].body.text, "the copy is the same page, not a summary of it");
    // No parse_mode: the API applies no markup, so no value can escape out of
    // an entity it was never put inside.
    assert.equal(api.calls[0].body.parse_mode, undefined);
  } finally {
    await api.close();
  }
});

await test("delivered_at is the API's time and never this machine's clock", async () => {
  const api = await stubApi(() => ({ status: 200, body: { ok: true, result: { date: 1700000000 } } }));
  try {
    const out = await runAlert({ verdict: VERDICT, env: ENV, apiBase: api.base, log: quiet });
    assert.equal(out.delivered_at, "2023-11-14T22:13:20Z");
    assert.match(out.delivered_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/, "§0.7: whole seconds, Z");
  } finally {
    await api.close();
  }
});

await test("a 2xx with no result.date yields no delivered_at at all", async () => {
  const api = await stubApi(() => ({ status: 200, body: { ok: true, result: { message_id: 7 } } }));
  try {
    const out = await runAlert({ verdict: VERDICT, env: ENV, apiBase: api.base, log: quiet });
    assert.equal(out.code, 1, "the API said nothing about when, and this run reported a delivery anyway");
    assert.equal(out.delivered_at, null, "TRUST-32 would otherwise gate publication on a time nobody reported");
  } finally {
    await api.close();
  }
});

await test("a non-2xx exits non-zero", async () => {
  // A body that would otherwise read as a success, so the ONLY thing that can
  // refuse this is the status check. An earlier version of this test sent a
  // 502 with an empty body and passed with the status check deleted, because
  // `ok: false` caught it instead.
  const api = await stubApi(() => ({ status: 502, body: { ok: true, result: { date: 1789_000_000 } } }));
  try {
    const out = await runAlert({ verdict: VERDICT, env: ENV, apiBase: api.base, log: quiet });
    assert.equal(out.code, 1, "the Bot API refused the message and the run went green over it");
    assert.equal(out.delivered_at, null);
    assert.match(out.problems.join(""), /HTTP 502/);
  } finally {
    await api.close();
  }
});

await test("`ok: false` exits non-zero, whatever the status line said", async () => {
  const api = await stubApi(() => ({ status: 200, body: { ok: false, description: "chat not found" } }));
  try {
    const out = await runAlert({ verdict: VERDICT, env: ENV, apiBase: api.base, log: quiet });
    assert.equal(out.code, 1, "Telegram answers 200 with `ok: false` for a chat that does not exist");
    assert.match(out.problems.join(""), /ok: false \(chat not found\)/);
  } finally {
    await api.close();
  }
});

await test("no failure message carries the bot token", async () => {
  const api = await stubApi(() => ({ status: 401, body: {} }));
  try {
    const out = await runAlert({ verdict: VERDICT, env: ENV, apiBase: api.base, log: quiet });
    const said = out.problems.join("\n");
    assert.ok(!said.includes(TOKEN), "the token is in the URL, so no message may quote the URL");
  } finally {
    await api.close();
  }
});

await test("a failed copy to a separate copy chat never withholds delivered_at", async () => {
  const api = await stubApi((call, n) =>
    n === 1
      ? { status: 200, body: { ok: true, result: { date: 1789_000_000 } } }
      : { status: 500, body: {} });
  try {
    const out = await runAlert({ verdict: VERDICT, env: ENV, apiBase: api.base, log: quiet });
    assert.equal(out.code, 0, "the owner was paged; a failed copy must not hold a publication");
    assert.equal(out.delivered_at, rfc3339(1789_000_000));
    assert.equal(out.copy_delivered, false);
  } finally {
    await api.close();
  }
});

await test("the channel requires the bot token and the alarm chat, and nothing else", () => {
  // The owner's decision of 2026-09-23 in one line: the copy chat is not
  // here. The loop below walks this list, so it is only as good as the list.
  assert.deepEqual(REQUIRED_SECRETS.map(([name]) => name), ["ASTRA_ALERT_TELEGRAM_TOKEN", "ASTRA_ALERT_CHAT_ID"],
    "the channel's required secrets changed");
  assert.deepEqual(OPTIONAL_SECRETS.map(([name]) => name), ["ASTRA_ALERT_COPY_CHAT_ID", "ASTRA_ALERT_OWNER_CHAT_ID"],
    "the channel's optional secrets changed");
});

for (const [name] of REQUIRED_SECRETS) {
  await test(`a missing ${name} sends nothing and exits non-zero`, async () => {
    const api = await stubApi();
    try {
      const env = { ...ENV };
      delete env[name];
      const out = await runAlert({ verdict: VERDICT, env, apiBase: api.base, log: quiet });
      assert.equal(out.code, 1,
        `a job with no ${name} exited 0: the alert path went quiet on a missing credential instead of red, ` +
        `which is the state where an estate with no alarm channel looks like an estate with nothing to report`);
      assert.equal(api.calls.length, 0, "nothing may be sent on a channel that is missing a credential");
      assert.match(out.problems.join(""), new RegExp(name));
      assert.match(out.problems.join(""), /environment `alerts`/);
    } finally {
      await api.close();
    }
  });
}

await test("a blank secret is a missing secret", () => {
  assert.equal(credentialProblems({ ...ENV, ASTRA_ALERT_CHAT_ID: "   " }).length, 1,
    "an unset GitHub secret interpolates to the empty string, so `is it defined` is not the question");
  assert.equal(credentialProblems(ENV).length, 0, "the required secrets and a copy chat must not read as a problem");
  assert.equal(credentialProblems(ONE_GROUP).length, 0, "the required secrets alone must not read as a problem");
});

await test("--if-red checks a green verdict and sends nothing", async () => {
  const api = await stubApi();
  try {
    const green = { ...VERDICT, status: "green" };
    const out = await runAlert({ verdict: green, ifRed: true, env: ENV, apiBase: api.base, log: quiet });
    assert.equal(out.code, 0);
    assert.equal(out.alerted, false);
    assert.equal(api.calls.length, 0);
    assert.equal(out.copy_delivered, null, "nothing was sent, so no copy failed; `false` means a copy that was tried");
    // …and a green verdict that would not render is still red in CI, on the
    // run that had nothing to say rather than on the night it mattered.
    const bad = await runAlert({
      verdict: { ...green, codes: ["not a code"] }, ifRed: true, env: ENV, apiBase: api.base, log: quiet,
    });
    assert.equal(bad.code, 1);
  } finally {
    await api.close();
  }
});

await test("--ack with no acknowledgement URL sends no alarm at all", async () => {
  const api = await stubApi();
  try {
    const out = await runAlert({ verdict: VERDICT, ack: true, env: ENV, apiBase: api.base, log: quiet });
    assert.equal(out.code, 1, "the weekly alarm went out with no way to acknowledge it");
    assert.equal(api.calls.length, 0, "an alarm BOT-86 can never see acknowledged escalates for no reason");
    assert.match(out.problems.join(""), /ASTRA_DEADMAN_URL_ALARM_ACK/);
  } finally {
    await api.close();
  }
});

await test("the acknowledgement link comes from the secret, never from the verdict", async () => {
  const api = await stubApi();
  try {
    const env = { ...ENV, ASTRA_DEADMAN_URL_ALARM_ACK: "https://receiver.example/ping/ack-uuid" };
    const out = await runAlert({ verdict: VERDICT, ack: true, env, apiBase: api.base, log: quiet });
    assert.equal(out.code, 0);
    assert.match(api.calls[0].body.text, /\nacknowledge: https:\/\/receiver\.example\/ping\/ack-uuid$/);
  } finally {
    await api.close();
  }
});

await test("api.telegram.org is the only host this script names", () => {
  assert.equal(TELEGRAM_API, "https://api.telegram.org");
  const src = fs.readFileSync(path.join(REPO, "bot", "alert.mjs"), "utf8");
  const hosts = new Set([...src.matchAll(/https?:\/\/[^\s"'`)]+/g)].map((m) => m[0]));
  assert.deepEqual([...hosts], ["https://api.telegram.org"],
    "a second host in this file is a second place the alarm channel's credential could be sent");
});

await test("the entry point itself exits non-zero with no credentials", () => {
  // The exported function is what every other test above drives. This asks the
  // same of the thing a workflow actually runs, because `process.exit(await
  // main(...))` is one line nothing else covers and an alert step that exits 0
  // on a missing secret is the whole failure.
  const out = spawnSync(process.execPath, ["bot/alert.mjs", "--check-credentials"], {
    cwd: REPO,
    env: { PATH: process.env.PATH },
    encoding: "utf8",
  });
  assert.equal(out.status, 1,
    `node bot/alert.mjs --check-credentials exited ${out.status} with no secrets in the environment; ` +
    `an alert step that exits 0 on a missing secret is a green job that paged nobody`);
  assert.match(out.stderr, /ASTRA_ALERT_TELEGRAM_TOKEN is not set/);
  assert.match(out.stderr, /No alarm can leave this run until he has/);

  // …and exits 0 on the owner's one-group channel, which has no copy chat.
  const one = spawnSync(process.execPath, ["bot/alert.mjs", "--check-credentials"], {
    cwd: REPO,
    env: { PATH: process.env.PATH, ...ONE_GROUP },
    encoding: "utf8",
  });
  assert.equal(one.status, 0,
    `node bot/alert.mjs --check-credentials exited ${one.status} on the token and the alarm chat alone; stderr: ${one.stderr}`);
  assert.match(one.stdout, /no separate copy chat is set/);
});

console.log("\nbot/heartbeat.mjs — one whole URL per check, and no base anywhere\n");

/**
 * A receiver that records what it was asked and answers as healthchecks.io
 * does. `body` is the text of the answer — `OK` for a ping a check took —
 * or a function, called when the script reads it, so that a body which cannot
 * be read can be one.
 */
function recorder(answer = { ok: true, status: 200, body: "OK" }) {
  const calls = [];
  return {
    calls,
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      const body = answer.body;
      return { ok: answer.ok, status: answer.status, text: async () => (typeof body === "function" ? body() : body) };
    },
  };
}

await test("the heartbeat posts to exactly the URL the check's own secret carries", async () => {
  const r = recorder();
  const env = { ASTRA_DEADMAN_URL_SERVED_SET: "https://receiver.example/ping/served-uuid" };
  const out = await postHeartbeat({ check: "served-set", env, fetchImpl: r.fetchImpl, log: quiet });
  assert.equal(out.code, 0, "a heartbeat for a check whose URL is right there did not go out");
  assert.deepEqual(r.calls.map((c) => c.url), ["https://receiver.example/ping/served-uuid"],
    "the URL posted to is not the secret's, so this script is composing one from something else");
  assert.equal(r.calls[0].init.method, "POST");
});

await test("a check the receiver does not hold is a logged no-op, never a failure, and needs no URL secret (20/20 plan limit)", async () => {
  const canary = CHECKS.find((c) => c.name === "release-canary");
  assert.equal(canary.created, false, "release-canary's cron is commented, so its dead-man is not created on the receiver");
  const r = recorder();
  const said = [];
  const out = await postHeartbeat({ check: "release-canary", env: {}, fetchImpl: r.fetchImpl, log: { log: (m) => said.push(m), error: (m) => said.push(m) } });
  assert.equal(out.code, 0, said.join("\n"));
  assert.deepEqual(r.calls, [], "something was posted for a check that is not on the receiver");
  assert.deepEqual(said, ["check not created on the receiver: release-canary"]);
  assert.ok(!alertsEnvironmentSecrets().includes("ASTRA_DEADMAN_URL_RELEASE_CANARY"), "the environment list still requires a secret for it");
  // The rule on the table: created:false needs created_disarmed and no armed_at.
  assert.deepEqual(tableProblems([{ ...canary }]), []);
  assert.match(tableProblems([{ ...canary, created_disarmed: false }]).join(" "), /not created on the receiver/);
  assert.match(tableProblems([{ ...canary, armed_at: "2026-09-24T11:22:44Z" }]).join(" "), /not created on the receiver/);
  // A created check with no secret still fails closed, as before.
  const served = await postHeartbeat({ check: "served-set", env: {}, fetchImpl: r.fetchImpl, log: quiet });
  assert.equal(served.code, 1);
});

await test("a check name nothing in the table knows is refused before any POST", async () => {
  const r = recorder();
  const out = await postHeartbeat({
    check: "served-sets", env: { ASTRA_DEADMAN_URL_SERVED_SETS: "https://receiver.example/x" },
    fetchImpl: r.fetchImpl, log: quiet,
  });
  assert.equal(out.code, 1);
  assert.equal(r.calls.length, 0);
  assert.match(out.problems.join(""), /no receiver check called "served-sets"/);
});

await test("the registry refuses to post to a check that is another party's", async () => {
  // The half of attack M-5's rule this repository can enforce from inside:
  // even handed a URL, this script will not address a check whose poster is
  // somewhere else. `canary-tag` is one case — B-T1.6 names it, and its poster
  // and its secret both live in the test repository.
  const r = recorder();
  const out = await postHeartbeat({
    check: "canary-tag",
    env: { ASTRA_DEADMAN_URL_CANARY_TAG: "https://receiver.example/ping/canary" },
    fetchImpl: r.fetchImpl,
    log: quiet,
  });
  assert.equal(out.code, 1);
  assert.equal(r.calls.length, 0);
  assert.match(out.problems.join(""), /posted to by test-repository/);
  // The plugins service's checks are the case the rule was written for — one
  // of them is what pages when the Almaty box is gone — and until 2026-09-23
  // they had no names, so this asserted only that they had none. minice-e4
  // named them that day, which makes the refusal itself askable: each is
  // handed its own whole URL, under the secret name it would have, and still
  // nothing is posted, because the refusal is the party and not a missing
  // secret.
  const service = CHECKS.filter((c) => c.party === "plugins-service");
  assert.ok(service.length >= 3, `only ${service.length} plugins-service check(s); the table has lost the case this asks`);
  for (const check of service) {
    const rs = recorder();
    const refused = await postHeartbeat({
      check: check.name,
      env: { [secretName(check.name)]: `https://receiver.example/ping/${check.name}` },
      fetchImpl: rs.fetchImpl,
      log: quiet,
    });
    assert.equal(refused.code, 1, `the registry's heartbeat posted to ${check.name}, which plugins-service posts to`);
    assert.equal(rs.calls.length, 0, `a request went out for ${check.name}`);
    assert.match(refused.problems.join(""), /posted to by plugins-service/, `${check.name} was refused for another reason`);
  }
});

await test("a missing ping secret fails the step and names it", async () => {
  const r = recorder();
  const out = await postHeartbeat({ check: "detectors", env: {}, fetchImpl: r.fetchImpl, log: quiet });
  assert.equal(out.code, 1,
    "a check that was never pinged looks exactly like a check that is healthy, so a heartbeat that cannot be " +
    "posted has to be a red step");
  assert.equal(r.calls.length, 0);
  assert.match(out.problems.join(""), /ASTRA_DEADMAN_URL_DETECTORS is not set/);
  assert.match(out.problems.join(""), /WHOLE ping URL/);
});

await test("a ping URL that is not https is refused", async () => {
  const r = recorder();
  const out = await postHeartbeat({
    check: "detectors", env: { ASTRA_DEADMAN_URL_DETECTORS: "http://receiver.example/ping/x" },
    fetchImpl: r.fetchImpl, log: quiet,
  });
  assert.equal(out.code, 1);
  assert.equal(r.calls.length, 0);
});

await test("a receiver that answers non-2xx fails the step", async () => {
  const r = recorder({ ok: false, status: 503 });
  const out = await postHeartbeat({
    check: "detectors", env: { ASTRA_DEADMAN_URL_DETECTORS: "https://receiver.example/ping/x" },
    fetchImpl: r.fetchImpl, log: quiet,
  });
  assert.equal(out.code, 1,
    "silence at the receiver and red in the run have to agree; a swallowed 503 is the receiver paging about a " +
    "job whose own log says it succeeded");
  assert.match(out.problems.join(""), /HTTP 503/);
});

// ── what counts as a post (ops dev/couplings.md: the heartbeat's success test) ──
//
// healthchecks.io, the receiver SERVE-104a records, answers a UUID ping URL
// with 200 whatever it did with it. The body says which: `OK` when a check
// took the ping, `OK (not found)` when no check has that UUID, and `OK (rate
// limited)` when the ping was dropped (its pinging API page, read 2026-09-25;
// lane S16 measured `OK (not found)` on a random UUID the same day). Until
// this test, every one of those was a green step: a secret still holding the
// URL of a check that was deleted, or re-created under a new UUID, posted
// "ok" every run while the receiver watched nothing.

await test("a 200 whose body is `OK (not found)` fails the step: no check took the ping", async () => {
  const r = recorder({ ok: true, status: 200, body: "OK (not found)" });
  const out = await postHeartbeat({
    check: "detectors", env: { ASTRA_DEADMAN_URL_DETECTORS: "https://receiver.example/ping/deleted-uuid" },
    fetchImpl: r.fetchImpl, log: quiet,
  });
  assert.equal(r.calls.length, 1, "the ping was never sent, so this asked nothing about the answer");
  assert.equal(out.code, 1,
    "a ping URL that no check owns was counted as a post: the step is green and the receiver watches nothing");
  assert.match(out.problems.join(""), /"OK \(not found\)"/, "the refusal does not say what the receiver answered");
  assert.doesNotMatch(out.problems.join(""), /receiver\.example/, "the refusal printed the ping URL, which is a credential");
});

await test("a 200 whose body is `OK (rate limited)` fails the step: the ping was dropped", async () => {
  const r = recorder({ ok: true, status: 200, body: "OK (rate limited)" });
  const out = await postHeartbeat({
    check: "detectors", env: { ASTRA_DEADMAN_URL_DETECTORS: "https://receiver.example/ping/x" },
    fetchImpl: r.fetchImpl, log: quiet,
  });
  assert.equal(out.code, 1, "a ping the receiver ignored was counted as a post");
});

await test("any other 2xx body fails the step, and so does one that cannot be read", async () => {
  for (const [what, body] of [
    ["an empty body", ""],
    ["a body that only starts with OK", "OKAY"],
    ["an auto-provisioning answer, which a UUID URL never gets", "Created"],
    ["a body that cannot be read", () => { throw new Error("connection reset while reading"); }],
  ]) {
    const r = recorder({ ok: true, status: 200, body });
    const out = await postHeartbeat({
      check: "detectors", env: { ASTRA_DEADMAN_URL_DETECTORS: "https://receiver.example/ping/x" },
      fetchImpl: r.fetchImpl, log: quiet,
    });
    assert.equal(out.code, 1, `${what} was counted as a post`);
  }
});

await test("`OK` with surrounding white space is a post", async () => {
  const r = recorder({ ok: true, status: 200, body: "OK\n" });
  const out = await postHeartbeat({
    check: "detectors", env: { ASTRA_DEADMAN_URL_DETECTORS: "https://receiver.example/ping/x" },
    fetchImpl: r.fetchImpl, log: quiet,
  });
  assert.equal(out.code, 0, `a ping the receiver took was refused: ${out.problems.join("; ")}`);
});

await test("the start signal is its own secret and not a suffix on the success one", async () => {
  const r = recorder();
  const env = {
    ASTRA_DEADMAN_URL_ALARM_ACK: "https://receiver.example/ping/ack",
    ASTRA_DEADMAN_URL_ALARM_ACK_START: "https://receiver.example/ping/ack/start",
  };
  const out = await postHeartbeat({ check: "alarm-ack", signal: "start", env, fetchImpl: r.fetchImpl, log: quiet });
  assert.equal(out.code, 0, "BOT-86's start signal did not go out, so the 48-hour clock never starts");
  assert.deepEqual(r.calls.map((c) => c.url), ["https://receiver.example/ping/ack/start"]);

  const r2 = recorder();
  const partial = await postHeartbeat({
    check: "alarm-ack", signal: "start",
    env: { ASTRA_DEADMAN_URL_ALARM_ACK: env.ASTRA_DEADMAN_URL_ALARM_ACK },
    fetchImpl: r2.fetchImpl, log: quiet,
  });
  assert.equal(partial.code, 1, "no URL is composed from the one that is present");
  assert.equal(r2.calls.length, 0);
});

await test("a signal a check does not take is refused", async () => {
  const r = recorder();
  const out = await postHeartbeat({
    check: "detectors", signal: "start",
    env: { ASTRA_DEADMAN_URL_DETECTORS_START: "https://receiver.example/x" },
    fetchImpl: r.fetchImpl, log: quiet,
  });
  assert.equal(out.code, 1);
  assert.equal(r.calls.length, 0);
});

await test("this script holds no URL of its own at all", () => {
  const src = fs.readFileSync(path.join(REPO, "bot", "heartbeat.mjs"), "utf8");
  const hosts = [...src.matchAll(/https?:\/\/[^\s"'`)]+/g)].map((m) => m[0]);
  assert.deepEqual(hosts, [],
    "a base URL in this file would be a project-level ping key: whoever read one Actions secret could silence " +
    "the check that pages when the plugins service's own box is gone");
});

console.log("\nthe receiver's check table — the list the owner's act is built from\n");

await test("the table is sound", () => {
  assert.deepEqual(tableProblems(), []);
  assert.ok(CHECKS.length >= 10, `only ${CHECKS.length} checks; the list the receiver is built from has shrunk`);
});

// ── the silence bounds ───────────────────────────────────────────────────────
//
// BOT-85's rule, the longer of 3 × the interval and 90 minutes, trusted
// GitHub's cron, and GitHub does not keep it (ops `dev/couplings.md` entry
// 87). Since 2026-09-23 a check whose poster runs on GitHub Actions' schedule
// is also given a day — the measurement and the argument are at
// `boundMinutes` in bot/lib/alert-checks.mjs. The numbers below are spelled
// out rather than read from that module, so that the module moving is red
// here rather than agreed with.

/** The longest gap between two scheduled runs measured in this repository (2026-08-28 05:27Z, Registry index). */
const WORST_MEASURED_SCHEDULE_GAP_MINUTES = 800;

await test("the parties GitHub's scheduler feeds are `registry` and `test-repository`, and every party is placed", () => {
  // The floor is decided by party because the party is where the poster runs:
  // a workflow in this repository, or B-T1.6's canary-tag.yml in the test
  // repository, against the probe host's and minice-be's own clocks. A new
  // party is red here until somebody says which kind of clock its poster has.
  const notGitHub = ["probe-host", "plugins-service"];
  assert.deepEqual([...GITHUB_SCHEDULED_PARTIES].sort(), ["registry", "test-repository"]);
  assert.deepEqual([...PARTIES].sort(), [...GITHUB_SCHEDULED_PARTIES, ...notGitHub].sort(),
    "a party in PARTIES is on neither side: put it in GITHUB_SCHEDULED_PARTIES (bot/lib/alert-checks.mjs) " +
    "if its poster runs on a GitHub Actions schedule, or in this test's `notGitHub` if it keeps its own time");
});

await test("no check GitHub's scheduler feeds has a silence bound under a day", () => {
  assert.equal(GITHUB_SCHEDULE_FLOOR_MINUTES, 1440, "the floor decided on 2026-09-23 is 24 hours");
  assert.ok(GITHUB_SCHEDULE_FLOOR_MINUTES > WORST_MEASURED_SCHEDULE_GAP_MINUTES,
    `a floor of ${GITHUB_SCHEDULE_FLOOR_MINUTES} minutes is not over the ${WORST_MEASURED_SCHEDULE_GAP_MINUTES}-minute ` +
    "gap GitHub left between two scheduled runs here on 2026-08-28, so it would have paged about GitHub's scheduler");
  const fed = CHECKS.filter((c) => GITHUB_SCHEDULED_PARTIES.includes(c.party) && c.interval_seconds !== null);
  // A guard is proven only by a table that holds its case: checks whose three
  // intervals are under a day, which BOT-85's rule alone left at 90 or 180
  // minutes. Five are in the committed table.
  const wouldBeUnder = fed.filter((c) => (c.interval_seconds / 60) * 3 < 1440).map((c) => c.name);
  assert.ok(wouldBeUnder.length >= 5,
    `only ${wouldBeUnder.length} GitHub-scheduled check(s) have three intervals under a day (${wouldBeUnder.join(", ")}); ` +
    "this test has lost the case it guards");
  const under = fed
    .filter((c) => !(boundMinutes(c) >= 1440))
    .map((c) => `${c.name} (${c.party}, every ${c.interval_seconds} s): ${boundMinutes(c)} minutes`);
  assert.deepEqual(under, [],
    "a check whose poster runs on a GitHub Actions schedule has a silence bound under a day. GitHub left " +
    `${WORST_MEASURED_SCHEDULE_GAP_MINUTES} minutes between two scheduled runs here on 2026-08-28, so this check ` +
    "would page about GitHub's scheduler rather than about a poster that stopped");
});

await test("each check's bound, by name: five GitHub-scheduled checks moved to a day, B-T3.11 gave conformance one, and no other bound moved", () => {
  const D = 1440;
  const want = {
    // moved on 2026-09-23; BOT-85's rule alone gave the number in the comment
    detectors: D, //         was 180
    "moderation-run": D, //  was 90
    signer: D, //            was 180
    "served-set": D, //      was 90
    "coverage-canary": D, // was 90
    // unchanged: three intervals are already over a day
    keepalive: 90 * D,
    "alarm-drill": 21 * D,
    "canary-tag": 21 * D,
    "release-canary": 21 * D,
    "deadline-watch": 3 * D,
    "baseline-names": 3 * D,
    // unchanged: not posted from GitHub, so BOT-85's rule as it was
    probe: 90,
    // the plugins service's three, named by minice-e4 on 2026-09-23. Not
    // posted from GitHub, so BOT-85's rule: 3 × 15 minutes and 3 × 2 minutes
    // are both under 90. The evaluator's bound was 90 while it was unnamed;
    // the relay heartbeat had no interval, and so no bound, until that day
    "minice-plugins-evaluator": 90,
    // contract 2.12.0: the evaluator's operator conditions, on their own check
    "minice-plugins-evaluator-operator": 90,
    "minice-alarm-relay-almaty": 90,
    "minice-alarm-relay-macmini": 90,
    // B-T3.11 fixed its interval at an hour; posted from GitHub, so a day
    conformance: D,
    // B-T5.0 fixed its interval at BOT-51's 600 s; posted from GitHub, so a day
    "poll-and-sweep": D,
    // registry fix No. 2: the watchdog's cron is every 600 s; posted from GitHub, so a day
    "run-watchdog": D,
    // unchanged: no interval, so no bound
    "alarm-ack": null,
  };
  const named = CHECKS.filter((c) => c.name !== null);
  assert.deepEqual(named.map((c) => c.name).sort(), Object.keys(want).sort(),
    "the table's checks and this list differ: give a new check its bound here, which is where a reader sees it");
  const got = Object.fromEntries(named.map((c) => [c.name, boundMinutes(c)]));
  assert.deepEqual(got, want);
});

await test("every bound is the longest of 3 × the interval, 90 minutes, and a day for a GitHub-scheduled poster", () => {
  for (const check of CHECKS) {
    const bound = boundMinutes(check);
    if (check.interval_seconds === null) {
      assert.equal(bound, null, `${check.name ?? check.name_pending} has no interval, so it can have no bound yet`);
      continue;
    }
    const floor = ["registry", "test-repository"].includes(check.party) ? 1440 : 90;
    assert.equal(bound, Math.max(90, floor, (check.interval_seconds / 60) * 3), check.name ?? check.name_pending);
    assert.ok(bound >= MIN_BOUND_MINUTES);
  }
});

await test("the four service-posted checks are the names minice-e4 sent, created disarmed, and armed only by a recorded first post", () => {
  // Spelled out rather than read from the table: these are another party's
  // names (§1.3 row 8.1), and a check created under any other spelling is one
  // the service never posts to, which the receiver pages about for ever.
  // Three and not two because the relay's watch runs on two hosts, and one
  // check fed by both would let a live relay mask a dead one
  // (bot/lib/alert-checks.mjs, above the rows).
  const service = CHECKS.filter((c) => c.party === "plugins-service");
  assert.deepEqual(
    Object.fromEntries(service.map((c) => [c.name, c.interval_seconds])),
    {
      "minice-alarm-relay-almaty": 120,
      "minice-alarm-relay-macmini": 120,
      "minice-plugins-evaluator": 900,
      "minice-plugins-evaluator-operator": 900,
    },
    "the plugins service's checks are not the four minice-e4 named (three on 2026-09-23, the evaluator's operator check in contract 2.12.0), at the intervals it gave",
  );
  assert.equal(service.length, 4, "the reach assertion's floor is the number of service check names recorded");
  for (const check of service) {
    assert.equal(check.created_disarmed, true,
      "armed from their first minute they would page every ninety minutes through the whole of R1, and the " +
      "repair reached for on the third night is the one repair that must never be reached for");
    assert.deepEqual(check.signals, ["success"], `${check.name} is a heartbeat, one success ping per pass`);
  }
  // Which of them a first post has armed, as recorded (contract SERVE-104a:
  // "The post that arms a check is recorded as its armed_at in CHECKS"). The
  // receiver alerts on no check that has never been pinged, so a null here is
  // a check whose silence pages nobody, and RC-R1-12's exit note says so.
  // Spelled out, because an arming nobody recorded is the state
  // bot/lib/alert-checks.mjs's own rule calls "did not happen".
  assert.deepEqual(
    Object.fromEntries(service.map((c) => [c.name, c.armed_at])),
    {
      "minice-alarm-relay-almaty": "2026-09-23T14:17:48Z",
      "minice-alarm-relay-macmini": null,
      "minice-plugins-evaluator": null,
      "minice-plugins-evaluator-operator": null,
    },
    "the service checks' recorded armings are not the ones on record: the Almaty relay's first post at " +
      "2026-09-23T14:17:48Z (ops dev/couplings.md entry 139), and none yet for the other three",
  );
});

await test("the probe host's check records the post that armed it", () => {
  // ROLL-15's prober on the mac-mini sends its first heartbeat whatever it
  // holds, so that the check arms (ops tools/probe-signed-set/lib/run.mjs).
  // Its first tick ran at 2026-09-24T01:43:55Z and its first push at
  // 01:43:59Z (the public probe log's first commit, 511d7d0f, with
  // `ticks: 1`), and the receiver took the post at 01:43:59Z.
  const probe = CHECKS.find((c) => c.name === "probe");
  assert.ok(probe, "the probe host's check is gone from the table");
  assert.equal(probe.created_disarmed, true);
  assert.equal(probe.armed_at, "2026-09-24T01:43:59Z",
    "the prober has posted since 2026-09-24T01:43:59Z; a null here says its silence pages nobody");
});

await test("a name another party still owes is held as a pending row, and never as a registry check", () => {
  // Until 2026-09-23 the committed table held two rows like this — `name:
  // null` and a `name_pending` note saying whose name it is — and that was
  // the only thing proving `tableProblems` accepts one and refuses the two
  // wrong shapes of it. Naming the service's checks left the committed table
  // with no such row, so each case is built here from a committed row. The
  // next party that owes a name is listed this way rather than under a
  // guessed one (ops runbook registry-alerts.md, step 4a).
  const service = CHECKS.find((c) => c.party === "plugins-service");
  const registry = CHECKS.find((c) => c.party === "registry");
  assert.ok(service && registry, "the table has no plugins-service or no registry row to build the cases from");
  const pending = { ...service, name: null, name_pending: "SYNTHETIC: a check name another party still owes" };
  assert.deepEqual(tableProblems([...CHECKS, pending]), [],
    "a pending row with a note saying whose name it is was refused; the table could no longer hold a name " +
    "another party owes, and the next one would be listed under a guess");
  const unowned = { ...pending, name_pending: undefined };
  assert.deepEqual(
    tableProblems([...CHECKS, unowned]),
    ["(an entry with neither a name nor a pending note): no name and no note saying whose it is"],
    "a row with no name and no note was not refused by that reason alone",
  );
  const registryPending = { ...registry, name: null, name_pending: "SYNTHETIC: a registry check with no name" };
  assert.deepEqual(
    tableProblems([...CHECKS, registryPending]),
    ["SYNTHETIC: a registry check with no name: a registry check with no name cannot be posted to"],
    "a registry row with no name was not refused by that reason alone",
  );
});

await test("a check another party posts to is created disarmed", () => {
  // The 2026-09-22 rule — armed at creation only if its poster runs on a live
  // schedule — extended on 2026-09-23 to every party but `registry`
  // (dev/couplings.md entry 25; the block above CHECKS). A poster on another
  // machine or in another repository has no schedule this repository can
  // read, so nothing here can show it runs, and a check armed on that promise
  // pages from R1 about a silence that is not an outage. `probe` and
  // `canary-tag` were the two that said otherwise, while the probe host was
  // unchosen and the test repository did not exist.
  const outside = CHECKS.filter((c) => c.party !== "registry");
  assert.ok(outside.length >= 4, `only ${outside.length} checks another party posts to; the table has shrunk`);
  assert.ok(outside.some((c) => c.party === "probe-host") && outside.some((c) => c.party === "test-repository"),
    "the probe host's and the test repository's checks are what this is about; one of them has gone");
  const armed = outside.filter((c) => c.created_disarmed !== true).map((c) => `${c.name ?? c.name_pending} (${c.party})`);
  assert.deepEqual(armed, [],
    "created armed with a poster nothing here can see running: set `created_disarmed: true` in " +
    "bot/lib/alert-checks.mjs; it arms at its first post, recorded in `armed_at`");
});

// Which REGISTRY checks are created disarmed is not asked here. It was, as "no
// registry check is created disarmed", with the failure message "has a poster
// in this repository" — false for five of the thirteen, and its reason ("every
// other check's poster lands in the same step as the check") false with it
// (dev/couplings.md entry 25). The rule that replaced it is computed from the
// workflow files, so it lives with them: `bot/tests/workflows.test.mjs`, "a
// registry check is armed exactly when a workflow here posts to it on a live
// schedule".

await test("the list environment `alerts` is built from is the required secrets, and the copy chat is not in it", () => {
  // Two files spell the channel's secrets, because `bot/lib/alert-checks.mjs`
  // imports nothing: `bot/alert.mjs`'s exports, which decide what a job
  // refuses to run without, and this list, which the owner creates the
  // environment from and diffs it against (his runbook's steps 0 and 8). They
  // are held equal here.
  const secrets = alertsEnvironmentSecrets();
  const optional = optionalAlertsSecrets();
  const channel = secrets.filter((s) => !s.startsWith("ASTRA_DEADMAN_URL_"));
  assert.deepEqual(channel, REQUIRED_SECRETS.map(([name]) => name),
    "alertsEnvironmentSecrets() lists channel secrets bot/alert.mjs does not require, or misses one it does");
  assert.deepEqual(optional, OPTIONAL_SECRETS.map(([name]) => name),
    "optionalAlertsSecrets() and bot/alert.mjs's OPTIONAL_SECRETS disagree");
  assert.ok(optional.includes("ASTRA_ALERT_COPY_CHAT_ID"), "the copy chat is optional (the owner's decision of 2026-09-23)");
  assert.deepEqual(secrets.filter((s) => optional.includes(s)), [],
    "an optional secret is in the REQUIRED list: the owner's step-8 diff would show it missing on every correct " +
    "environment that does without it, and a diff that differs when nothing is wrong is a diff nobody reads");
  const pings = CHECKS.filter((c) => c.party === "registry" && c.created !== false).reduce((n, c) => n + c.signals.length, 0);
  assert.equal(secrets.length, REQUIRED_SECRETS.length + pings,
    `${secrets.length} secrets: the required channel secrets and one ping URL per registry check signal (${pings}) ` +
    "are the whole list");
});

await test("environment `alerts` is given no secret that addresses another party's check", () => {
  const secrets = alertsEnvironmentSecrets();
  assert.ok(secrets.length >= 13, `only ${secrets.length} secrets; the owner's list has lost entries`);
  // A row with no name has no secret name to compare, so it is skipped — and
  // until 2026-09-23 that was both of the plugins service's rows, the ones
  // this rule exists for, so the loop asked it of `probe` and `canary-tag`
  // alone. The count below is of checks actually compared.
  const compared = [];
  for (const check of CHECKS) {
    if (check.party === "registry") continue;
    if (check.name === null) continue;
    compared.push(check.name);
    assert.ok(!secrets.includes(secretName(check.name)),
      `${check.name} is ${check.party}'s, and no credential the registry holds may resolve it`);
  }
  assert.ok(compared.length >= 5 && CHECKS.some((c) => c.party === "plugins-service" && compared.includes(c.name)),
    `only ${compared.join(", ") || "nothing"} compared: the plugins service's named checks are the case this rule is for`);
  assert.ok(secrets.includes("ASTRA_DEADMAN_URL_ALARM_ACK_START"), "BOT-86's start signal needs its own whole URL");
  // The rule is "no secret carries a BASE URL" — `ASTRA_DEADMAN_BASE_URL`,
  // attack M-5's project-level ping key. The first spelling was a substring
  // match for `BASE`, which is a different sentence: the day `baseline-names`
  // was added to the table (B-T3.7b, 2026-09-19) this went red over
  // `ASTRA_DEADMAN_URL_BASELINE_NAMES`, a secret carrying one check's whole
  // URL and nothing like a base. A check that is red about a correct name
  // teaches its next reader to rename around it, and the rename after that is
  // the one that mattered — so it asks the question it means: a secret whose
  // name ENDS in a base rather than in a check.
  assert.ok(!secrets.some((s) => /_BASE(_URL)?$/.test(s) || s === "ASTRA_DEADMAN_BASE_URL"),
    "there is no base URL anywhere in this estate");
});

await test("the heartbeat dials the secret's bytes, and composes nothing onto them", async () => {
  // The rule above asks a question about secret NAMES. This one asks it about
  // behaviour, and the two are not the same sentence: a script can hold no
  // secret called `..._BASE` and still build a URL out of one.
  //
  // It is here because the protection was an accident until tonight. This
  // script takes whole URLs and appends nothing, which was decided against
  // base URLs (attack M-5) and not against composition in general — so it
  // happened to be safe rather than being made safe, and the next suffix
  // anybody adds is the moment the accident stops covering us.
  //
  // What composition costs, measured by minice-be on their own sink tonight
  // and not hypothetical: `rstrip("/") + "/fail"` applied to a ping URL ending
  // `…/u#x` composes `…/u#x/fail`, whose FRAGMENT is `x/fail` — and a fragment
  // is never sent on the wire. So the degraded post fetches the healthy URL,
  // one character in a capability file makes the check permanently green, and
  // nothing anywhere compares the two. A composed URL is a second grammar
  // standing beside the parser, which is the same sentence as their SSRF and
  // as comparing two URLs as text.
  //
  // So: for every shape that composition mangles, the dialled URL must be the
  // secret's bytes, unchanged.
  const shapes = [
    ["a fragment", "https://ping.example/u#x"],
    ["a query", "https://ping.example/u?token=abc"],
    ["a trailing slash", "https://ping.example/u/"],
    ["no path at all", "https://ping.example"],
    ["a query and a fragment", "https://ping.example/u?a=1#frag"],
    ["a percent-encoded segment", "https://ping.example/u%2Fv"],
  ];
  for (const [what, secret] of shapes) {
    let dialled = null;
    const res = await postHeartbeat({
      check: "served-set",
      env: { ASTRA_DEADMAN_URL_SERVED_SET: secret },
      fetchImpl: async (u) => { dialled = u; return { ok: true, status: 200, text: async () => "OK" }; },
      log: { log() {}, error() {} },
    });
    assert.equal(res.code, 0, `${what}: ${res.problems.join("; ")}`);
    assert.equal(dialled, secret,
      `${what}: the heartbeat dialled ${JSON.stringify(dialled)} for a secret carrying ` +
      `${JSON.stringify(secret)}. One whole URL per check means the bytes the owner pasted, not a URL built ` +
      `from them — and a fragment or a query is where the difference stops being visible on the wire.`);
  }
});

await test("the check-name grammar is one pattern in the table and in the verdict, and admits every name the contract publishes (2.12.0)", () => {
  // The cap was 32 until contract 2.12.0 published `minice-plugins-evaluator-operator`,
  // 33 characters, which made tableProblems refuse the whole table: every alert job
  // would have posted nothing. The verdict record's reader carries its own copy.
  const verdictSrc = fs.readFileSync(path.join(REPO, "bot/lib/alert-verdict.mjs"), "utf8");
  const m = verdictSrc.match(/const CHECK_NAME_RE = \/(.+)\/;/);
  assert.ok(m, "bot/lib/alert-verdict.mjs no longer spells CHECK_NAME_RE as a literal this test can read");
  assert.equal(m[1], CHECK_NAME_PATTERN, "the verdict's check-name pattern and the table's have parted");
  const re = new RegExp(CHECK_NAME_PATTERN);
  for (const c of CHECKS) if (c.name !== null) assert.ok(re.test(c.name), `${c.name} is refused by the grammar`);
  assert.ok(re.test("minice-plugins-evaluator-operator"));
  assert.ok(!re.test("a".repeat(41)), "41 characters is past the cap");
});

// ── RC-R1-0's reach assertion (tools/reach-assertion.mjs) ─────────────────────
//
// The plan's method was "POST each registry credential at each service check
// name and record the 404". Lane S16 measured the receiver on 2026-09-25: a
// healthy whole-UUID credential answers `400 invalid url format`, and 404 is
// the LEAKED PING KEY's answer. So these hold the tool to the measured answer,
// and to the two things the POST cannot see for itself: the shape of each
// credential, checked before anything is sent, and a fingerprint per
// credential, printed for the comparison only the owner's desk can make.

console.log("\ntools/reach-assertion.mjs — no registry credential resolves a service check\n");

/** One distinct, well-formed UUID per credential; `alarm-ack`'s start shares its success's. */
function reachEnv(over = {}) {
  const env = {};
  const uuids = new Map();
  for (const c of credentials()) {
    if (!uuids.has(c.check)) {
      const n = uuids.size + 1;
      uuids.set(c.check, `${n.toString(16).padStart(8, "0")}-0000-4000-8000-${(n * 7919).toString(16).padStart(12, "0")}`);
    }
    env[c.secret] = `https://hc-ping.com/${uuids.get(c.check)}${c.signal === "start" ? "/start" : ""}`;
  }
  return { env: { ...env, ...over }, uuids };
}

/** A receiver answering every POST with `answer(url)`: {status, body}. */
function reachReceiver(answer = () => HEALTHY) {
  const calls = [];
  return {
    calls,
    fetchImpl: async (url, init) => {
      calls.push({ url, method: init?.method });
      const a = answer(url);
      if (a === "throw") throw new Error("network down");
      return { status: a.status, ok: a.status >= 200 && a.status < 300, text: async () => a.body };
    },
  };
}

const printedNoCredential = (out, env) => {
  const text = out.lines.join("\n");
  for (const [name, value] of Object.entries(env)) {
    if (name.startsWith("ASTRA_DEADMAN_URL_") && value) {
      assert.ok(!text.includes(value), `the output carries ${name}'s value`);
    }
  }
  assert.doesNotMatch(text, /hc-ping\.com\/[0-9a-f]{8}-/, "the output carries a ping URL");
};

await test("a healthy estate: every credential POSTed at every service name, each answered 400, a fingerprint each", async () => {
  const { env, uuids } = reachEnv();
  const r = reachReceiver();
  const out = await reach({ env, fetchImpl: r.fetchImpl });
  assert.equal(out.status, "green", out.lines.join("\n"));
  const creds = credentials();
  const service = serviceNames();
  assert.ok(creds.length >= CREDENTIAL_FLOOR && service.length >= SERVICE_NAME_FLOOR,
    `the committed table is under the tool's floors (${creds.length}, ${service.length})`);
  assert.equal(r.calls.length, creds.length * service.length, "not every credential was POSTed at every name");
  assert.deepEqual(new Set(r.calls.map((c) => c.url)),
    new Set(creds.flatMap((c) => service.map((s) => `${env[c.secret]}/${s}`))), "a POST went somewhere else");
  assert.ok(r.calls.every((c) => c.method === "POST"));
  assert.deepEqual(out.fingerprints.map((f) => [f.secret, f.fingerprint]),
    creds.map((c) => [c.secret, fingerprint(uuids.get(c.check))]), "a fingerprint is not its own credential's");
  printedNoCredential(out, env);
  assert.deepEqual(verdictProblems(verdictOf(out, {})), [], "the green verdict is not one the channel accepts");
});

await test("the plan's literal 404 is a failure: it is what a leaked ping key answers", async () => {
  const { env } = reachEnv();
  const out = await reach({ env, fetchImpl: reachReceiver(() => ({ status: 404, body: "not found" })).fetchImpl });
  assert.equal(out.status, "red", "a 404 was recorded as the pass, which is the plan's first wording");
  assert.deepEqual(out.codes, ["REACH_ANSWERED_404"]);
  assert.deepEqual(verdictProblems(verdictOf(out, {})), [], "the red verdict is not one the channel accepts");
});

await test("any 2xx is a failure: the receiver took the POST as a ping", async () => {
  for (const body of ["OK", "OK (not found)", "Created"]) {
    const { env } = reachEnv();
    const out = await reach({ env, fetchImpl: reachReceiver(() => ({ status: body === "Created" ? 201 : 200, body })).fetchImpl });
    assert.deepEqual([out.status, out.codes], ["red", ["REACH_SERVICE_CHECK_RESOLVED"]], `a 2xx ${JSON.stringify(body)} passed`);
  }
});

await test("any other answer, or none, is a failure", async () => {
  for (const answer of [{ status: 400, body: "something else" }, { status: 500, body: "" }, "throw"]) {
    const { env } = reachEnv();
    const out = await reach({ env, fetchImpl: reachReceiver(() => answer).fetchImpl });
    assert.deepEqual([out.status, out.codes], ["red", ["REACH_UNEXPECTED_ANSWER"]], `${JSON.stringify(answer)} passed`);
  }
});

await test("a credential that is not one check's whole UUID URL is refused, and then NOTHING is posted", async () => {
  // A ping-key base: POSTing `<key>/<name>` would ping, and arm, a service
  // check that had that slug. So a bad shape stops every POST, not only its own.
  const bad = [
    ["a ping-key base URL", { ASTRA_DEADMAN_URL_SIGNER: "https://hc-ping.com/abcdefghijklmnopqrstuv" }],
    ["a key and a slug", { ASTRA_DEADMAN_URL_SIGNER: "https://hc-ping.com/abcdefghijklmnopqrstuv/signer" }],
    ["another receiver", { ASTRA_DEADMAN_URL_SIGNER: "https://receiver.example/00000001-0000-4000-8000-000000001eef" }],
    ["http", { ASTRA_DEADMAN_URL_SIGNER: "http://hc-ping.com/00000003-0000-4000-8000-000000005cd5" }],
    ["unset", { ASTRA_DEADMAN_URL_SIGNER: "" }],
    ["/start on a success secret", { ASTRA_DEADMAN_URL_SIGNER: "https://hc-ping.com/00000003-0000-4000-8000-000000005cd5/start" }],
    ["no /start on a start secret", { ASTRA_DEADMAN_URL_ALARM_ACK_START: reachEnv().env.ASTRA_DEADMAN_URL_ALARM_ACK }],
  ];
  for (const [what, over] of bad) {
    const { env } = reachEnv(over);
    const r = reachReceiver();
    const out = await reach({ env, fetchImpl: r.fetchImpl });
    assert.equal(out.status, "red", `${what} passed`);
    assert.ok(out.codes.includes("REACH_CREDENTIAL_NOT_ONE_CHECK"), `${what}: ${out.codes}`);
    assert.equal(r.calls.length, 0, `${what}: ${r.calls.length} POST(s) went out beside a refused credential`);
    printedNoCredential(out, env);
  }
});

await test("one UUID behind two checks' secrets is red, and so is a start that is not its own check's", async () => {
  const shared = reachEnv();
  const out = await reach({
    env: { ...shared.env, ASTRA_DEADMAN_URL_DETECTORS: shared.env.ASTRA_DEADMAN_URL_SIGNER },
    fetchImpl: reachReceiver().fetchImpl,
  });
  assert.ok(out.codes.includes("REACH_CREDENTIAL_SHARED"), `two checks sharing one URL passed: ${out.codes}`);

  const elsewhere = reachEnv();
  const moved = await reach({
    env: { ...elsewhere.env, ASTRA_DEADMAN_URL_ALARM_ACK_START: `${elsewhere.env.ASTRA_DEADMAN_URL_SIGNER}/start` },
    fetchImpl: reachReceiver().fetchImpl,
  });
  assert.ok(moved.codes.includes("REACH_START_ELSEWHERE"), `alarm-ack's start on another check passed: ${moved.codes}`);
});

await test("the floors: a table short of service names or credentials is red, and a signal-word name posts nothing", async () => {
  const fewer = CHECKS.filter((c) => c.name !== serviceNames()[0]);
  const { env } = reachEnv();
  assert.ok((await reach({ env, fetchImpl: reachReceiver().fetchImpl, checks: fewer })).codes.includes("REACH_FLOOR_SERVICE_NAMES"));
  const noRegistry = CHECKS.filter((c) => c.name !== "signer");
  assert.ok((await reach({ env, fetchImpl: reachReceiver().fetchImpl, checks: noRegistry })).codes.includes("REACH_FLOOR_CREDENTIALS"));
  const signalWord = CHECKS.map((c) => (c.name === serviceNames()[0] ? { ...c, name: "start" } : c));
  const r = reachReceiver();
  const out = await reach({ env, fetchImpl: r.fetchImpl, checks: signalWord });
  assert.ok(out.codes.includes("REACH_SERVICE_NAME_IS_A_SIGNAL"), `${out.codes}`);
  assert.equal(r.calls.length, 0, "a POST to <uuid>/start went out: that is a start signal to a registry check");
});

await test("the workflow maps exactly the table's credentials, on the reach step alone", () => {
  const yml = fs.readFileSync(path.join(REPO, ".github", "workflows", "reach-assertion.yml"), "utf8");
  const jobEnv = yml.match(/^ {4}env:\n((?: {6}.*\n)+) {4}steps:\n/m);
  assert.ok(jobEnv, "reach-assertion.yml has no job-level env block this test can read");
  assert.doesNotMatch(jobEnv[1], /ASTRA_DEADMAN_URL_/,
    "a ping URL is mapped on the job, so actions/checkout and the alert action run holding it");
  const step = [...yml.matchAll(/^ {8}id: reach\n {8}env:\n((?: {10}.*\n)+) {8}run: node tools\/reach-assertion\.mjs --out verdict\.json\n/gm)];
  assert.equal(step.length, 1, "reach-assertion.yml's reach step, its env block and its run line are not where this test reads them");
  const mapped = [...step[0][1].matchAll(/^ {10}([A-Z0-9_]+): \$\{\{ secrets\.([A-Z0-9_]+) \}\}$/gm)];
  assert.ok(mapped.every((m) => m[1] === m[2]), "a step env name is not the secret it maps");
  const want = credentials().map((c) => c.secret).sort();
  assert.deepEqual(mapped.map((m) => m[1]).sort(), want,
    "the reach step's credentials are not the table's: a check added to bot/lib/alert-checks.mjs and not to the " +
    "workflow is a credential nobody asks about, and one the table dropped is a secret the job still holds");
  assert.equal([...yml.matchAll(/secrets\.ASTRA_DEADMAN_URL_/g)].length, want.length, "a ping URL is mapped outside the reach step");
});

// ── R4 (2026-10-29): one page per state, not one per run ────────────────────
//
// About twenty pages an hour across the estate, and Deadline watch's same
// message daily for nine days. Keyed by (check, code, id): at once on turning
// red or on a new code or id, then at most once a day, and "resolved" once.

/** The channel, and the state's signing key (review of #480): what a state alert job holds. */
const KEYED = { ...ONE_GROUP, ASTRA_ALERT_STATE_HMAC_KEY: "k".repeat(40) };

function counting() {
  const texts = [];
  const fetchImpl = async (url, init) => {
    texts.push(JSON.parse(init.body).text);
    return { ok: true, status: 200, json: async () => ({ ok: true, result: { date: 1789_000_000 } }) };
  };
  return { texts, fetchImpl };
}

await test("R4: ten reds in a row page once; a new code pages once more; green sends `resolved` once", async () => {
  const dir = fs.mkdtempSync(path.join(REPO, ".alert-state-test-"));
  try {
    const stateFile = path.join(dir, "state.json");
    const api = counting();
    const at = (min) => new Date(Date.parse("2026-10-29T03:00:00Z") + min * 60_000);
    const send = (verdict, min) =>
      runAlert({ verdict, env: KEYED, ifRed: true, fetchImpl: api.fetchImpl, log: quiet, stateFile, now: at(min) });
    for (let i = 0; i < 10; i++) {
      const out = await send(VERDICT, i * 6);
      assert.equal(out.code, 0);
    }
    assert.equal(api.texts.length, 1, `ten red runs of one state sent ${api.texts.length} pages`);
    const more = { ...VERDICT, codes: [...VERDICT.codes, "SERVE_86_STALE"] };
    await send(more, 61);
    await send(more, 67);
    assert.equal(api.texts.length, 2, "a new code did not page at once, or paged twice");
    assert.match(api.texts[1], /SERVE_86_STALE/);
    const newId = { ...more, ids: ["astra-chess", "dice-roller"] };
    await send(newId, 70);
    assert.equal(api.texts.length, 3, "a new id did not page at once");
    await send(newId, 70 + 24 * 60);
    assert.equal(api.texts.length, 4, "the same red state did not page again after a day");
    const green = { schema: VERDICT_SCHEMA, check: "served-set", status: "green", run: VERDICT.run };
    await send(green, 70 + 24 * 60 + 10);
    await send(green, 70 + 24 * 60 + 20);
    assert.equal(api.texts.length, 5, "turning green sent no `resolved`, or sent it twice");
    assert.match(api.texts[4], /resolved/);
    await send(VERDICT, 70 + 24 * 60 + 30);
    assert.equal(api.texts.length, 6, "red again after `resolved` did not page at once");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

await test("R4: with no state file, and with an unreadable one, every red pages — a fault never withholds one", async () => {
  const api = counting();
  for (let i = 0; i < 3; i++) await runAlert({ verdict: VERDICT, env: ONE_GROUP, ifRed: true, fetchImpl: api.fetchImpl, log: quiet });
  assert.equal(api.texts.length, 3, "a job with no --state was deduplicated");
  const dir = fs.mkdtempSync(path.join(REPO, ".alert-state-test-"));
  try {
    const stateFile = path.join(dir, "state.json");
    fs.writeFileSync(stateFile, "{ not json");
    await runAlert({ verdict: VERDICT, env: ONE_GROUP, ifRed: true, fetchImpl: api.fetchImpl, log: quiet, stateFile });
    assert.equal(api.texts.length, 4, "an unreadable state file withheld a page");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ── R4 wired (2026-10-29): the state crosses the alarm job only as outputs ───
//
// The three jobs, as the workflows run them: `<alert job>-state` restores the
// cache and runs the composite's restore line; the alert job hands that output
// to the alert action, whose step writes it to a file and runs bot/alert.mjs
// with `--state`, and appends `stepOutputs`; `<alert job>-save` runs the
// composite's save line over the alert job's `next_state`. The cache between
// runs is a directory this test carries; nothing else carries anything.

const STATE_ACTION = path.join(REPO, ".github", "actions", "alert-state", "action.yml");
const EMIT_LINE = "node bot/alert.mjs --emit-state .astra-alert-state/state.json";
const SAVE_LINE = "node bot/alert.mjs --save-state .astra-alert-state/state.json";

/** The state jobs' sparse checkout, as the workflows list it: exactly these, so a missing import is red here. */
const STATE_SPARSE = ["bot/alert.mjs", "bot/lib/alert-verdict.mjs", "bot/lib/alert-checks.mjs", "tools/lib/ids.mjs"];
function sparseCheckout(dir) {
  for (const rel of STATE_SPARSE) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.copyFileSync(path.join(REPO, rel), path.join(dir, rel));
  }
}

function outputsOf(text) {
  return Object.fromEntries(text.split("\n").filter(Boolean).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
}

/** One line of the composite, in `dir` (a runner's workspace holding the sparse checkout), with a `$GITHUB_OUTPUT`. */
function compositeLine(dir, line, env = {}) {
  const out = path.join(dir, "github-output");
  fs.writeFileSync(out, "");
  const r = spawnSync("bash", ["-euo", "pipefail", "-c", line], {
    cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH, GITHUB_OUTPUT: out, ...env },
  });
  assert.equal(r.status, 0, `\`${line}\` failed: ${r.stderr}`);
  return outputsOf(fs.readFileSync(out, "utf8"));
}

async function wiredRun({ cache, verdict, api, now, keyEnv = KEYED }) {
  // `<alert job>-state`: a fresh runner, the cache restored into it (or not).
  const pre = fs.mkdtempSync(path.join(REPO, ".alert-wired-pre-"));
  const post = fs.mkdtempSync(path.join(REPO, ".alert-wired-post-"));
  const job = fs.mkdtempSync(path.join(REPO, ".alert-wired-job-"));
  try {
    for (const d of [pre, post]) sparseCheckout(d);
    if (fs.existsSync(path.join(cache, "state.json"))) {
      fs.mkdirSync(path.join(pre, ".astra-alert-state"));
      fs.copyFileSync(path.join(cache, "state.json"), path.join(pre, ".astra-alert-state", "state.json"));
    }
    const { state } = compositeLine(pre, EMIT_LINE);
    // The alert job: the action's step, `printf '%s' "$ASTRA_ALERT_STATE" > file`.
    const stateFile = path.join(job, "astra-alert-state.json");
    fs.writeFileSync(stateFile, state);
    const out = await runAlert({ verdict, env: keyEnv, ifRed: true, fetchImpl: api.fetchImpl, log: quiet, stateFile, now });
    assert.equal(out.code, 0, out.problems.join("; "));
    const outputs = outputsOf(stepOutputs(out, stateFile));
    // `<alert job>-save`, only when the alert job says the state moved.
    if (outputs.state_changed === "true") {
      compositeLine(post, SAVE_LINE, { ASTRA_ALERT_NEXT_STATE: outputs.next_state });
      fs.copyFileSync(path.join(post, ".astra-alert-state", "state.json"), path.join(cache, "state.json"));
    }
    return { state, outputs };
  } finally {
    for (const d of [pre, post, job]) fs.rmSync(d, { recursive: true, force: true });
  }
}

await test("R4 wired: ten red runs in a row, through the three jobs' outputs only, give one page", async () => {
  const action = fs.readFileSync(STATE_ACTION, "utf8");
  for (const line of [EMIT_LINE, SAVE_LINE]) {
    assert.ok(action.split("\n").some((l) => l.trim() === `run: ${line}` || l.trim() === line),
      `the alert-state action does not run \`${line}\`, so this test runs something the workflows do not`);
  }
  // The alert action's own step, run as the runner runs it, with `node`
  // replaced by a recorder: it must hand bot/alert.mjs `--state` and a file
  // holding exactly the output it was given, and nothing when given none.
  const actionLines = fs.readFileSync(path.join(REPO, ".github", "actions", "alert", "action.yml"), "utf8").split("\n");
  const at = actionLines.findIndex((l) => /^\s+id: alarm\s*$/.test(l));
  const runAt = actionLines.findIndex((l, i) => i > at && /^\s+run: \|\s*$/.test(l));
  const indent = actionLines[runAt].search(/\S/);
  const script = [];
  for (let i = runAt + 1; i < actionLines.length && (actionLines[i].trim() === "" || actionLines[i].search(/\S/) > indent); i++) {
    script.push(actionLines[i].slice(indent + 2));
  }
  const bin = fs.mkdtempSync(path.join(REPO, ".alert-wired-bin-"));
  try {
    const log = path.join(bin, "argv.json");
    fs.writeFileSync(path.join(bin, "node"), `#!/bin/sh\n${JSON.stringify(process.execPath)} -e 'const fs=require("fs");const a=process.argv.slice(1);const i=a.indexOf("--state");fs.writeFileSync(${JSON.stringify(log)},JSON.stringify({a,state:i<0?null:fs.readFileSync(a[i+1],"utf8")}))' -- "$@"\n`);
    fs.chmodSync(path.join(bin, "node"), 0o755);
    const step = (state) => {
      const r = spawnSync("bash", ["-e", "-c", script.join("\n")], {
        cwd: bin, encoding: "utf8",
        env: { PATH: `${bin}:${process.env.PATH}`, RUNNER_TEMP: bin, ASTRA_ALERT_VERDICT: "verdict.json", ASTRA_ALERT_ACK_CHECK: "", ASTRA_ALERT_STATE: state },
      });
      assert.equal(r.status, 0, r.stderr);
      return JSON.parse(fs.readFileSync(log, "utf8"));
    };
    const line = JSON.stringify({ schema: "astra.registry.alert-state/1", checks: {} });
    const given = step(line);
    assert.deepEqual(given.a.slice(0, 4), ["bot/alert.mjs", "--verdict", "verdict.json", "--if-red"]);
    assert.equal(given.a[4], "--state", "the alert action's step does not hand bot/alert.mjs the state it was given");
    assert.equal(given.state, line, "the file the step hands on is not the output it was given");
    const none = step("");
    assert.equal(none.a.includes("--state"), false, "the step invents a state when it was handed none");
  } finally {
    fs.rmSync(bin, { recursive: true, force: true });
  }

  const cache = fs.mkdtempSync(path.join(REPO, ".alert-wired-cache-"));
  try {
    const api = counting();
    const at = (min) => new Date(Date.parse("2026-10-29T03:00:00Z") + min * 60_000);
    for (let i = 0; i < 10; i++) await wiredRun({ cache, verdict: VERDICT, api, now: at(i * 10) });
    assert.equal(api.texts.length, 1, `ten red runs of one state sent ${api.texts.length} pages through the wired jobs`);
    const green = { schema: VERDICT_SCHEMA, check: VERDICT.check, status: "green", run: VERDICT.run };
    await wiredRun({ cache, verdict: green, api, now: at(100) });
    await wiredRun({ cache, verdict: green, api, now: at(110) });
    assert.equal(api.texts.length, 2, "green after a page sent no `resolved`, or sent it twice");
    await wiredRun({ cache, verdict: VERDICT, api, now: at(120) });
    assert.equal(api.texts.length, 3, "red after `resolved` did not page at once");
  } finally {
    fs.rmSync(cache, { recursive: true, force: true });
  }
});

await test("R4 wired: no cache, an unreadable one, a forged handoff or a state from the future each page", async () => {
  const api = counting();
  const now = new Date("2026-10-29T03:00:00Z");
  const cache = fs.mkdtempSync(path.join(REPO, ".alert-wired-cache-"));
  try {
    const first = await wiredRun({ cache, verdict: VERDICT, api, now });
    assert.equal(api.texts.length, 1, "with no cache entry the first red did not page");
    assert.equal(JSON.parse(first.state).checks && Object.keys(JSON.parse(first.state).checks).length, 0);
    fs.writeFileSync(path.join(cache, "state.json"), "{ not json");
    await wiredRun({ cache, verdict: VERDICT, api, now: new Date(now.getTime() + 60_000) });
    assert.equal(api.texts.length, 2, "an unreadable cache entry withheld a page");
    const future = { schema: "astra.registry.alert-state/1", checks: { [VERDICT.check]: {
      pairs: alertDecision(VERDICT, { checks: {} }, { now }).state.checks[VERDICT.check].pairs,
      first_red: "9999-01-01T00:00:00Z", last_sent: "9999-01-01T00:00:00Z",
    } } };
    fs.writeFileSync(path.join(cache, "state.json"), JSON.stringify(signState(future, KEYED.ASTRA_ALERT_STATE_HMAC_KEY)));
    await wiredRun({ cache, verdict: VERDICT, api, now: new Date(now.getTime() + 120_000) });
    assert.equal(api.texts.length, 3, "a state that says it paged in the future quieted a red verdict");
    // Review of #480: a state planted in the cache by a job without the key.
    // It names this check as paged a minute ago, which would quiet the page.
    const planted = { schema: "astra.registry.alert-state/1", checks: { [VERDICT.check]: {
      pairs: future.checks[VERDICT.check].pairs, first_red: "2026-10-29T03:00:00Z", last_sent: "2026-10-29T03:02:00Z",
    } } };
    for (const [what, doc] of [
      ["unsigned", planted],
      ["signed with another key", signState(planted, "x".repeat(40))],
      ["signed, then edited", { ...signState(planted, KEYED.ASTRA_ALERT_STATE_HMAC_KEY), checks: { ...planted.checks, extra: { pairs: [], first_red: "2026-10-29T03:00:00Z", last_sent: "2026-10-29T03:00:00Z" } } }],
    ]) {
      const before = api.texts.length;
      fs.writeFileSync(path.join(cache, "state.json"), JSON.stringify(doc));
      await wiredRun({ cache, verdict: VERDICT, api, now: new Date(now.getTime() + 180_000) });
      assert.equal(api.texts.length, before + 1, `a forged state (${what}) quieted a red verdict`);
    }
    // The genuine state of the same moment does quiet it: the control.
    fs.writeFileSync(path.join(cache, "state.json"), JSON.stringify(signState(planted, KEYED.ASTRA_ALERT_STATE_HMAC_KEY)));
    const quietBefore = api.texts.length;
    await wiredRun({ cache, verdict: VERDICT, api, now: new Date(Date.parse("2026-10-29T03:05:00Z")) });
    assert.equal(api.texts.length, quietBefore, "a genuinely signed state did not dedupe");
    // With no key in the alert job every red pages, and nothing is saved.
    const noKey = fs.mkdtempSync(path.join(REPO, ".alert-wired-cache-"));
    try {
      const n0 = api.texts.length;
      for (let i = 0; i < 3; i++) await wiredRun({ cache: noKey, verdict: VERDICT, api, now: new Date(now.getTime() + i * 60_000), keyEnv: ONE_GROUP });
      assert.equal(api.texts.length, n0 + 3, "with no signing key a red state was deduplicated");
      assert.equal(fs.existsSync(path.join(noKey, "state.json")), false, "a state was saved with no key to sign it");
      for (let i = 0; i < 2; i++) await wiredRun({ cache: noKey, verdict: VERDICT, api, now: new Date(now.getTime() + i * 60_000), keyEnv: { ...ONE_GROUP, ASTRA_ALERT_STATE_HMAC_KEY: "short" } });
      assert.equal(api.texts.length, n0 + 5, "a key too short to be one deduplicated");
    } finally {
      fs.rmSync(noKey, { recursive: true, force: true });
    }
    // The save job refuses anything but a state document, and keeps the entry it had.
    const post = fs.mkdtempSync(path.join(REPO, ".alert-wired-post-"));
    try {
      sparseCheckout(post);
      compositeLine(post, SAVE_LINE, { ASTRA_ALERT_NEXT_STATE: '{"schema":"something-else","checks":{}}' });
      assert.equal(fs.existsSync(path.join(post, ".astra-alert-state", "state.json")), false, "a forged handoff was saved");
    } finally {
      fs.rmSync(post, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(cache, { recursive: true, force: true });
  }
});

// ── the owner's quiet chat (registry fix No. 2) ─────────────────────────────
//
// The alarm group carried 160 to 206 messages a day in the week to 2026-11-10,
// and the few only the owner can act on drowned in them. With
// ASTRA_ALERT_OWNER_CHAT_ID set, an owner-class page (its check row's
// `owner_codes`) goes there ONLY — first page, daily repeat and "resolved";
// with it unset, nothing at all changes.

console.log("\nthe owner's quiet chat — owner-class alarms there only, everything else where it was\n");

const OWNER = { ...ENV, ASTRA_ALERT_OWNER_CHAT_ID: "-1009" };
const STALE = {
  schema: VERDICT_SCHEMA, check: "run-watchdog", status: "red", codes: ["A_RUN_STALE"],
  run: "https://github.com/minice/astra-registry/actions/runs/43",
};
function chats() {
  const sent = [];
  const fetchImpl = async (url, init) => {
    const b = JSON.parse(init.body);
    sent.push({ chat: b.chat_id, text: b.text });
    return { ok: true, status: 200, json: async () => ({ ok: true, result: { date: 1789_000_000 + sent.length } }) };
  };
  return { sent, fetchImpl, to: () => sent.map((m) => m.chat) };
}

await test("owner chat set: an owner-class page goes to the owner chat ONLY — no alarm chat, no copy", async () => {
  const api = chats();
  const out = await runAlert({ verdict: STALE, env: OWNER, fetchImpl: api.fetchImpl, log: quiet });
  assert.equal(out.code, 0);
  assert.deepEqual(api.to(), ["-1009"], "an owner-class alarm reached the shared chat as well, where it drowns");
  assert.equal(out.delivered_at, rfc3339(1789_000_001), "delivered_at is not the owner chat's own time");
  assert.equal(out.copy_delivered, null);
});

await test("owner chat set: every other page stays in the alarm chat and its copy", async () => {
  const api = chats();
  await runAlert({ verdict: VERDICT, env: OWNER, fetchImpl: api.fetchImpl, log: quiet });
  assert.deepEqual(api.to(), ["-1001", "-1002"], "a page nobody marked owner-class left the shared chat");
});

await test("owner chat set: a page carrying both kinds goes to both, so nobody loses a line", async () => {
  const api = chats();
  const mixed = { ...VERDICT, codes: ["ROLL_45_TRUST_EXPIRES_SOON", "SERVE_85_DRIFT"] };
  await runAlert({ verdict: mixed, env: OWNER, fetchImpl: api.fetchImpl, log: quiet });
  assert.deepEqual(api.to(), ["-1001", "-1009", "-1002"], "a mixed page did not reach the alarm chat, the owner chat and the copy");
  const runway = { ...VERDICT, codes: ["ROLL_45_INDEX_KEY_EXPIRES_SOON"], ids: undefined, hexes: undefined };
  const api2 = chats();
  await runAlert({ verdict: runway, env: OWNER, fetchImpl: api2.fetchImpl, log: quiet });
  assert.deepEqual(api2.to(), ["-1009"], "an index key running out is owner-class through served-set's row");
});

await test("owner chat unset, blank, or the alarm chat itself: every page goes exactly where it went before", async () => {
  for (const env of [ENV, { ...ENV, ASTRA_ALERT_OWNER_CHAT_ID: "  " }, { ...ENV, ASTRA_ALERT_OWNER_CHAT_ID: " -1001 " }]) {
    const api = chats();
    const out = await runAlert({ verdict: STALE, env, fetchImpl: api.fetchImpl, log: quiet });
    assert.equal(out.code, 0);
    assert.deepEqual(api.to(), ["-1001", "-1002"], `with ${JSON.stringify(env.ASTRA_ALERT_OWNER_CHAT_ID)} an owner-class page did not go to the shared chat`);
    assert.equal(out.delivered_at, rfc3339(1789_000_001));
  }
  assert.equal(ownerChat(ENV), null);
  assert.deepEqual(routeOf("run-watchdog", ["A_RUN_STALE"], ENV), { shared: true, owner: false });
});

await test("owner chat set: the daily repeat and `resolved` follow the page to the owner chat, and nowhere else", async () => {
  const dir = fs.mkdtempSync(path.join(REPO, ".alert-owner-test-"));
  try {
    const stateFile = path.join(dir, "state.json");
    const api = chats();
    const env = { ...OWNER, ASTRA_ALERT_STATE_HMAC_KEY: "k".repeat(40) };
    const at = (min) => new Date(Date.parse("2026-11-10T03:00:00Z") + min * 60_000);
    const send = (verdict, min) => runAlert({ verdict, env, ifRed: true, fetchImpl: api.fetchImpl, log: quiet, stateFile, now: at(min) });
    await send(STALE, 0);
    await send(STALE, 10);
    await send(STALE, 24 * 60 + 1);
    await send({ ...STALE, status: "green", codes: undefined }, 24 * 60 + 11);
    assert.deepEqual(api.to(), ["-1009", "-1009", "-1009"], "page, repeat and resolved did not all go to the owner chat alone");
    assert.match(api.sent[2].text, /resolved/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

await test("owner chat set: an owner page that does not reach it fails the run, like the alarm chat's", async () => {
  const fetchImpl = async () => ({ ok: false, status: 500, json: async () => ({}) });
  const out = await runAlert({ verdict: STALE, env: OWNER, fetchImpl, log: quiet });
  assert.equal(out.code, 1);
  assert.equal(out.delivered_at, null);
  assert.match(out.problems.join(""), /owner chat/);
});

await test("the owner class is decided in ONE place, the table, and each of its codes is one a poster really emits", () => {
  assert.equal(OWNER_CODE_PATTERN, CODE_PATTERN, "the table's code grammar and the verdict's differ");
  const marked = CHECKS.filter((c) => c.owner_codes);
  assert.deepEqual(marked.map((c) => c.name).sort(), ["poll-and-sweep", "run-watchdog", "served-set"],
    "the owner class moved; registry fix No. 2 gave it exactly the watchdog, the ROLL-45 runway and the shadow streak");
  // A canary for the coupling: a code renamed at its poster and not here would
  // route nothing, and its alarm would quietly return to the shared chat.
  const sources = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(path.join(REPO, dir), { withFileTypes: true })) {
      const rel = path.join(dir, e.name);
      if (e.isDirectory()) { if (!/node_modules|tests|fixtures|target/.test(e.name)) walk(rel); continue; }
      if (/\.mjs$/.test(e.name) && rel !== path.join("bot", "lib", "alert-checks.mjs")) sources.push(fs.readFileSync(path.join(REPO, rel), "utf8"));
    }
  };
  walk("bot"); walk("tools");
  const all = sources.join("\n");
  for (const c of marked) {
    for (const code of c.owner_codes) assert.ok(all.includes(`"${code}"`), `${c.name}'s owner code ${code} is emitted by nothing in bot/ or tools/`);
  }
  // The alert script routes by the table and names no check or code.
  const script = fs.readFileSync(path.join(REPO, "bot", "alert.mjs"), "utf8");
  for (const c of marked) {
    for (const code of c.owner_codes) assert.ok(!script.includes(code), `bot/alert.mjs names ${code}; the class lives in the table`);
  }
  assert.deepEqual([...ownerCodes("nothing-like-it")], []);
  const bad = (row) => tableProblems([{ ...CHECKS.find((c) => c.name === "run-watchdog"), ...row }]);
  assert.match(bad({ owner_codes: [] }).join(""), /owner_codes is not a non-empty list/);
  assert.match(bad({ owner_codes: ["a sentence"] }).join(""), /owner_codes is not/);
  assert.match(bad({ owner_codes: ["A_RUN_STALE", "A_RUN_STALE"] }).join(""), /twice/);
  assert.match(bad({ party: "probe-host" }).join(""), /owner_codes on a check whose alarms/);
});

/**
 * Runs `fn` with one synthetic registry row in the committed table, as the next
 * check added before its receiver check exists would be listed, and takes it
 * out again. `receiver_pending` is a mechanism with no production row (the
 * last, `run-watchdog`, lost it when its check was created on 2026-12-14), so
 * it is proved on a row of its own: the same code paths, the table's own
 * guards included, with nothing about a real check's receiver assumed.
 */
async function withPendingRow(fn) {
  const row = {
    ...CHECKS.find((c) => c.name === "run-watchdog"),
    name: "synthetic-pending",
    receiver_pending: "create check synthetic-pending on the receiver and store its ping URL as secret ASTRA_DEADMAN_URL_SYNTHETIC_PENDING in environment `alerts`",
  };
  CHECKS.push(row);
  try {
    return await fn(row);
  } finally {
    CHECKS.splice(CHECKS.indexOf(row), 1);
  }
}

await test("receiver_pending: a heartbeat whose receiver check is not created yet says so in the summary and stays green, and posts once the secret exists", async () => {
  const dir = fs.mkdtempSync(path.join(REPO, ".heartbeat-pending-"));
  try {
    await withPendingRow(async (row) => {
      assert.deepEqual(tableProblems(), [], "a row with a receiver_pending sentence is not a sound row");
      const summary = path.join(dir, "summary.md");
      const r = recorder();
      const out = await postHeartbeat({ check: row.name, env: { GITHUB_STEP_SUMMARY: summary }, fetchImpl: r.fetchImpl, log: quiet });
      assert.equal(out.code, 0, "a receiver check the owner has not created turned the step red");
      assert.equal(out.pending, true);
      assert.equal(r.calls.length, 0);
      const said = fs.readFileSync(summary, "utf8");
      assert.match(said, /ASTRA_DEADMAN_URL_SYNTHETIC_PENDING is not set/);
      assert.match(said, /waits on the owner: create check synthetic-pending/);
      const posted = recorder();
      const set = await postHeartbeat({ check: row.name, env: { ASTRA_DEADMAN_URL_SYNTHETIC_PENDING: "https://receiver.example/ping/sp" }, fetchImpl: posted.fetchImpl, log: quiet });
      assert.equal(set.code, 0);
      assert.equal(set.pending, undefined);
      assert.deepEqual(posted.calls.map((c) => c.url), ["https://receiver.example/ping/sp"], "the secret was set and nothing was posted");
      // Every row without the member keeps the rule: a missing secret is red.
      const other = await postHeartbeat({ check: "served-set", env: {}, fetchImpl: recorder().fetchImpl, log: quiet });
      assert.equal(other.code, 1, "receiver_pending leaked to a check whose receiver exists");
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  assert.ok(!findCheck("synthetic-pending"), "the synthetic row stayed in the committed table");
});

await test("run-watchdog: its receiver check exists, so no row is pending and a missing secret is red like every other row's", async () => {
  assert.deepEqual(CHECKS.filter((c) => c.receiver_pending).map((c) => c.name), [],
    "a row waits on the owner again: delete its receiver_pending in the change that follows his act");
  assert.deepEqual(credentials().filter((c) => c.pending), [], "the reach assertion lists a pending credential");
  const r = recorder();
  const out = await postHeartbeat({ check: "run-watchdog", env: {}, fetchImpl: r.fetchImpl, log: quiet });
  assert.equal(out.code, 1, "run-watchdog without its secret is green, so a lost secret hides a watchdog that never pings");
  assert.match(out.problems.join("\n"), /ASTRA_DEADMAN_URL_RUN_WATCHDOG is not set/);
  assert.equal(r.calls.length, 0);
  const set = await postHeartbeat({ check: "run-watchdog", env: { ASTRA_DEADMAN_URL_RUN_WATCHDOG: "https://receiver.example/ping/wd" }, fetchImpl: r.fetchImpl, log: quiet });
  assert.equal(set.code, 0);
  assert.deepEqual(r.calls.map((c) => c.url), ["https://receiver.example/ping/wd"]);
  assert.ok(alertsEnvironmentSecrets().includes("ASTRA_DEADMAN_URL_RUN_WATCHDOG"), "the owner's act is missing from the list environment `alerts` is built from");
});

await test("review of #506 S3: an owner chat that fails after the alarm chat got the page does not re-page the alarm chat every run", async () => {
  const dir = fs.mkdtempSync(path.join(REPO, ".alert-owner-s3-"));
  try {
    const stateFile = path.join(dir, "state.json");
    const env = { ...OWNER, ASTRA_ALERT_COPY_CHAT_ID: undefined, ASTRA_ALERT_STATE_HMAC_KEY: "k".repeat(40) };
    const sent = [];
    let ownerUp = false;
    const fetchImpl = async (url, init) => {
      const b = JSON.parse(init.body);
      if (b.chat_id === "-1009" && !ownerUp) return { ok: false, status: 400, json: async () => ({ ok: false }) };
      sent.push(b.chat_id);
      return { ok: true, status: 200, json: async () => ({ ok: true, result: { date: 1789_000_000 } }) };
    };
    const mixed = { ...VERDICT, codes: ["ROLL_45_TRUST_EXPIRES_SOON", "SERVE_85_DRIFT"], ids: undefined, hexes: undefined };
    const at = (min) => new Date(Date.parse("2026-11-10T03:00:00Z") + min * 60_000);
    const send = (verdict, min) => runAlert({ verdict, env, ifRed: true, fetchImpl, log: quiet, stateFile, now: at(min) });
    const first = await send(mixed, 0);
    assert.equal(first.code, 1, "an owner page that did not arrive is still a red run");
    assert.equal(first.state_changed, true, "the alarm chat's pairs were not saved, so the save job carries nothing");
    for (let i = 1; i <= 5; i++) assert.equal((await send(mixed, i * 10)).code, 1);
    assert.deepEqual(sent, ["-1001"], "the alarm group got the same page again on every run the owner chat was broken");
    ownerUp = true;
    const healed = await send(mixed, 60);
    assert.equal(healed.code, 0);
    assert.deepEqual(sent, ["-1001", "-1009"], "once the owner chat works, the owner page goes to it alone");
    await send(mixed, 70);
    assert.equal(sent.length, 2, "the healed state paged again");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

await test("review of #506 S7: an owner chat that is the COPY chat is refused, with a warning, and routing is today's", async () => {
  const env = { ...ENV, ASTRA_ALERT_OWNER_CHAT_ID: " -1002 " };
  assert.equal(ownerChat(env), null);
  assert.match(ownerChatRefusal(env), /is the copy chat/);
  assert.equal(ownerChatRefusal(OWNER), null);
  const api = chats();
  const warned = [];
  const out = await runAlert({ verdict: STALE, env, fetchImpl: api.fetchImpl, log: { log: () => {}, error: (l) => warned.push(l) } });
  assert.equal(out.code, 0);
  assert.deepEqual(api.to(), ["-1001", "-1002"], "an owner chat equal to the copy chat changed where the page went");
  assert.ok(warned.some((l) => /^::warning::.*copy chat/.test(l)), "the refusal was not said");
});

await test("review of #506 S4: reach-assertion skips a receiver_pending credential with a warning and still posts the rest", async () => {
  await withPendingRow(async (row) => {
    // `reachEnv` fills every credential the table names, the synthetic one too.
    const without = (secret) => { const { env } = reachEnv(); delete env[secretName(row.name)]; delete env[secret]; return env; };
    const env = without(null);
    const out = await reach({ env, fetchImpl: reachReceiver().fetchImpl });
    assert.ok(!out.codes.includes("REACH_CREDENTIAL_NOT_ONE_CHECK"), `a check the owner has not created turned reach red: ${out.codes}`);
    assert.ok(out.posts > 0, "nothing was posted, so one pending check held back every other credential");
    assert.ok(out.lines.some((l) => /^warn {2}ASTRA_DEADMAN_URL_SYNTHETIC_PENDING .*waits on the owner/.test(l)));
    const other = without("ASTRA_DEADMAN_URL_SIGNER");
    assert.ok((await reach({ env: other, fetchImpl: reachReceiver().fetchImpl })).codes.includes("REACH_CREDENTIAL_NOT_ONE_CHECK"),
      "a missing credential of a check that exists stopped being red");
  });
});

await test("run-watchdog: reach-assertion is red without its credential, like every other row's", async () => {
  const { env } = reachEnv();
  assert.ok(env.ASTRA_DEADMAN_URL_RUN_WATCHDOG, "the credential list no longer holds run-watchdog's");
  delete env.ASTRA_DEADMAN_URL_RUN_WATCHDOG;
  const out = await reach({ env, fetchImpl: reachReceiver().fetchImpl });
  assert.ok(out.codes.includes("REACH_CREDENTIAL_NOT_ONE_CHECK"), `run-watchdog's missing credential is not red: ${out.codes}`);
  assert.ok(out.lines.some((l) => /^RED {3}ASTRA_DEADMAN_URL_RUN_WATCHDOG .*is not set/.test(l)), out.lines.join("\n"));
});

console.log("\nthe run watchdog's alarms: run ids are pairs, and every code it raises is the owner's\n");

await test("run-watchdog: a new stale run id pages while an old red without ids stands in the state (2026-12-14)", async () => {
  const state = { schema: "astra.registry.alert-state/1", checks: { "run-watchdog": { pairs: ["A_RUN_STALE|"], first_red: "2026-11-23T13:18:33Z", last_sent: "2026-12-14T10:26:16Z" } } };
  const now = new Date("2026-12-14T23:30:00Z");
  assert.equal(alertDecision(STALE, state, { now }).act, "quiet", "the same codes and no id: the same red");
  const held = { ...STALE, codes: ["A_RUN_STALE", "A_SIGNER_GATE_HELD"], ids: ["49413588128"] };
  assert.deepEqual(verdictProblems(held), [], "a run id is an id this channel carries");
  const d = alertDecision(held, state, { now });
  assert.equal(d.act, "page");
  assert.deepEqual(d.fresh, ["A_RUN_STALE|49413588128", "A_SIGNER_GATE_HELD|49413588128"]);
  const again = alertDecision(held, d.state, { now: new Date(now.getTime() + 600_000) });
  assert.equal(again.act, "quiet", "and the same run ten minutes later is the same red");
  assert.equal(alertDecision({ ...held, ids: ["49413588129"] }, d.state, { now }).act, "page", "another run is a new pair");
});

await test("run-watchdog: every code tools/run-watchdog.mjs raises is owner-class and in the runbook's table", async () => {
  const { alarmCodes } = await import("../../tools/run-watchdog.mjs");
  const raised = alarmCodes({ stale: [{ id: 1 }], silentWorkflows: [{ workflow: "x" }], held: [{ id: 2 }] });
  assert.deepEqual(raised, ["A_RUN_STALE", "A_WORKFLOW_SILENT", "A_SIGNER_GATE_HELD"]);
  const row = CHECKS.find((c) => c.name === "run-watchdog");
  assert.deepEqual([...row.owner_codes].sort(), [...raised].sort(), "owner_codes and the codes the watchdog raises disagree");
  const table = fs.readFileSync(path.join(REPO, "docs", "RUNBOOK.md"), "utf8").split("\n").find((l) => l.startsWith("| `run-watchdog` |")) ?? "";
  for (const c of raised) assert.ok(table.includes(`\`${c}\``), `docs/RUNBOOK.md's owner table lacks ${c}`);
  assert.deepEqual(routeOf("run-watchdog", ["A_SIGNER_GATE_HELD"], OWNER), { shared: false, owner: true });
});

console.log("\na run that cannot save the state (2026-12-15): no repeat, no resolved, but a first red and a new id still page\n");

await test("saves: false quiets the 24-hour repeat and \"resolved\", and nothing else", async () => {
  const stuck = { schema: "astra.registry.alert-state/1", checks: { "run-watchdog": { pairs: ["A_RUN_STALE|", "A_WORKFLOW_SILENT|"], first_red: "2026-11-23T13:18:33Z", last_sent: "2026-12-14T10:26:16Z" } } };
  const red = { ...STALE, codes: ["A_RUN_STALE", "A_WORKFLOW_SILENT"] };
  const now = new Date("2026-12-15T16:24:49Z");
  assert.equal(alertDecision(red, stuck, { now }).act, "page", "a run that can save repeats after 24 hours");
  const q = alertDecision(red, stuck, { now, saves: false });
  assert.equal(q.act, "quiet");
  assert.equal(q.changed, false);
  assert.match(q.why, /cannot save the alert state/);
  const empty = { schema: "astra.registry.alert-state/1", checks: {} };
  assert.equal(alertDecision(red, empty, { now, saves: false }).act, "page", "a first red pages, saved or not");
  const fresh = alertDecision({ ...red, ids: ["49413588128"] }, stuck, { now, saves: false });
  assert.equal(fresh.act, "page", "a new id pages, saved or not");
  const green = { ...STALE, status: "green", codes: undefined };
  delete green.codes;
  assert.equal(alertDecision(green, stuck, { now }).act, "resolve");
  assert.equal(alertDecision(green, stuck, { now, saves: false }).act, "quiet", "a resolved it cannot save would be sent on every green run");
});

await test("the alert action hands --state-unsaved on only for state-saves: false, and only with a state", async () => {
  const src = fs.readFileSync(path.join(REPO, ".github", "actions", "alert", "action.yml"), "utf8");
  assert.match(src, /\n  state-saves:\n[\s\S]*?default: 'true'\n/);
  assert.match(src, /ASTRA_ALERT_STATE_SAVES: \$\{\{ inputs\.state-saves \}\}/);
  const block = /if \[ -n "\$\{ASTRA_ALERT_STATE:-\}" \]; then\n([\s\S]*?)\n {8}fi\n/.exec(src)[1];
  assert.match(block, /if \[ "\$\{ASTRA_ALERT_STATE_SAVES:-true\}" = false \]; then state_args\+=\(--state-unsaved\); fi/);
  const cli = fs.readFileSync(path.join(REPO, "bot", "alert.mjs"), "utf8");
  assert.match(cli, /a === "--state-unsaved"\) args\.stateUnsaved = true/);
  assert.match(cli, /stateSaves: !args\.stateUnsaved/);
});

console.log("\nreview of 0bd7de6c, 2: while a code stays red its pairs are kept, so an id that comes and goes pages once\n");

await test("a pair that flips between `CODE|` and `CODE|<id>` pages once per red stretch, not at every flip", async () => {
  let state = { schema: "astra.registry.alert-state/1", checks: {} };
  let t = new Date("2026-12-15T12:00:00Z").getTime();
  const step = (verdict) => {
    const d = alertDecision(verdict, state, { now: new Date((t += 600_000)) });
    if (d.changed) state = d.state;
    return d.act;
  };
  const withId = { ...STALE, ids: ["49413588128"] };
  assert.equal(step(withId), "page", "first red");
  assert.equal(step(STALE), "page", "the id-less pair is new once");
  assert.equal(step(withId), "quiet", "the id came back: kept, so not new");
  assert.equal(step(STALE), "quiet", "and the id-less one again: kept too");
  assert.deepEqual(state.checks["run-watchdog"].pairs, ["A_RUN_STALE|", "A_RUN_STALE|49413588128"]);
  assert.equal(step({ ...STALE, ids: ["49413588129"] }), "page", "a truly new id still pages");
  // A code that went green drops its pairs: back to red, it pages again.
  const silentOnly = { ...STALE, codes: ["A_WORKFLOW_SILENT"] };
  assert.equal(step(silentOnly), "page");
  assert.deepEqual(state.checks["run-watchdog"].pairs, ["A_WORKFLOW_SILENT|"], "A_RUN_STALE is not red now, so its pairs are gone");
  assert.equal(step({ ...withId, codes: ["A_RUN_STALE", "A_WORKFLOW_SILENT"] }), "page", "A_RUN_STALE red again is new again");
});

await test("the kept pairs are bounded, and this verdict's pairs are always among them", async () => {
  const prior = Array.from({ length: 400 }, (_, i) => `A_RUN_STALE|${1000 + i}`);
  const state = { schema: "astra.registry.alert-state/1", checks: { "run-watchdog": { pairs: prior, first_red: "2026-12-15T00:00:00Z", last_sent: "2026-12-15T00:00:00Z" } } };
  const d = alertDecision({ ...STALE, ids: ["7"] }, state, { now: new Date("2026-12-15T01:00:00Z") });
  assert.equal(d.act, "page");
  const saved = d.state.checks["run-watchdog"].pairs;
  assert.equal(saved.length, 200);
  assert.ok(saved.includes("A_RUN_STALE|7"));
});

await test("at the verdict's maximum size (40 codes x (40 ids + 40 hexes)) every current pair is saved, and the next run is quiet", async () => {
  const codes = Array.from({ length: 40 }, (_, i) => `A_CODE_${i}`);
  const ids = Array.from({ length: 40 }, (_, i) => String(49413588100 + i));
  const hexes = Array.from({ length: 40 }, (_, i) => i.toString(16).padStart(2, "0").repeat(20));
  const big = { ...STALE, codes, ids, hexes };
  assert.deepEqual(verdictProblems(big), [], "the largest verdict the channel carries");
  const prior = Array.from({ length: 300 }, (_, i) => `A_CODE_0|${1000 + i}`);
  const state = { schema: "astra.registry.alert-state/1", checks: { "run-watchdog": { pairs: prior, first_red: "2026-12-15T00:00:00Z", last_sent: "2026-12-15T00:00:00Z" } } };
  const first = alertDecision(big, state, { now: new Date("2026-12-15T01:00:00Z") });
  assert.equal(first.act, "page");
  const saved = first.state.checks["run-watchdog"].pairs;
  assert.equal(first.fresh.length, 40 * 80);
  for (const p of first.fresh) assert.ok(saved.includes(p), `${p} was paged and not saved`);
  assert.equal(saved.length, 40 * 80, "no room is left for earlier pairs, and none is taken from the current ones");
  const second = alertDecision(big, first.state, { now: new Date("2026-12-15T01:10:00Z") });
  assert.equal(second.act, "quiet", "the same verdict ten minutes later pages nothing");
  // Beside a small verdict the earlier pairs fill up to the cap.
  const small = alertDecision({ ...STALE, codes: ["A_CODE_0"], ids: ["7"] }, state, { now: new Date("2026-12-15T01:00:00Z") });
  assert.equal(small.state.checks["run-watchdog"].pairs.length, 200);
});

console.log(`\n${failures === 0 ? "PASS" : "FAIL"}  bot/tests/alert.test.mjs, ${failures} failed`);
if (failures) process.exit(1);
