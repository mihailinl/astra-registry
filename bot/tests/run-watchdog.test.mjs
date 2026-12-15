// tools/run-watchdog.mjs: does a run hang, or has a workflow gone quiet?
//
// On 2026-11-05 a `Moderation coverage` run's `alert` job never got a runner,
// held the workflow's concurrency group, and the canary was dark for five days
// with nothing watching run age. What is held here: AGE decides what is stale
// (never status: a healthy running run reports `queued`), the six runs GitHub
// will neither cancel nor delete are said once and never counted, silence is
// per workflow against bounds that cannot drift from the crons, and the exit
// code is red exactly when somebody has to look.
//
// OUTSIDE TRUST-31's set, with the tool, its data and its workflow.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

import { alertDecision } from "../alert.mjs";
import { verdictProblems } from "../lib/alert-verdict.mjs";
import {
  alarmCodes, alarmIds, cancelDecision, classify, GATE_JOB, gateSuspects, readTrust31Verdict, SIGNER_PATH, TRUST31_VERDICT_SCHEMA, cronMaxGapMinutes, cronsOf, exitCode, fetchLastSuccess, fetchUnfinished, loadData, main,
  render, runAgeMinutes, silent, UNFINISHED,
} from "../../tools/run-watchdog.mjs";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const NOW = new Date("2026-11-10T12:00:00Z");
const ago = (min) => new Date(NOW.getTime() - min * 60_000).toISOString();
const run = (over) => ({ id: 1, name: "Moderation coverage", status: "queued", event: "schedule", created_at: ago(5), run_started_at: ago(5), run_attempt: 1, html_url: "https://github.com/x/y/actions/runs/1", ...over });
const data = loadData();
const opts = { ghostIds: new Set(data.ghosts.map((g) => g.id)), staleMinutes: data.stale_minutes, now: NOW };

test("a young queued run is not stale, and a young one in progress is not either", () => {
  const r = classify([run({ status: "queued", created_at: ago(29) }), run({ id: 2, status: "in_progress", created_at: ago(29) })], opts);
  assert.deepEqual(r.stale, []);
  assert.equal(r.young.length, 2);
});

test("age decides, never status: every unfinished status goes stale at 31 minutes", () => {
  for (const status of UNFINISHED) {
    const r = classify([run({ status, created_at: ago(31), run_started_at: ago(31) })], opts);
    assert.equal(r.stale.length, 1, `${status} at 31 minutes is stale`);
  }
  assert.deepEqual(classify([run({ status: "completed", created_at: ago(9999) })], opts).stale, [], "finished runs are never stale");
  assert.equal(classify([run({ status: "queued", created_at: ago(30.5) })], opts).stale.length, 1);
});

test("an in_progress run counts from when it started, a later attempt from the attempt", () => {
  assert.equal(Math.round(runAgeMinutes(run({ status: "in_progress", created_at: ago(300), run_started_at: ago(10) }), NOW)), 10);
  assert.equal(Math.round(runAgeMinutes(run({ status: "queued", created_at: ago(300), run_started_at: ago(10), run_attempt: 2 }), NOW)), 10);
  assert.equal(Math.round(runAgeMinutes(run({ status: "queued", created_at: ago(300), run_started_at: ago(10), run_attempt: 1 }), NOW)), 300);
});

test("the eleven known ghosts are reported once as ghosts and are never stale", () => {
  assert.equal(data.ghosts.length, 11);
  const ghosts = data.ghosts.map((g) => run({ id: g.id, name: g.workflow, created_at: g.created_at, run_started_at: g.created_at, status: "in_progress" }));
  const stranger = run({ id: 99, created_at: ago(60) });
  const r = classify([...ghosts, stranger], opts);
  assert.equal(r.ghosts.length, 11);
  assert.deepEqual(r.stale.map((s) => s.id), [99]);
  const text = render({ ...r, silentWorkflows: [], staleMinutes: 30, now: NOW });
  assert.match(text, /Known ghosts[^\n]*nothing to do/);
  assert.equal(text.match(/#42066476714/g).length, 1, "each ghost once");
  assert.equal(exitCode({ stale: [], silentWorkflows: [] }), 0, "ghosts alone are green");
});

test("this run itself is never judged", () => {
  assert.deepEqual(classify([run({ id: 5, created_at: ago(90) })], { ...opts, selfRunId: 5 }).stale, []);
});

test("silence: per workflow, against its own bound, and 'never' is silent", () => {
  const silence = [{ workflow: "A", max_minutes: 60 }, { workflow: "B", max_minutes: 90 }, { workflow: "C", max_minutes: 60 }];
  const last = new Map([["A", ago(59)], ["B", ago(91)], ["C", null]]);
  const out = silent(silence, last, NOW);
  assert.deepEqual(out.map((s) => s.workflow), ["B", "C"]);
  assert.equal(out[0].minutes, 91);
  assert.equal(out[1].minutes, null);
  assert.deepEqual(silent(silence, new Map([["A", ago(1)], ["B", ago(1)], ["C", ago(1)]]), NOW), []);
});

test("the bounds are in minutes: a day is not 36 minutes and 36 hours is not 36", () => {
  const daily = data.silence.find((w) => w.workflow === "Asset check");
  assert.equal(daily.max_minutes, 36 * 60);
  assert.deepEqual(silent([daily], new Map([["Asset check", ago(35 * 60)]]), NOW), []);
  assert.equal(silent([daily], new Map([["Asset check", ago(37 * 60)]]), NOW).length, 1);
});

test("the verdict text says what is red and what to do", () => {
  const text = render({
    stale: [{ id: 7, name: "Moderation coverage", status: "queued", event: "workflow_run", minutes: 95, url: "https://github.com/x/y/actions/runs/7" }],
    ghosts: [], young: [], staleMinutes: 30, now: NOW,
    silentWorkflows: [{ workflow: "Signer", minutes: 800, max_minutes: 720 }, { workflow: "Detectors", minutes: null, max_minutes: 720 }],
  });
  assert.match(text, /## Run watchdog: RED/);
  assert.match(text, /1 STALE run\(s\)[^\n]*30 min/);
  assert.match(text, /- Moderation coverage #7 \(workflow_run\): queued for 95 min https:\/\/github.com\/x\/y\/actions\/runs\/7/);
  assert.match(text, /- Signer: last success 13\.3 h ago, bound 12 h/);
  assert.match(text, /- Detectors: no successful run found/);
  assert.match(text, /RUNBOOK\.md, "A run that hangs"/);
  assert.match(render({ stale: [], ghosts: [], young: [], silentWorkflows: [], staleMinutes: 30, now: NOW }), /Run watchdog: green/);
});

test("exit is non-zero when anything is stale or silent, zero otherwise; the alarm names both", () => {
  const stale = [{ id: 1 }], sil = [{ workflow: "x" }];
  assert.equal(exitCode({ stale, silentWorkflows: [] }), 1);
  assert.equal(exitCode({ stale: [], silentWorkflows: sil }), 1);
  assert.equal(exitCode({ stale: [], silentWorkflows: [] }), 0);
  assert.deepEqual(alarmCodes({ stale, silentWorkflows: sil }), ["A_RUN_STALE", "A_WORKFLOW_SILENT"]);
  assert.deepEqual(alarmCodes({ stale: [], silentWorkflows: [] }), []);
});

test("main, against a fake gh: a stale run is red and says so in the summary and the outputs", async () => {
  const calls = [];
  const exec = (_gh, args) => {
    const url = args[1];
    calls.push(url);
    if (url.includes("/actions/workflows/")) return JSON.stringify({ total_count: 1, workflow_runs: [{ updated_at: ago(5) }] });
    if (url.includes("status=queued")) return JSON.stringify({ total_count: 1, workflow_runs: [run({ id: 42, created_at: ago(120) })] });
    return JSON.stringify({ total_count: 0, workflow_runs: [] });
  };
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "wd-"));
  const summary = path.join(dir, "summary.md"), output = path.join(dir, "out.txt");
  let printed = "";
  const code = await main([], { GITHUB_STEP_SUMMARY: summary, GITHUB_OUTPUT: output, GITHUB_REPOSITORY: "o/r" }, { exec, now: NOW, write: (s) => { printed += s; } });
  assert.equal(code, 1);
  assert.match(fs.readFileSync(summary, "utf8"), /1 STALE run\(s\)/);
  assert.equal(fs.readFileSync(output, "utf8"), "status=red\ncodes=A_RUN_STALE\nids=42\nheld=\n");
  assert.equal(printed, fs.readFileSync(summary, "utf8"));
  assert.equal(calls.filter((u) => u.includes("/actions/runs?status=")).length, UNFINISHED.length);
  assert.ok(calls.every((u) => u.startsWith("repos/o/r/")), "asks the repository it runs in");
});

test("a reconstructed past instant asks for successes created before it", () => {
  const seen = [];
  fetchLastSuccess("o/r", [{ workflow: "W", file: "w.yml" }], (_g, a) => { seen.push(a[1]); return JSON.stringify({ workflow_runs: [] }); }, new Date("2026-11-08T12:00:00Z"));
  assert.match(seen[0], /created=<2026-11-08T12:00:00Z/);
  assert.equal(fetchUnfinished("o/r", () => JSON.stringify({ total_count: 0, workflow_runs: [] })).runs.length, 0);
});

// ── the canary: a changed cron without a changed bound fails ────────────────

const workflowFile = (f) => fs.readFileSync(path.join(ROOT, ".github", "workflows", f), "utf8");

test("cron arithmetic: the longest gap a schedule leaves", () => {
  assert.equal(cronMaxGapMinutes("3-59/10 * * * *"), 10);
  assert.equal(cronMaxGapMinutes("*/15 * * * *"), 15);
  assert.equal(cronMaxGapMinutes("7,22,37,52 * * * *"), 15);
  assert.equal(cronMaxGapMinutes("23 * * * *"), 60);
  assert.equal(cronMaxGapMinutes("23 3 * * *"), 1440);
  assert.equal(cronMaxGapMinutes("23 9 * * 1"), 7 * 1440);
  assert.deepEqual(cronsOf("on:\n  schedule:\n    - cron: \"23 3 * * *\"\n    #   - cron: '1 1 * * *'\n    - cron: '*/10 * * * *' # note\n"), ["23 3 * * *", "*/10 * * * *"]);
});

test("every watched workflow's crons are the ones its bound was set against, and the bound leaves room", () => {
  for (const w of data.silence) {
    const crons = cronsOf(workflowFile(w.file));
    assert.deepEqual(crons, w.crons, `${w.file} schedules ${JSON.stringify(crons)} and tools/run-watchdog-data.mjs bounds it against ${JSON.stringify(w.crons)}: change the bound with the cron`);
    const gap = Math.max(...crons.map(cronMaxGapMinutes));
    assert.ok(w.max_minutes >= 1.5 * gap, `${w.workflow}: ${w.max_minutes} min is under 1.5 x its cron's longest gap of ${gap} min`);
    assert.match(workflowFile(w.file), new RegExp(`^name: ${w.workflow.replace(/[()]/g, "\\$&")}\\s*$`, "m"), `${w.file} is not named ${w.workflow}`);
  }
});

test("no scheduled workflow escapes the watchdog without a reason", () => {
  const listed = new Set([...data.silence.map((w) => w.file), ...data.unwatched.map((w) => w.file), "run-watchdog.yml"]);
  for (const f of fs.readdirSync(path.join(ROOT, ".github", "workflows")).filter((n) => n.endsWith(".yml"))) {
    if (cronsOf(workflowFile(f)).length === 0) continue;
    assert.ok(listed.has(f), `${f} has a cron and no bound in tools/run-watchdog-data.mjs (silence) or reason (unwatched)`);
  }
  for (const u of data.unwatched) assert.ok(u.why.length > 20);
});

test("the watchdog's own workflow: its triggers, permissions, timeout, concurrency and alarm", () => {
  const src = workflowFile("run-watchdog.yml");
  assert.deepEqual(cronsOf(src), ["*/10 * * * *"]);
  assert.match(src, /workflow_run:\n\s+workflows: \[[^\]]*\]\n\s+types: \[completed\]/);
  assert.match(src, /^permissions:\n  actions: read\n  contents: read\n/m);
  assert.match(src, /concurrency:\n  group: run-watchdog\n  cancel-in-progress: true/);
  const watched = /workflows: \[([^\]]*)\]/.exec(src)[1].split(",").map((s) => s.trim().replace(/^'|'$/g, ""));
  assert.ok(!watched.includes("Run watchdog"), "it must not wake itself");
  for (const name of watched) assert.ok(fs.readdirSync(path.join(ROOT, ".github", "workflows")).some((f) => new RegExp(`^name: ${name.replace(/[()]/g, "\\$&")}\\s*$`, "m").test(workflowFile(f))), `no workflow is named ${name}`);
  const verdictJob = /\n  watchdog:\n([\s\S]*?)\n  alert-state:/.exec(src)[1];
  assert.match(verdictJob, /timeout-minutes: 5/);
  assert.doesNotMatch(verdictJob, /environment:|secrets\./, "the verdict job needs nothing from environment alerts, or it could hang like what it watches");
  const alertJob = /\n  alert:\n([\s\S]*?)\n  alert-save:/.exec(src)[1];
  assert.match(alertJob, /environment: alerts/);
  assert.match(alertJob, /needs: \[watchdog, alert-state\]/);
});

test("the data file's ghosts are numbers and the stale bound is thirty minutes", () => {
  assert.equal(data.stale_minutes, 30);
  assert.ok(data.ghosts.every((g) => Number.isInteger(g.id) && g.workflow && g.created_at));
  assert.equal(new Set(data.ghosts.map((g) => g.id)).size, data.ghosts.length);
});

test("a ghost nobody asked GitHub to cancel is named as not cancelled yet, never as nothing to do", () => {
  const untried = data.ghosts.filter((g) => g.cancel_tried === false);
  assert.equal(untried.length, 5, "the five 2026-12-07 incident runs carry cancel_tried: false");
  const runs = data.ghosts.map((g) => run({ id: g.id, name: g.workflow, created_at: g.created_at, run_started_at: g.created_at, status: "queued" }));
  const r = classify(runs, { ...opts, untriedIds: new Set(untried.map((g) => g.id)) });
  assert.equal(r.ghosts.length, data.ghosts.length);
  assert.deepEqual(r.stale, [], "a listed ghost is still never stale");
  const text = render({ ...r, silentWorkflows: [], staleMinutes: 30, now: NOW });
  const nothing = text.split("\n").find((l) => l.startsWith("Known ghosts")) ?? "";
  const notYet = text.split("\n").find((l) => l.startsWith("Stuck and not cancelled yet")) ?? "";
  for (const g of untried) {
    assert.ok(notYet.includes(`#${g.id}`), `#${g.id} is not named as not cancelled yet`);
    assert.ok(!nothing.includes(`#${g.id}`), `#${g.id} is told as nothing to do`);
  }
  assert.match(notYet, /gh run cancel <id>/);
  assert.ok(nothing.includes("#42066476714"), "a refused ghost left the known-ghosts line");
});

// ── the ids: a new stale run is a new alarm pair ────────────────────────────

test("the alarm ids are the stale runs' ids, digits only, at most forty", () => {
  assert.deepEqual(alarmIds({ stale: [{ id: 7 }, { id: 49413588128 }, { id: 7 }] }), ["7", "49413588128"]);
  assert.deepEqual(alarmIds({ stale: [] }), []);
  assert.equal(alarmIds({ stale: Array.from({ length: 50 }, (_, i) => ({ id: i + 1 })) }).length, 40);
});

/** The workflow's own `The verdict this run reached` step, run by bash with these outputs. */
function verdictStep({ status, codes = "", ids = "" }) {
  const src = workflowFile("run-watchdog.yml");
  const step = /- name: The verdict this run reached\n([\s\S]*?)\n      - uses: \.\/\.github\/actions\/alert\n/.exec(src)[1];
  const body = /run: \|\n([\s\S]*)$/.exec(step)[1].split("\n").map((l) => l.replace(/^ {10}/, "")).join("\n")
    .replace("${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}", "https://github.com/o/r/actions/runs/9");
  assert.doesNotMatch(body, /\$\{\{/, "every expression in the step is substituted");
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "wd-verdict-"));
  execFileSync("bash", ["-c", body], { cwd: dir, env: { PATH: process.env.PATH, STATUS: status, CODES: codes, IDS: ids }, stdio: ["ignore", "ignore", "pipe"] });
  return JSON.parse(fs.readFileSync(path.join(dir, "verdict.json"), "utf8"));
}

test("the alert job's verdict carries the run ids, and the channel's validator takes them", () => {
  const v = verdictStep({ status: "red", codes: "A_RUN_STALE", ids: "49413588128,47899536312" });
  assert.deepEqual(v.ids, ["49413588128", "47899536312"]);
  assert.deepEqual(verdictProblems(v), []);
  assert.equal(verdictStep({ status: "red", codes: "A_RUN_STALE" }).ids, undefined, "no ids, no member");
  assert.equal(verdictStep({ status: "green", ids: "1" }).ids, undefined, "a green verdict carries none");
  const bad = verdictStep({ status: "red", codes: "A_RUN_STALE", ids: "1,$(id)" });
  assert.equal(bad.ids, undefined, "a list that is not digits is dropped");
  assert.deepEqual(bad.codes, ["A_RUN_STALE"], "and the codes still page");
});

test("a new stale run pages while an old red with no id is in the state (2026-12-14)", () => {
  const state = { schema: "astra.registry.alert-state/1", checks: { "run-watchdog": { pairs: ["A_RUN_STALE|", "A_WORKFLOW_SILENT|"], first_red: "2026-11-23T13:18:33Z", last_sent: "2026-12-14T10:26:16Z" } } };
  const at = { now: new Date("2026-12-14T23:30:00Z") };
  const before = verdictStep({ status: "red", codes: "A_RUN_STALE,A_WORKFLOW_SILENT" });
  assert.equal(alertDecision(before, state, at).act, "quiet", "without ids, the held Signer was the same red");
  const after = verdictStep({ status: "red", codes: "A_RUN_STALE,A_WORKFLOW_SILENT", ids: "49413588128" });
  const d = alertDecision(after, state, at);
  assert.equal(d.act, "page");
  assert.ok(d.fresh.includes("A_RUN_STALE|49413588128"));
});

// ── A_SIGNER_GATE_HELD: a Signer the TRUST-31 gate will never release ───────

const HELD_SHA = "1b0bbe0130872eceaf2b2014718cb5e50504a227";
const MAIN_SHA = "36adef84fe58e44cc457a463304f18152286d116";
const HELD_ID = 49413588128;

/**
 * A fake GitHub and a fake verdict service, as on 2026-12-15: Signer
 * 49413588128 at 1b0bbe01 waits on `publish` (root not acknowledged), main's
 * head 36adef84 is acknowledged. `over` changes one thing; `calls` and `posts`
 * record what was asked.
 */
function world(over = {}) {
  const w = {
    run: { id: HELD_ID, name: "Signer", path: SIGNER_PATH, status: "waiting", event: "schedule", head_sha: HELD_SHA, created_at: ago(17 * 60), run_started_at: ago(17 * 60), run_attempt: 1, html_url: `https://github.com/o/r/actions/runs/${HELD_ID}` },
    reread: null, // the run as the read immediately before the cancel sees it
    environments: ["publish"],
    pendingFails: false,
    mainSha: MAIN_SHA,
    mainFails: false,
    verdicts: { [HELD_SHA]: false, [MAIN_SHA]: true }, // sha -> root_acknowledged, or a function (sha) -> {status, text} / throws
    postFails: false,
    jobCreated: undefined, // the `publish` job's created_at; the run's created_at when unset
    jobsFail: false,
    signerRuns: [], // other sign.yml runs, as {id, status}
    signerReadFails: false,
    dispatchFails: false,
    ...over,
  };
  w.calls = [];
  w.posts = [];
  let runReads = 0;
  w.exec = (_gh, args) => {
    if (args[1] === "-X") {
      w.posts.push(args.slice(1));
      if (args[3].endsWith("/dispatches") && w.dispatchFails) throw new Error("HTTP 422");
      if (args[3].endsWith("/cancel") && w.postFails) throw new Error("HTTP 409: Cannot cancel");
      return "";
    }
    const url = args[1];
    w.calls.push(url);
    if (url.endsWith("/pending_deployments")) {
      if (w.pendingFails) throw new Error("HTTP 502");
      return JSON.stringify(w.environments.map((name) => ({ environment: { name }, wait_timer: 0, reviewers: [] })));
    }
    if (/\/actions\/runs\/[0-9]+\/jobs\?per_page=100$/.test(url)) {
      if (w.jobsFail) throw new Error("HTTP 502");
      return JSON.stringify({ total_count: 2, jobs: [{ name: "alert-state", created_at: w.run.created_at }, { name: "publish", status: "waiting", created_at: w.jobCreated ?? w.run.created_at }] });
    }
    if (/\/actions\/workflows\/sign\.yml\/runs\?status=(pending|queued|requested|waiting|in_progress)&/.test(url)) {
      if (w.signerReadFails) throw new Error("HTTP 500");
      const status = /status=([a-z_]+)/.exec(url)[1];
      return JSON.stringify({ total_count: 0, workflow_runs: w.signerRuns.filter((r) => r.status === status) });
    }
    if (url.endsWith("/commits/main")) {
      if (w.mainFails) throw new Error("HTTP 500");
      return JSON.stringify({ sha: w.mainSha });
    }
    if (/\/actions\/runs\/[0-9]+$/.test(url)) {
      runReads += 1;
      return JSON.stringify(runReads > 1 && w.reread ? w.reread : w.run);
    }
    if (url.includes("/actions/workflows/")) return JSON.stringify({ total_count: 1, workflow_runs: [{ updated_at: ago(5) }] });
    if (url.includes(`status=${w.run.status}&`)) return JSON.stringify({ total_count: 1, workflow_runs: [w.run] });
    return JSON.stringify({ total_count: 0, workflow_runs: [] });
  };
  w.fetch = async (url) => {
    const sha = new URL(url).searchParams.get("sha");
    const v = w.verdicts[sha];
    if (typeof v === "function") return v(sha);
    if (v === undefined) return { status: 404, text: async () => "{}" };
    return { status: 200, text: async () => JSON.stringify({ schema: TRUST31_VERDICT_SCHEMA, sha, verdict: v ? "live" : "shadow", root_acknowledged: v }) };
  };
  return w;
}

/** A verdict that is `root_acknowledged: true` at its first read and false after. */
function flipping() {
  let n = 0;
  return (sha) => ({ status: 200, text: async () => JSON.stringify({ schema: TRUST31_VERDICT_SCHEMA, sha, root_acknowledged: n++ === 0 }) });
}

const answer = (status, body) => async () => ({ status, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) });

async function watch(w) {
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "wd-held-"));
  const output = path.join(dir, "out.txt");
  let printed = "";
  const code = await main([], { GITHUB_OUTPUT: output, GITHUB_REPOSITORY: "o/r" }, { exec: w.exec, fetch: w.fetch, now: NOW, write: (t) => { printed += t; } });
  const out = Object.fromEntries(fs.readFileSync(output, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2)));
  return { code, out, text: printed };
}

async function cancel(w, ids = String(HELD_ID)) {
  let printed = "";
  const code = await main(["--cancel-held", ids], { GITHUB_REPOSITORY: "o/r" }, { exec: w.exec, fetch: w.fetch, now: NOW, write: (t) => { printed += t; } });
  return { code, text: printed };
}

test("gate held: a Signer waiting on publish past twenty minutes is A_SIGNER_GATE_HELD, named with both verdicts, and a candidate", async () => {
  assert.equal(data.gate_held_minutes, 20);
  const w = world();
  const { code, out, text } = await watch(w);
  assert.equal(code, 1);
  assert.equal(out.codes, "A_SIGNER_GATE_HELD");
  assert.equal(out.ids, String(HELD_ID));
  assert.equal(out.held, String(HELD_ID));
  assert.match(text, /1 Signer run\(s\) HELD by the TRUST-31 gate/);
  assert.ok(text.includes(`Signer #${HELD_ID} at ${HELD_SHA}`));
  assert.match(text, /held commit's verdict: root_acknowledged false \(shadow\)/);
  assert.ok(text.includes(`main's head ${MAIN_SHA}: root_acknowledged true (live)`));
  assert.match(text, /to be cancelled by this run's `cancel-held` job/);
  assert.match(text, /No unfinished run is older than 30 min/, "held is said once, under its own code, not also as stale");
  assert.equal(w.posts.length, 0, "the watchdog job never cancels");
});

test("gate held: not cancellable is said with the reason, and is no candidate", async () => {
  const { out, text } = await watch(world({ verdicts: { [HELD_SHA]: false, [MAIN_SHA]: false } }));
  assert.equal(out.codes, "A_SIGNER_GATE_HELD");
  assert.equal(out.held, "");
  assert.match(text, /not cancelled: main's head root is not acknowledged either/);
  const unread = await watch(world({ verdicts: {} }));
  assert.match(unread.text, /held commit's verdict: unreadable \(HTTP 404\)/);
  assert.equal(unread.out.held, "");
});

test("gate held: a run waiting on another environment, a young one, or one whose deployments cannot be read is not held", async () => {
  const other = await watch(world({ environments: ["alerts"] }));
  assert.equal(other.out.codes, "A_RUN_STALE", "waiting on something else: the stale rule, as before");
  assert.equal(other.out.held, "");
  const young = await watch(world({ run: { ...world().run, created_at: ago(19), run_started_at: ago(19) } }));
  assert.equal(young.out.codes, "", "19 minutes: neither held nor stale");
  const blind = await watch(world({ pendingFails: true }));
  assert.equal(blind.out.codes, "A_RUN_STALE", "an unread pending_deployments leaves it to the stale rule");
  const ingest = world({ run: { ...world().run, path: ".github/workflows/plugins-ingest.yml", name: "Plugins ingest" } });
  assert.equal((await watch(ingest)).out.codes, "A_RUN_STALE");
  assert.ok(!ingest.calls.some((u) => u.endsWith("/pending_deployments")), "only a Signer run is asked what it waits on");
});

test("gateSuspects: sign.yml, waiting, older than the bound, never a ghost or this run", () => {
  const r = world().run;
  const o = { gateHeldMinutes: 20, now: NOW };
  assert.equal(gateSuspects([r], o).length, 1);
  assert.equal(gateSuspects([{ ...r, status: "queued" }], o).length, 0);
  assert.equal(gateSuspects([{ ...r, path: ".github/workflows/sign.yml.bak" }], o).length, 0);
  assert.equal(gateSuspects([r], { ...o, ghostIds: new Set([HELD_ID]) }).length, 0);
  assert.equal(gateSuspects([r], { ...o, selfRunId: HELD_ID }).length, 0);
});

test("cancel-held: every condition true, exactly one POST, to that run's cancel URL", async () => {
  const w = world();
  const { code, text } = await cancel(w);
  assert.equal(code, 0);
  assert.deepEqual(w.posts.filter((p) => p[2].endsWith("/cancel")), [["-X", "POST", `repos/o/r/actions/runs/${HELD_ID}/cancel`]]);
  assert.match(text, new RegExp(`#${HELD_ID}: CANCELLED`));
  assert.ok(w.calls.filter((u) => u === `repos/o/r/actions/runs/${HELD_ID}`).length >= 2, "the run is read again before the cancel");
});

// One per precondition: each alone false, nothing is POSTed.
const NO_CANCEL = {
  "the run is no longer waiting when read again just before the cancel": { reread: { ...world().run, status: "completed" } },
  "the run left environment publish": { environments: [] },
  "the run waits on another environment": { environments: ["alerts"] },
  "a non-sign.yml run waiting on publish": { run: { ...world().run, path: ".github/workflows/plugins-ingest.yml", name: "Plugins ingest" } },
  "the run is younger than gate_held_minutes": { run: { ...world().run, created_at: ago(15), run_started_at: ago(15) } },
  "the run queued for hours, but its publish job has waited only 15 minutes": { jobCreated: ago(15) },
  "how long the publish job has waited cannot be read": { jobsFail: true },
  "the held commit's root IS acknowledged": { verdicts: { [HELD_SHA]: true, [MAIN_SHA]: true } },
  "the held verdict's fetch fails": { verdicts: { [HELD_SHA]: () => { throw new Error("ECONNRESET"); }, [MAIN_SHA]: true } },
  "the held verdict is not a 200": { verdicts: { [HELD_SHA]: answer(503, { schema: TRUST31_VERDICT_SCHEMA, sha: HELD_SHA, root_acknowledged: false }), [MAIN_SHA]: true } },
  "the held verdict has the wrong schema": { verdicts: { [HELD_SHA]: answer(200, { schema: "astra.plugins.trust31-verdict/2", sha: HELD_SHA, root_acknowledged: false }), [MAIN_SHA]: true } },
  "the held verdict names another sha": { verdicts: { [HELD_SHA]: answer(200, { schema: TRUST31_VERDICT_SCHEMA, sha: MAIN_SHA, root_acknowledged: false }), [MAIN_SHA]: true } },
  "the held verdict's root_acknowledged is not a boolean": { verdicts: { [HELD_SHA]: answer(200, { schema: TRUST31_VERDICT_SCHEMA, sha: HELD_SHA, root_acknowledged: "false" }), [MAIN_SHA]: true } },
  "the held verdict is not JSON": { verdicts: { [HELD_SHA]: answer(200, "<html>"), [MAIN_SHA]: true } },
  // The same sha read twice, acknowledged at one read and not at the other
  // (an acknowledgement landing mid-run): only the sha comparison stops it.
  "main's head is the held commit": { mainSha: HELD_SHA, verdicts: { [HELD_SHA]: flipping() } },
  "main's head cannot be read": { mainFails: true },
  "main's head root is not acknowledged": { verdicts: { [HELD_SHA]: false, [MAIN_SHA]: false } },
  "main's head verdict is unreadable": { verdicts: { [HELD_SHA]: false, [MAIN_SHA]: answer(200, { schema: "x", sha: MAIN_SHA, root_acknowledged: true }) } },
  "the run cannot be read": { pendingFails: true },
};
for (const [name, over] of Object.entries(NO_CANCEL)) {
  test(`cancel-held: no POST when ${name}`, async () => {
    const w = world(over);
    const { code, text } = await cancel(w);
    assert.equal(code, 0);
    assert.deepEqual(w.posts, [], name);
    assert.match(text, /not cancelled: /);
  });
}

test("cancel-held: candidates that are not 1 to 10 run ids are not looked at", async () => {
  for (const ids of ["", "1;2", "1,,2", "x", Array.from({ length: 11 }, (_, i) => i + 1).join(",")]) {
    const w = world();
    const { text } = await cancel(w, ids);
    assert.deepEqual(w.posts, []);
    assert.deepEqual(w.calls, [], `nothing read for ${JSON.stringify(ids)}`);
    assert.match(text, /Nothing looked at/);
  }
});

test("cancel-held: a cancel GitHub refuses is red and names the owner's command", async () => {
  const { code, text } = await cancel(world({ postFails: true }));
  assert.equal(code, 1);
  assert.ok(text.includes(`gh run cancel ${HELD_ID}`));
});

test("readTrust31Verdict: a malformed sha is never asked, and a slow service is no answer", async () => {
  let asked = 0;
  assert.equal((await readTrust31Verdict("1b0bbe01", { fetch: async () => { asked += 1; } })).ok, false);
  assert.equal(asked, 0);
  const slow = await readTrust31Verdict(HELD_SHA, { fetch: (_u, { signal }) => new Promise((_, rej) => signal.addEventListener("abort", () => rej(new Error("aborted")))), timeoutMs: 20 });
  assert.equal(slow.ok, false);
  assert.match(slow.reason, /no answer/);
});

test("cancelDecision is the only judge, and says the first condition that fails", () => {
  const w = world();
  const ok = { run: w.run, environments: ["publish"], waitedMinutes: 17 * 60, heldVerdict: { ok: true, root_acknowledged: false }, mainSha: MAIN_SHA, mainVerdict: { ok: true, root_acknowledged: true }, gateHeldMinutes: 20 };
  assert.deepEqual(cancelDecision(ok).cancel, true);
  assert.match(cancelDecision({ ...ok, run: { ...w.run, status: "queued" } }).why, /no longer waiting/);
  assert.match(cancelDecision({ ...ok, mainVerdict: { ok: true, root_acknowledged: null } }).why, /not acknowledged either/);
});

test("the cancel lives in its own job: only it may write to actions, and it takes digits only", () => {
  const src = workflowFile("run-watchdog.yml");
  const job = /\n  cancel-held:\n([\s\S]*)$/.exec(src)[1];
  assert.match(job, /needs: watchdog/);
  assert.match(job, /permissions:\n      actions: write\n      contents: read\n/);
  assert.match(job, /node tools\/run-watchdog\.mjs --cancel-held "\$HELD"/);
  assert.match(job, /\^\[0-9\]\{1,20\}\(,\[0-9\]\{1,20\}\)\{0,9\}\$/);
  assert.doesNotMatch(job, /environment:|secrets\./);
  assert.equal(src.match(/actions: write/g).length, 1, "no other job, and not the workflow, may write to actions");
  const watchdogJob = /\n  watchdog:\n([\s\S]*?)\n  alert-state:/.exec(src)[1];
  assert.match(watchdogJob, /held: \$\{\{ steps\.verdict\.outputs\.held \}\}/);
  for (const m of src.matchAll(/uses: ([^\s]+)/g)) assert.match(m[1], /^(\.\/|[^@]+@[0-9a-f]{40}$)/, `${m[1]} is pinned by SHA`);
});

// ── the 2026-12-15 storm: only runs that can save the alarm state survive ───

test("no waker is itself woken by workflow_run, so no surviving watchdog run has a read-only cache", () => {
  const src = workflowFile("run-watchdog.yml");
  const watched = /workflows: \[([^\]]*)\]/.exec(src)[1].split(",").map((s) => s.trim().replace(/^'|'$/g, ""));
  assert.ok(!watched.includes("Signer"), "every cancelled Signer run woke the watchdog");
  for (const name of watched) {
    const file = fs.readdirSync(path.join(ROOT, ".github", "workflows")).find((f) => new RegExp(`^name: ${name.replace(/[()]/g, "\\$&")}\\s*$`, "m").test(workflowFile(f)));
    const on = /^on:\n([\s\S]*?)\n\S/m.exec(workflowFile(file))[1];
    assert.doesNotMatch(on, /^\s+workflow_run:/m, `${name} (${file}) is woken by workflow_run: the watchdog runs it wakes get "Cache mode: read" and cannot save the alarm state`);
  }
});

test("the alert step says when the run cannot save its state", () => {
  const src = workflowFile("run-watchdog.yml");
  const alertJob = /\n  alert:\n([\s\S]*?)\n  alert-save:/.exec(src)[1];
  assert.match(alertJob, /state-saves: \$\{\{ !\(github\.event_name == 'workflow_run' && github\.event\.workflow_run\.event == 'workflow_run'\) \}\}/);
});

// ── review of 0bd7de6c, 1: the wait is the `publish` job's, not the run's ───

test("a Signer that queued for hours behind a held one is not held the moment it starts waiting", async () => {
  const w = world({ run: { ...world().run, created_at: ago(180), run_started_at: ago(180) }, jobCreated: ago(2) });
  const { code, out, text } = await watch(w);
  assert.equal(out.codes, "", "neither held nor stale: it has waited on publish for two minutes");
  assert.equal(code, 0);
  assert.match(text, /1 run\(s\) in progress or queued and younger than 30 min/);
  assert.ok(w.calls.includes(`repos/o/r/actions/runs/${HELD_ID}/jobs?per_page=100`));
  const later = await watch(world({ run: { ...world().run, created_at: ago(180), run_started_at: ago(180) }, jobCreated: ago(25) }));
  assert.equal(later.out.codes, "A_SIGNER_GATE_HELD");
  assert.match(later.text, /waiting for 25 min/, "the alarm says the job's wait");
});

test("jobs that cannot be read: the alarm falls back to the run's age, and nothing is cancelled", async () => {
  const { out, text } = await watch(world({ jobsFail: true }));
  assert.equal(out.codes, "A_SIGNER_GATE_HELD");
  assert.equal(out.held, "", "no candidate");
  assert.match(text, /not cancelled: how long its `publish` job has waited could not be read/);
});

// ── review of 0bd7de6c, 3: after a cancel, a Signer runs now ────────────────

const DISPATCH = ["-X", "POST", "repos/o/r/actions/workflows/sign.yml/dispatches", "-f", "ref=main"];

test("after a cancel with no Signer on its way, sign.yml is dispatched on main, once", async () => {
  const w = world({ signerRuns: [{ id: HELD_ID, status: "waiting" }] }); // the cancelled run, still listed
  const { code, text } = await cancel(w);
  assert.equal(code, 0);
  assert.deepEqual(w.posts, [["-X", "POST", `repos/o/r/actions/runs/${HELD_ID}/cancel`], DISPATCH], "the cancel, then the dispatch");
  assert.match(text, /sign\.yml dispatched on main/);
});

test("after a cancel, a Signer already pending (or otherwise on its way) is left to run: no dispatch", async () => {
  for (const status of ["pending", "queued", "waiting", "in_progress"]) {
    const w = world({ signerRuns: [{ id: 49589743366, status }] });
    const { text } = await cancel(w);
    assert.equal(w.posts.filter((p) => p[2].endsWith("/dispatches")).length, 0, status);
    assert.ok(text.includes(`already ${status} (#49589743366)`));
  }
});

test("no cancel, no dispatch; an unreadable run list dispatches nothing; a failed dispatch is red", async () => {
  const none = world({ verdicts: { [HELD_SHA]: true, [MAIN_SHA]: true } });
  await cancel(none);
  assert.deepEqual(none.posts, []);
  const blind = world({ signerReadFails: true });
  const b = await cancel(blind);
  assert.equal(blind.posts.filter((p) => p[2].endsWith("/dispatches")).length, 0);
  assert.match(b.text, /nothing dispatched, the hourly schedule runs it/);
  const refused = await cancel(world({ dispatchFails: true }));
  assert.equal(refused.code, 1);
  assert.match(refused.text, /gh workflow run sign\.yml --ref main/);
});

// ── review of 0bd7de6c, 4: the reads cancel-held trusts, each held to it ────

test("cancel-held: GitHub answering with another run is not cancelled", async () => {
  const w = world({ reread: { ...world().run, id: 49413588129 } });
  const { text } = await cancel(w);
  assert.deepEqual(w.posts, []);
  assert.match(text, /not cancelled: GitHub answered with another run/);
});

test("cancel-held: a commit that changed between the two reads is not cancelled", async () => {
  const w = world({ reread: { ...world().run, head_sha: MAIN_SHA } });
  const { text } = await cancel(w);
  assert.deepEqual(w.posts, []);
  assert.match(text, /not cancelled: the run's commit changed between two reads/);
});

test("readTrust31Verdict asks with redirect: error, and a redirect it refuses is unreadable", async () => {
  const seen = [];
  const ok = await readTrust31Verdict(HELD_SHA, {
    fetch: async (url, init) => {
      seen.push({ url, init });
      return { status: 200, text: async () => JSON.stringify({ schema: TRUST31_VERDICT_SCHEMA, sha: HELD_SHA, root_acknowledged: false }) };
    },
  });
  assert.deepEqual(ok, { ok: true, root_acknowledged: false, verdict: null });
  assert.equal(seen[0].url, `https://api.minice.ai/plugins/v1/trust31/verdict?sha=${HELD_SHA}`);
  assert.equal(seen[0].init.redirect, "error", "a redirect is refused, never followed");
  assert.equal(seen[0].init.method, "GET");
  assert.equal(seen[0].init.headers.authorization, undefined, "no credential");
  // What fetch does with redirect: "error" when the service answers 30x.
  const redirected = await readTrust31Verdict(HELD_SHA, { fetch: async () => { throw new TypeError("fetch failed: unexpected redirect"); } });
  assert.equal(redirected.ok, false);
  assert.match(redirected.reason, /no answer \(fetch failed: unexpected redirect\)/);
  // A 3xx that reached us anyway is not a 200.
  assert.equal((await readTrust31Verdict(HELD_SHA, { fetch: answer(302, "") })).ok, false);
});

test("readTrust31Verdict: an answer over 64 KiB is refused, one at the cap is read", async () => {
  const body = JSON.stringify({ schema: TRUST31_VERDICT_SCHEMA, sha: HELD_SHA, root_acknowledged: false });
  const at = body + " ".repeat(64 * 1024 - body.length);
  assert.equal(at.length, 64 * 1024);
  assert.equal((await readTrust31Verdict(HELD_SHA, { fetch: answer(200, at) })).ok, true);
  const over = await readTrust31Verdict(HELD_SHA, { fetch: answer(200, `${at} `) });
  assert.equal(over.ok, false);
  assert.match(over.reason, /not a short JSON document/);
});

test("sign.yml has a job named publish in environment publish: GATE_JOB and SIGNER_PATH are what the watchdog reads", () => {
  assert.equal(SIGNER_PATH, ".github/workflows/sign.yml");
  assert.equal(GATE_JOB, "publish");
  const src = fs.readFileSync(path.join(ROOT, SIGNER_PATH), "utf8");
  assert.match(src, /^name: Signer\s*$/m);
  const body = src.slice(src.indexOf("\njobs:\n"));
  const heads = [...body.matchAll(/^ {2}([a-z0-9-]+):\s*$/gm)];
  const jobs = Object.fromEntries(heads.map((m, k) => [m[1], body.slice(m.index, k + 1 < heads.length ? heads[k + 1].index : undefined)]));
  assert.ok(jobs[GATE_JOB], `${SIGNER_PATH} has no job named ${GATE_JOB}`);
  assert.match(jobs[GATE_JOB], /^ {4}environment: publish\s*$/m, `job ${GATE_JOB} is not in environment publish`);
  const inPublish = Object.keys(jobs).filter((j) => /^ {4}environment:\s*publish\s*$|^ {6}name:\s*publish\s*$/m.test(jobs[j]));
  assert.deepEqual(inPublish, [GATE_JOB], "exactly one job waits on environment publish, and it is the one whose age is the gate's wait");
});
