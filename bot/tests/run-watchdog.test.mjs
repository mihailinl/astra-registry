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
  alarmCodes, alarmIds, cancelDecision, classify, GATE_JOB, gateSuspects, cancelAndConfirm, CANCEL_SETTLE_LONG_MS, CANCEL_SETTLE_MS, ISO_UTC_RE, LOST_JOB_MINUTES, LOST_SIGNER_JOB_MINUTES, LOST_RELEASE_GRACE_MS, lostDecision, parseLostCandidates, MAX_CANCEL_CANDIDATES, MAX_LOST_READS, noRunnerMinutes, readJobs, readTrust31Verdict, SIGNER_PATH, TRUST31_VERDICT_SCHEMA, cronMaxGapMinutes, cronsOf, exitCode, fetchLastSuccess, fetchUnfinished, loadData, main,
  render, runAgeMinutes, silent, UNFINISHED, ghostIdSets,
  fetchVerdictRuns, lastAlive, ownVerdictRed, reachedRedVerdict, VERDICT_LOOKBACK,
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
  const code = await main([], { GITHUB_STEP_SUMMARY: summary, GITHUB_OUTPUT: output, GITHUB_REPOSITORY: "o/r" }, { exec, now: NOW, clock: () => NOW, write: (s) => { printed += s; } });
  assert.equal(code, 1);
  assert.match(fs.readFileSync(summary, "utf8"), /1 STALE run\(s\)/);
  assert.equal(fs.readFileSync(output, "utf8"), `status=red\ncodes=A_RUN_STALE\nids=42\nheld=\nlost=\nread_at=${NOW.toISOString()}\n`);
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

// ── a workflow whose own verdict is red is alive (Deadline watch, 2026-12-20) ──
//
// Run 50723961531: "Deadline watch: last success 490.8 h ago, bound 36 h". The
// workflow ran every day, reached its verdict (DEADLINE_ROUND3_UNFIT) and its
// last step turned the run red on purpose; SILENT counted only successes and
// paged it every two minutes for twenty days.

// The row as it stood on 2026-12-20, kept as the incident's fixture for the
// pure functions below. The workflow itself went with the binding deadline
// (contract 7.0.0, OD-36 (c)), so `main` is exercised over Detectors, the
// other verdict row with a daily-scale bound.
const DEADLINE = Object.freeze({
  workflow: "Deadline watch", file: "deadline-watch.yml", max_minutes: 2160, crons: ["17 5 * * *"],
  verdict: { job: "check", step: "The deadline, the markers and the banner, compared", red: "A red watch is a red run" },
});
const DETECTORS = data.silence.find((w) => w.workflow === "Detectors");
const COVERAGE = data.silence.find((w) => w.workflow === "Moderation coverage");
const stepList = (...pairs) => pairs.map(([name, conclusion], i) => ({ number: i + 1, name, conclusion }));
const SETUP = [["Set up job", "success"], ["Run actions/checkout@v4", "success"], ["Run actions/setup-node@v4", "success"]];
/** The jobs of Deadline watch run 50615812675 as the API listed them: `check` red at the deliberate step. */
const redVerdictJobs = (row = DEADLINE) => [
  { name: "alert-state", conclusion: "success", steps: stepList(...SETUP) },
  { name: row.verdict.job, conclusion: "failure", steps: stepList(...SETUP, [row.verdict.step, "success"], [row.verdict.red, "failure"], ["Complete job", "success"]) },
  { name: "alert", conclusion: "success", steps: stepList(...SETUP) },
];
/** `check` failed before its verdict: the checkout died, the verdict step never ran. */
const checkoutFailedJobs = (row = DEADLINE) => [
  { name: row.verdict.job, conclusion: "failure", steps: stepList(["Set up job", "success"], ["Run actions/checkout@v4", "failure"], ["Run actions/setup-node@v4", "skipped"], [row.verdict.step, "skipped"], [row.verdict.red, "skipped"]) },
  { name: "alert", conclusion: "success", steps: stepList(...SETUP) },
];

test("reachedRedVerdict: the verdict step succeeded and the deliberate step failed, and nothing else is enough", () => {
  assert.equal(reachedRedVerdict(redVerdictJobs(), DEADLINE.verdict), true, "50615812675's shape");
  assert.equal(reachedRedVerdict(checkoutFailedJobs(), DEADLINE.verdict), false, "failed before its verdict");
  const step = (name, conclusion) => [{ name: "check", conclusion: "failure", steps: stepList(...SETUP, [DEADLINE.verdict.step, name === "verdict" ? conclusion : "success"], [DEADLINE.verdict.red, name === "red" ? conclusion : "failure"]) }];
  assert.equal(reachedRedVerdict(step("verdict", "failure"), DEADLINE.verdict), false, "a crash in the verdict step");
  assert.equal(reachedRedVerdict(step("verdict", "cancelled"), DEADLINE.verdict), false, "cancelled in the verdict step");
  assert.equal(reachedRedVerdict(step("verdict", "skipped"), DEADLINE.verdict), false);
  assert.equal(reachedRedVerdict(step("red", "success"), DEADLINE.verdict), false, "a verdict that was not red; the job failed for another reason");
  assert.equal(reachedRedVerdict(step("red", "skipped"), DEADLINE.verdict), false);
  assert.equal(reachedRedVerdict([{ ...redVerdictJobs()[1], conclusion: "success" }], DEADLINE.verdict), false, "a job that did not fail");
  assert.equal(reachedRedVerdict([{ ...redVerdictJobs()[1], name: "other" }], DEADLINE.verdict), false, "another job's steps do not count");
  assert.equal(reachedRedVerdict(redVerdictJobs(), { ...DEADLINE.verdict, step: "A step that is not there" }), false);
  assert.equal(reachedRedVerdict(redVerdictJobs(), { ...DEADLINE.verdict, red: "A step that is not there" }), false);
  assert.equal(reachedRedVerdict(null, DEADLINE.verdict), false, "jobs that could not be read");
  assert.equal(reachedRedVerdict([{ name: "check", conclusion: "failure" }], DEADLINE.verdict), false, "a job without steps");
});

test("alive: a red verdict inside the bound is not silent, a failure before the verdict is, no run is, a success is unchanged", () => {
  const silence = [DEADLINE, { workflow: "Signer", file: "sign.yml", max_minutes: 720 }];
  const verdictRun = (min) => ({ at: ago(min), id: 77, url: "https://github.com/x/y/actions/runs/77" });
  // red verdict 10 min ago, last success 490 h ago
  const success = new Map([["Deadline watch", ago(490 * 60)], ["Signer", ago(5)]]);
  const alive = lastAlive(success, new Map([["Deadline watch", verdictRun(10)]]));
  assert.deepEqual(silent(silence, alive, NOW), [], "alive: its newest run reached its verdict");
  assert.deepEqual(ownVerdictRed(silence, success, new Map([["Deadline watch", verdictRun(10)]]), NOW).map((o) => [o.workflow, o.minutes, o.run]), [["Deadline watch", 10, 77]]);
  // the same, never a success at all
  const never = new Map([["Deadline watch", null], ["Signer", ago(5)]]);
  assert.deepEqual(silent(silence, lastAlive(never, new Map([["Deadline watch", verdictRun(10)]])), NOW), []);
  assert.equal(ownVerdictRed(silence, never, new Map([["Deadline watch", verdictRun(10)]]), NOW)[0].success_minutes, null);
  // a failure before the verdict leaves no verdict run: still silent, and not "own verdict red"
  assert.deepEqual(silent(silence, lastAlive(success, new Map()), NOW).map((s) => s.workflow), ["Deadline watch"]);
  assert.deepEqual(ownVerdictRed(silence, success, new Map(), NOW), []);
  // no run at all
  assert.deepEqual(silent(silence, lastAlive(never, new Map()), NOW).map((s) => [s.workflow, s.minutes]), [["Deadline watch", null]]);
  // a success is unchanged: inside the bound it is alive and is not "own verdict red"; a success newer than the red verdict wins
  const fresh = new Map([["Deadline watch", ago(60)], ["Signer", ago(5)]]);
  assert.deepEqual(silent(silence, lastAlive(fresh, new Map()), NOW), []);
  assert.deepEqual(ownVerdictRed(silence, fresh, new Map([["Deadline watch", verdictRun(120)]]), NOW), [], "the success is newer than the red run");
  assert.deepEqual(silent(silence, lastAlive(fresh, new Map([["Deadline watch", verdictRun(120)]])), NOW), []);
  assert.deepEqual(lastAlive(fresh, new Map([["Deadline watch", verdictRun(120)]])).get("Deadline watch"), ago(60), "the newer of the two");
  // a red verdict older than the bound is not alive
  const old = new Map([["Deadline watch", verdictRun(37 * 60)]]);
  assert.deepEqual(silent(silence, lastAlive(success, old), NOW).map((s) => s.workflow), ["Deadline watch"]);
  assert.deepEqual(ownVerdictRed(silence, success, old, NOW), []);
});

test("render: a workflow alive with its own verdict red is listed apart, is not SILENT and does not turn the watchdog red", () => {
  const ownRed = [{ workflow: "Deadline watch", minutes: 10, max_minutes: 2160, run: 77, url: "https://github.com/x/y/actions/runs/77", success_minutes: 29448 }];
  const text = render({ stale: [], ghosts: [], young: [], silentWorkflows: [], ownRed, staleMinutes: 30, now: NOW });
  assert.match(text, /Run watchdog: green/);
  assert.doesNotMatch(text, /SILENT/);
  assert.match(text, /No watched workflow is silent/);
  assert.match(text, /1 workflow\(s\) alive, own verdict red \(its own alert pages/);
  assert.match(text, /- Deadline watch: a run reached its red verdict 10 min ago \(#77\); last success 490.8 h ago, bound 36 h https:\/\/github.com\/x\/y\/actions\/runs\/77/);
  assert.equal(exitCode({ stale: [], silentWorkflows: [], held: [], ownRed }), 0);
  assert.deepEqual(alarmCodes({ stale: [], silentWorkflows: [], held: [], ownRed }), [], "no A_WORKFLOW_SILENT");
  // beside a real silence, both are said
  const both = render({ stale: [], ghosts: [], young: [], silentWorkflows: [{ workflow: "Signer", minutes: 800, max_minutes: 720 }], ownRed, staleMinutes: 30, now: NOW });
  assert.match(both, /1 SILENT workflow\(s\)/);
  assert.match(both, /alive, own verdict red/);
  assert.match(both, /Run watchdog: RED/);
  // with none, the text is what it was
  assert.match(render({ stale: [], ghosts: [], young: [], silentWorkflows: [], staleMinutes: 30, now: NOW }), /Every watched workflow has a successful run inside its bound\./);
});

/**
 * A fake gh for `main`: every watched workflow's last success is five minutes old
 * except the files in `successes` (an ISO time, or null for none); `failures` is
 * the failed runs by workflow file (newest first); `jobs` the jobs by run id.
 */
function verdictWorld({ successes = {}, failures = {}, jobs = {}, failuresFail = [], jobsFail = [] } = {}) {
  const w = { calls: [] };
  w.exec = (_gh, args) => {
    const url = args[1];
    w.calls.push(url);
    let m = /\/actions\/workflows\/([a-z-]+\.yml)\/runs\?status=success&/.exec(url);
    if (m) {
      const at = m[1] in successes ? successes[m[1]] : ago(5);
      return JSON.stringify({ total_count: at ? 1 : 0, workflow_runs: at ? [{ updated_at: at }] : [] });
    }
    m = /\/actions\/workflows\/([a-z-]+\.yml)\/runs\?status=failure&per_page=(\d+)/.exec(url);
    if (m) {
      if (failuresFail.includes(m[1])) throw new Error("HTTP 502");
      return JSON.stringify({ total_count: (failures[m[1]] ?? []).length, workflow_runs: (failures[m[1]] ?? []).slice(0, Number(m[2])) });
    }
    m = /\/actions\/runs\/([0-9]+)\/jobs\?per_page=100$/.exec(url);
    if (m) {
      if (jobsFail.includes(Number(m[1]))) throw new Error("HTTP 502");
      return JSON.stringify({ total_count: (jobs[m[1]] ?? []).length, jobs: jobs[m[1]] ?? [] });
    }
    return JSON.stringify({ total_count: 0, workflow_runs: [] });
  };
  return w;
}

async function runVerdictWatch(w) {
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "wd-verdict-"));
  const output = path.join(dir, "out.txt");
  let printed = "";
  const code = await main([], { GITHUB_OUTPUT: output, GITHUB_REPOSITORY: "o/r" }, { exec: w.exec, now: NOW, write: (t) => { printed += t; }, clock: () => NOW });
  const out = Object.fromEntries(fs.readFileSync(output, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2)));
  return { code, out, text: printed };
}

const failedRun = (id, min, over = {}) => ({ id, name: "Detectors", status: "completed", conclusion: "failure", event: "schedule", created_at: ago(min + 1), updated_at: ago(min), html_url: `https://github.com/o/r/actions/runs/${id}`, ...over });

test("main: a verdict row as Deadline watch was on 2026-12-20 (red verdict daily, last success 490 h ago) is green and says so", async () => {
  const w = verdictWorld({
    successes: { "detectors.yml": ago(490.8 * 60) },
    failures: { "detectors.yml": [failedRun(50615812675, 10)] },
    jobs: { 50615812675: redVerdictJobs(DETECTORS) },
  });
  const { code, out, text } = await runVerdictWatch(w);
  assert.equal(code, 0);
  assert.equal(out.status, "green");
  assert.equal(out.codes, "", "no A_WORKFLOW_SILENT");
  assert.doesNotMatch(text, /SILENT/);
  assert.match(text, /Run watchdog: green/);
  assert.match(text, /1 workflow\(s\) alive, own verdict red/);
  assert.match(text, /- Detectors: a run reached its red verdict 10 min ago \(#50615812675\); last success 490\.8 h ago, bound 12 h/);
  assert.ok(w.calls.every((u) => u.startsWith("repos/o/r/")));
});

test("main: Detectors whose newest failure died before its verdict is SILENT, as it always was", async () => {
  const w = verdictWorld({
    successes: { "detectors.yml": ago(490.8 * 60) },
    failures: { "detectors.yml": [failedRun(101, 10)] },
    jobs: { 101: checkoutFailedJobs(DETECTORS) },
  });
  const { code, out, text } = await runVerdictWatch(w);
  assert.equal(code, 1);
  assert.equal(out.codes, "A_WORKFLOW_SILENT");
  assert.match(text, /1 SILENT workflow\(s\)/);
  assert.match(text, /- Detectors: last success 490\.8 h ago, bound 12 h/);
  assert.doesNotMatch(text, /alive, own verdict red/);
});

test("main: Detectors with no run at all is SILENT; with a success inside its bound it is green and not listed as red", async () => {
  const none = await runVerdictWatch(verdictWorld({ successes: { "detectors.yml": null } }));
  assert.equal(none.code, 1);
  assert.equal(none.out.codes, "A_WORKFLOW_SILENT");
  assert.match(none.text, /- Detectors: no successful run found/);
  const ok = await runVerdictWatch(verdictWorld({ successes: { "detectors.yml": ago(60) } }));
  assert.equal(ok.code, 0);
  assert.equal(ok.out.codes, "");
  assert.doesNotMatch(ok.text, /alive, own verdict red/);
});

test("main: a red verdict older than the last success, or than the bound, does not make it alive", async () => {
  // the failure is older than the success: its jobs are never even read
  const older = verdictWorld({
    successes: { "detectors.yml": ago(60) },
    failures: { "detectors.yml": [failedRun(5, 3 * 60)] },
    jobs: { 5: redVerdictJobs(DETECTORS) },
  });
  const r1 = await runVerdictWatch(older);
  assert.equal(r1.code, 0);
  assert.ok(!older.calls.some((u) => u.includes("/actions/runs/5/jobs")), "a failure older than the last success is not read");
  // the red run is older than the bound, and so is the success
  const stale = verdictWorld({
    successes: { "detectors.yml": ago(490 * 60) },
    failures: { "detectors.yml": [failedRun(6, 40 * 60)] },
    jobs: { 6: redVerdictJobs(DETECTORS) },
  });
  const r2 = await runVerdictWatch(stale);
  assert.equal(r2.code, 1);
  assert.equal(r2.out.codes, "A_WORKFLOW_SILENT");
  assert.ok(!stale.calls.some((u) => u.includes("/actions/runs/6/jobs")), "a failure older than the bound is not read");
});

test("main: the first of the newest failures that reached its verdict counts; later ones are not read; only five are looked at", async () => {
  const runs = [failedRun(11, 5), failedRun(12, 30), failedRun(13, 60)];
  const w = verdictWorld({
    successes: { "detectors.yml": ago(490 * 60) },
    failures: { "detectors.yml": runs },
    jobs: { 11: checkoutFailedJobs(DETECTORS), 12: redVerdictJobs(DETECTORS), 13: redVerdictJobs(DETECTORS) },
  });
  const { code, text } = await runVerdictWatch(w);
  assert.equal(code, 0);
  assert.match(text, /reached its red verdict 30 min ago \(#12\)/, "run 11 died before its verdict; 12 is the newest that reached it");
  assert.ok(w.calls.some((u) => u.includes("/actions/runs/11/jobs")) && w.calls.some((u) => u.includes("/actions/runs/12/jobs")));
  assert.ok(!w.calls.some((u) => u.includes("/actions/runs/13/jobs")), "reading stops at the first");
  assert.ok(w.calls.some((u) => u.includes(`status=failure&per_page=${VERDICT_LOOKBACK}`)));
});

test("main: only the rows that carry `verdict` are asked about failures; a row without keeps the success-only rule", async () => {
  const w = verdictWorld({ failures: { "sign.yml": [failedRun(21, 5)], "asset-check.yml": [failedRun(22, 5)] }, jobs: { 21: redVerdictJobs(DETECTORS), 22: redVerdictJobs(DETECTORS) } });
  await runVerdictWatch(w);
  const asked = w.calls.filter((u) => u.includes("status=failure")).map((u) => /workflows\/([a-z-]+\.yml)/.exec(u)[1]).sort();
  assert.deepEqual(asked, data.silence.filter((r) => r.verdict).map((r) => r.file).sort());
  assert.ok(!data.silence.find((r) => r.file === "asset-check.yml").verdict, "a crash of its tool is a green verdict there: it must stay silent after its bound");
  const silentAssets = verdictWorld({ successes: { "asset-check.yml": ago(40 * 60) }, failures: { "asset-check.yml": [failedRun(22, 5)] }, jobs: { 22: redVerdictJobs(DETECTORS) } });
  const r = await runVerdictWatch(silentAssets);
  assert.equal(r.out.codes, "A_WORKFLOW_SILENT", "Asset check, last success 40 h ago, is silent however its failures look");
});

test("main: failed runs that cannot be read leave the success-only rule, say so, and never hide a silence", async () => {
  const listFails = verdictWorld({ successes: { "detectors.yml": ago(490 * 60) }, failuresFail: ["detectors.yml"] });
  const a = await runVerdictWatch(listFails);
  assert.equal(a.code, 1);
  assert.equal(a.out.codes, "A_WORKFLOW_SILENT");
  assert.match(a.text, /Not every run was read: Detectors: its failed runs could not be read \(HTTP 502\); only a success counts for it/);
  const jobsFail = verdictWorld({ successes: { "detectors.yml": ago(490 * 60) }, failures: { "detectors.yml": [failedRun(31, 10)] }, jobsFail: [31] });
  const b = await runVerdictWatch(jobsFail);
  assert.equal(b.code, 1, "jobs that cannot be read are no proof of a verdict");
  assert.equal(b.out.codes, "A_WORKFLOW_SILENT");
});

test("fetchVerdictRuns: a reconstructed past instant asks for failures created before it, and a row's bound is its floor", () => {
  const seen = [];
  const exec = (_g, a) => { seen.push(a[1]); return JSON.stringify({ workflow_runs: [] }); };
  fetchVerdictRuns("o/r", [DEADLINE], new Map(), exec, NOW, new Date("2026-11-08T12:00:00Z"));
  assert.match(seen[0], /status=failure&per_page=5&created=<2026-11-08T12:00:00Z/);
  // a run exactly at the floor (the last success) is not newer
  const at = ago(60);
  const exec2 = (_g, a) => (a[1].includes("/jobs") ? JSON.stringify({ total_count: 2, jobs: redVerdictJobs() }) : JSON.stringify({ workflow_runs: [{ id: 9, updated_at: at }] }));
  assert.equal(fetchVerdictRuns("o/r", [DEADLINE], new Map([["Deadline watch", at]]), exec2, NOW).runs.size, 0);
  assert.equal(fetchVerdictRuns("o/r", [DEADLINE], new Map([["Deadline watch", ago(61)]]), exec2, NOW).runs.get("Deadline watch").id, 9);
});

test("every `verdict` row names a job and two steps that the workflow file has, in that job", () => {
  const rows = data.silence.filter((w) => w.verdict);
  assert.deepEqual(rows.map((w) => w.workflow).sort(), ["Detectors", "Moderation coverage"], "which rows carry one is a decision: see the data file's comment before adding one");
  for (const w of rows) {
    const { job, step, red } = w.verdict;
    assert.ok(job && step && red && step !== red, `${w.workflow}: verdict needs a job, a verdict step and a different deliberate step`);
    const src = workflowFile(w.file);
    const block = new RegExp(`^  ${job}:\\n([\\s\\S]*?)(?=^  [A-Za-z0-9_-]+:\\s*(?:#.*)?$|(?![\\s\\S]))`, "m").exec(src);
    assert.ok(block, `${w.file} has no job ${job}`);
    assert.doesNotMatch(block[1], /^    name:/m, `${w.file}: job ${job} sets a name of its own, and the jobs API says that name, not the id`);
    const names = [...block[1].matchAll(/^ {6}- name:\s*(.+?)\s*$/gm)].map((m) => m[1].replace(/\s+#.*$/, "").replace(/^(["'])(.*)\1$/, "$2"));
    assert.ok(names.includes(step), `${w.file}: job ${job} has no step named "${step}"; its steps are ${JSON.stringify(names)}`);
    assert.ok(names.includes(red), `${w.file}: job ${job} has no step named "${red}"`);
    assert.equal(names.filter((n) => n === step).length, 1, `${w.file}: "${step}" names two steps`);
    assert.equal(names.filter((n) => n === red).length, 1, `${w.file}: "${red}" names two steps`);
  }
});

test("the verdict steps are the ones that make a run red or compute the answer: no continue-on-error, and the red step is the one that fails", () => {
  const stepBlock = (src, name) => new RegExp(`^ {6}- name:\\s*${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*(?:#.*)?$\\n([\\s\\S]*?)(?=^ {6}- |^ {2}[A-Za-z0-9_-]+:|(?![\\s\\S]))`, "m").exec(src)?.[1];
  for (const w of data.silence.filter((r) => r.verdict)) {
    const src = workflowFile(w.file);
    for (const name of [w.verdict.step, w.verdict.red]) {
      const b = stepBlock(src, name);
      assert.ok(b !== undefined, `${w.file}: step "${name}" not found`);
      assert.doesNotMatch(b, /continue-on-error/, `${w.file}: "${name}" cannot fail the job if it continues on error`);
    }
  }
  // Moderation coverage's red step is the deliberate `exit 1` and nothing computes after it
  assert.match(stepBlock(workflowFile("moderation-coverage.yml"), COVERAGE.verdict.red), /exit 1/);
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
  assert.doesNotMatch(src, /^concurrency:/m, "no workflow-level group: it cancelled the whole old run, cancel-held included");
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
    forceFails: false, // the force-cancel POST is refused
    endsOn: "cancel", // what ends the run: an accepted "cancel" (the default), only an accepted "force"-cancel, or "never"
    afterFails: false, // once a cancel or force-cancel was accepted, reading the run fails
    jobs: undefined, // the run's jobs as the API lists them; two jobs, `publish` waiting, when unset
    jobsTotal: undefined, // total_count of that list
    jobsAfter: undefined, // the jobs once a cancel was accepted (cleanup jobs appear), when set
    afterJobsFail: false, // once a cancel was accepted, reading the jobs fails
    jobsAfterSecond: undefined, // the jobs from the second read after an accepted cancel on, when set
    completesOnRead: undefined, // the run reads completed from this many reads after an accepted cancel (a slow cancel), when set
    jobCreated: undefined, // the `publish` job's created_at; the run's created_at when unset
    jobsFail: false,
    signerRuns: [], // other sign.yml runs, as {id, status}
    signerReadFails: false,
    dispatchFails: false,
    ...over,
  };
  w.calls = [];
  w.posts = [];
  w.slept = [];
  w.sleep = async (ms) => { w.slept.push(ms); };
  let runReads = 0;
  let posted = false; // a cancel or force-cancel was accepted
  let runReadsAfter = 0;
  let jobReadsAfter = 0;
  let ended = false; // and the run now reads completed
  w.exec = (_gh, args) => {
    if (args[1] === "-X") {
      w.posts.push(args.slice(1));
      if (args[3].endsWith("/dispatches") && w.dispatchFails) throw new Error("HTTP 422");
      if (args[3].endsWith("/cancel") && w.postFails) throw new Error("HTTP 409: Cannot cancel");
      if (args[3].endsWith("/force-cancel") && w.forceFails) throw new Error("HTTP 409: Cannot force-cancel");
      if (args[3].endsWith("/cancel")) { posted = true; ended = w.endsOn === "cancel"; }
      if (args[3].endsWith("/force-cancel")) { posted = true; ended = w.endsOn === "cancel" || w.endsOn === "force"; }
      return "";
    }
    const url = args[1];
    w.calls.push(url);
    if (url.endsWith("/pending_deployments")) {
      if (w.pendingFails) throw new Error("HTTP 502");
      return JSON.stringify(w.environments.map((name) => ({ environment: { name }, wait_timer: 0, reviewers: [] })));
    }
    if (/\/actions\/runs\/[0-9]+\/jobs\?per_page=100$/.test(url)) {
      if (w.jobsFail || (posted && w.afterJobsFail)) throw new Error("HTTP 502");
      if (posted) jobReadsAfter += 1;
      if (posted && jobReadsAfter >= 2 && w.jobsAfterSecond) return JSON.stringify({ total_count: w.jobsAfterSecond.length, jobs: w.jobsAfterSecond });
      if (posted && w.jobsAfter) return JSON.stringify({ total_count: w.jobsAfter.length, jobs: w.jobsAfter });
      if (w.jobs) return JSON.stringify({ total_count: w.jobsTotal ?? w.jobs.length, jobs: w.jobs });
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
      if (posted && w.afterFails) throw new Error("HTTP 502");
      if (posted) runReadsAfter += 1;
      if (posted && w.completesOnRead && runReadsAfter >= w.completesOnRead) return JSON.stringify({ ...w.run, status: "completed", conclusion: "cancelled" });
      if (ended) return JSON.stringify({ ...w.run, status: "completed", conclusion: "cancelled" });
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

async function watch(w, data) {
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "wd-held-"));
  const output = path.join(dir, "out.txt");
  let printed = "";
  const code = await main([], { GITHUB_OUTPUT: output, GITHUB_REPOSITORY: "o/r" }, { exec: w.exec, fetch: w.fetch, now: NOW, write: (t) => { printed += t; }, data, clock: () => NOW });
  const out = Object.fromEntries(fs.readFileSync(output, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2)));
  return { code, out, text: printed };
}

async function cancel(w, ids = String(HELD_ID)) {
  let printed = "";
  const code = await main(["--cancel-held", ids], { GITHUB_REPOSITORY: "o/r" }, { exec: w.exec, fetch: w.fetch, now: NOW, write: (t) => { printed += t; } });
  return { code, text: printed };
}

test("gate held: a Signer waiting on publish past ten minutes is A_SIGNER_GATE_HELD, named with both verdicts, and a candidate", async () => {
  assert.equal(data.gate_held_minutes, 10);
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
  const young = await watch(world({ run: { ...world().run, created_at: ago(9), run_started_at: ago(9) } }));
  assert.equal(young.out.codes, "", "9 minutes: neither held nor stale");
  const blind = await watch(world({ pendingFails: true }));
  assert.equal(blind.out.codes, "A_RUN_STALE", "an unread pending_deployments leaves it to the stale rule");
  const ingest = world({ run: { ...world().run, path: ".github/workflows/plugins-ingest.yml", name: "Plugins ingest" } });
  assert.equal((await watch(ingest)).out.codes, "A_RUN_STALE");
  assert.ok(!ingest.calls.some((u) => u.endsWith("/pending_deployments")), "only a Signer run is asked what it waits on");
});

test("gateSuspects: sign.yml, waiting, older than the bound, never a ghost or this run", () => {
  const r = world().run;
  const o = { gateHeldMinutes: data.gate_held_minutes, now: NOW };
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
  "the run is younger than gate_held_minutes": { run: { ...world().run, created_at: ago(9), run_started_at: ago(9) } },
  "the run queued for hours, but its publish job has waited only 9 minutes": { jobCreated: ago(9) },
  "how long the publish job has waited cannot be read": { jobsFail: true },
  "the held commit's root IS acknowledged and the gate has had ten minutes or less": { jobCreated: ago(data.gate_held_minutes), verdicts: { [HELD_SHA]: true, [MAIN_SHA]: true } },
  "the held commit's root IS acknowledged, unanswered, but main's head is not": { verdicts: { [HELD_SHA]: true, [MAIN_SHA]: false } },
  "the held commit's root IS acknowledged, unanswered, and main's head verdict is unreadable": { verdicts: { [HELD_SHA]: true, [MAIN_SHA]: answer(503, {}) } },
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

test("UNANSWERED (2026-12-21, Signer 50756341127 held 13 h at an acknowledged commit): cancelled after ten minutes, and the next Signer dispatched", async () => {
  for (const mainSha of [MAIN_SHA, HELD_SHA]) {
    const w = world({ mainSha, verdicts: { [HELD_SHA]: true, [MAIN_SHA]: true } });
    const { code, text } = await cancel(w);
    assert.equal(code, 0, text);
    assert.deepEqual(w.posts.filter((p) => p[2].endsWith("/cancel")), [["-X", "POST", `repos/o/r/actions/runs/${HELD_ID}/cancel`]], `main at ${mainSha.slice(0, 8)}`);
    assert.match(text, /CANCELLED: the gate left an acknowledged commit unanswered/);
    assert.equal(w.posts.filter((p) => p[2].endsWith("/dispatches")).length, 1, "the next Signer run is dispatched");
  }
  const d = (m) => cancelDecision({ run: world().run, environments: ["publish"], waitedMinutes: m, heldVerdict: { ok: true, root_acknowledged: true }, mainSha: MAIN_SHA, mainVerdict: { ok: true, root_acknowledged: true }, gateHeldMinutes: data.gate_held_minutes }).cancel;
  assert.equal(d(data.gate_held_minutes), false, "at the bound: still the gate's");
  assert.equal(d(data.gate_held_minutes + 1), true, "past it: unanswered");
  assert.equal(cancelDecision({ run: world().run, environments: ["publish"], waitedMinutes: 600, heldVerdict: { ok: true, root_acknowledged: null }, mainSha: MAIN_SHA, mainVerdict: { ok: true, root_acknowledged: true }, gateHeldMinutes: data.gate_held_minutes }).cancel, false, "a verdict that is neither is left alone");
});

test("cancelDecision is the only judge, and says the first condition that fails", () => {
  const w = world();
  const ok = { run: w.run, environments: ["publish"], waitedMinutes: 17 * 60, heldVerdict: { ok: true, root_acknowledged: false }, mainSha: MAIN_SHA, mainVerdict: { ok: true, root_acknowledged: true }, gateHeldMinutes: data.gate_held_minutes };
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
  const none = world({ jobCreated: ago(30), verdicts: { [HELD_SHA]: true, [MAIN_SHA]: false } });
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

// ── a run whose job GitHub never gave a runner (Signer 50102488474, 2026-12-17) ──

const LOST_ID = 50102488474;
/** An `updated_at` two seconds after the run began `min` minutes ago, as 50102488474's was. */
const updatedAfter = (min) => new Date(Date.parse(ago(min)) + 2000).toISOString();
const LOST_SHA = "d1c34d905a7d4040330bb7aa0c0aa607deeff8bb";

/** The jobs of 50102488474 as the API listed them: two finished, `publish` queued for good. */
const PUBLISH_JOB = 154477498559;
const LOST_PAIR = `${LOST_ID}:${PUBLISH_JOB}`; // what the watchdog hands cancel-held
const lostJobs = (minutes = 18 * 60, over = {}) => [
  { id: 154477497854, name: "export-alert-state", status: "completed", conclusion: "success", runner_id: 1000865604, runner_name: "GitHub Actions 1000865604", steps: Array(7).fill({}), created_at: ago(minutes) },
  { id: 154477498133, name: "alert-state", status: "completed", conclusion: "success", runner_id: 1000865605, runner_name: "GitHub Actions 1000865605", steps: Array(7).fill({}), created_at: ago(minutes) },
  { id: PUBLISH_JOB, name: "publish", status: "queued", conclusion: null, runner_id: null, runner_name: null, steps: [], created_at: ago(minutes), started_at: ago(minutes), ...over },
];

/** Signer run 50102488474: queued, approved by the gate (nothing pending), 18 hours with no runner. */
function lostWorld(over = {}) {
  return world({
    run: { id: LOST_ID, name: "Signer", path: SIGNER_PATH, status: "queued", event: "workflow_run", head_sha: LOST_SHA, created_at: ago(18 * 60), updated_at: updatedAfter(18 * 60), run_started_at: ago(18 * 60), run_attempt: 1, html_url: `https://github.com/o/r/actions/runs/${LOST_ID}` },
    environments: [],
    jobs: lostJobs(),
    verdicts: { [LOST_SHA]: true, [MAIN_SHA]: true }, // acknowledged: cancelDecision would refuse it, and is never asked
    ...over,
  });
}

/** `readAt`: when the watchdog job read the jobs; three minutes ago unless said, so no grace wait; null: no `--read-at` at all. */
async function cancelLost(w, ids = LOST_PAIR, env = {}, data, readAt = ago(3)) {
  let printed = "";
  const code = await main(["--cancel-lost", ids, ...(readAt === null ? [] : ["--read-at", readAt])], { GITHUB_REPOSITORY: "o/r", ...env }, { exec: w.exec, fetch: w.fetch, now: NOW, write: (t) => { printed += t; }, data, sleep: w.sleep, clock: () => NOW });
  return { code, text: printed };
}

const CANCEL = (id) => ["-X", "POST", `repos/o/r/actions/runs/${id}/cancel`];
const FORCE = (id) => ["-X", "POST", `repos/o/r/actions/runs/${id}/force-cancel`];

test("lost: 50102488474's shape (approved, queued, no runner, no step, 18 h) is stale under A_RUN_STALE with its id, and a candidate", async () => {
  const w = lostWorld();
  const { code, out, text } = await watch(w);
  assert.equal(code, 1);
  assert.equal(out.codes, "A_RUN_STALE", "the existing code, so the alarm stays as it was");
  assert.equal(out.ids, String(LOST_ID), "with its id, so a new lost run pages at once");
  assert.equal(out.held, "");
  assert.equal(out.lost, LOST_PAIR);
  assert.match(text, /1 STALE run\(s\)/);
  assert.ok(text.includes(`Signer #${LOST_ID} (workflow_run): queued for 18 h`));
  assert.match(text, /LOST: job `publish` queued for 18 h with no runner and no step; no job is in progress and no deployment waits for an answer/);
  assert.match(text, /to be cancelled by this run's `cancel-held` job, which re-checks every condition first \(force-cancel once, if the cancel is refused\)/);
  assert.match(text, /1 of them LOST .*nothing for a person to do unless the cancel is refused/);
  assert.doesNotMatch(text, /Re-run it, or cancel it/, "it is cancelled by itself, nothing to re-run");
  assert.deepEqual(w.posts, [], "the watchdog job never cancels");
});

test("lost: cancel-lost cancels it, then dispatches sign.yml on main when no Signer is on its way", async () => {
  const w = lostWorld({ signerRuns: [{ id: LOST_ID, status: "queued" }] }); // itself, still listed
  const { code, text } = await cancelLost(w);
  assert.equal(code, 0);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID), DISPATCH], "the cancel, then the dispatch, and no force-cancel");
  assert.match(text, new RegExp(`Signer #${LOST_ID}: job \`publish\` never got a runner \\(18 h\\): CANCELLED \\(the run reads completed\\)\\.`));
  assert.match(text, /sign\.yml dispatched on main/);
});

test("lost: a Signer already on its way is left alone, and a run of another workflow is cancelled with no dispatch", async () => {
  const on = lostWorld({ signerRuns: [{ id: 50200000000, status: "pending" }] });
  const a = await cancelLost(on);
  assert.deepEqual(on.posts, [CANCEL(LOST_ID)]);
  assert.match(a.text, /already pending \(#50200000000\); nothing dispatched/);
  const ingest = lostWorld({ run: { ...lostWorld().run, path: ".github/workflows/plugins-ingest.yml", name: "Plugins ingest" } });
  const b = await cancelLost(ingest);
  assert.deepEqual(ingest.posts, [CANCEL(LOST_ID)], "only a Signer run is followed by a dispatch");
  assert.match(b.text, /Plugins ingest #50102488474: .*CANCELLED/);
  assert.equal(b.code, 0);
});

test("lost: the rule is for every workflow the watchdog watches, not only Signer", async () => {
  const w = lostWorld({ run: { ...lostWorld().run, path: ".github/workflows/moderation-coverage.yml", name: "Moderation coverage", status: "in_progress" } });
  const { out, text } = await watch(w);
  assert.equal(out.lost, LOST_PAIR, "`check` succeeded, `alert` never got a runner: the 2026-11-05 shape");
  assert.match(text, /LOST: job `publish`/);
});

test("lost: a run with a job in progress is never cancelled, whatever else waits", async () => {
  const jobs = [...lostJobs(), { name: "pages", status: "in_progress", runner_name: "GitHub Actions 7", runner_id: 7, steps: [{}], created_at: ago(3) }];
  const w = lostWorld({ jobs });
  const { out, text } = await watch(w);
  assert.equal(out.lost, "");
  assert.equal(out.codes, "A_RUN_STALE", "still stale and alarmed, only not cancelled");
  assert.doesNotMatch(text, /LOST/);
  const c = await cancelLost(w);
  assert.deepEqual(w.posts, []);
  assert.match(c.text, /not cancelled: job `pages` is in progress, so a step may be running/);
  assert.equal(c.code, 0);
});

test("lost: a job that has waited 29 minutes is not lost, 30 is", async () => {
  const run = { ...lostWorld().run, path: ".github/workflows/moderation-coverage.yml", name: "Moderation coverage", created_at: ago(18 * 60), run_started_at: ago(18 * 60) };
  assert.equal(LOST_JOB_MINUTES, 30);
  const young = lostWorld({ run, jobs: lostJobs(29) });
  assert.equal((await watch(young)).out.lost, "", "the run is old, the job is not");
  const c = await cancelLost(young);
  assert.deepEqual(young.posts, []);
  assert.match(c.text, /not cancelled: no job has waited 30 min or more with no runner and no step/);
  assert.equal((await watch(lostWorld({ run, jobs: lostJobs(30) }))).out.lost, LOST_PAIR);
  assert.equal((await watch(lostWorld({ run, jobs: lostJobs(31) }))).out.lost, LOST_PAIR);
});

test("lost: a Signer run is lost after 10 minutes, before it is stale, and leaves the young ones", async () => {
  assert.equal(LOST_SIGNER_JOB_MINUTES, 10);
  const at = (m, over = {}) => lostWorld({ run: { ...lostWorld().run, created_at: ago(m), run_started_at: ago(m), updated_at: ago(m), ...over }, jobs: lostJobs(m) });
  const early = at(9);
  assert.equal((await watch(early)).out.lost, "", "9 minutes: a slow runner");
  const c = await cancelLost(early);
  assert.deepEqual(early.posts, []);
  assert.match(c.text, /not cancelled: it is younger than 10 min/);
  const w = at(10);
  const { out, text } = await watch(w);
  assert.equal(out.lost, LOST_PAIR);
  assert.equal(out.codes, "A_RUN_STALE");
  assert.doesNotMatch(text, /in progress or queued and younger/, "it is not also counted as fine");
  await cancelLost(w);
  assert.deepEqual(w.posts[0], CANCEL(LOST_ID));
  const other = at(12, { path: ".github/workflows/moderation-coverage.yml", name: "Moderation coverage" });
  assert.equal((await watch(other)).out.lost, "", "any other workflow keeps 30 minutes");
  const fresh = lostWorld({ run: { ...lostWorld().run, created_at: ago(25), run_started_at: ago(25), updated_at: ago(25) }, jobs: lostJobs(3) });
  assert.equal((await watch(fresh)).out.lost, "", "the run waited its turn; the job is new");
});

test("lost: a job with a runner, a step, or fields that are not as GitHub states them is not lost", () => {
  const job = lostJobs()[2];
  assert.equal(Math.round(noRunnerMinutes(job, NOW)), 18 * 60);
  assert.equal(noRunnerMinutes({ ...job, status: "waiting" }, NOW), null, "a job waiting is on a protection rule: the held path owns it");
  for (const [name, over] of Object.entries({
    "in progress": { status: "in_progress" }, "completed": { status: "completed" }, "pending": { status: "pending" },
    "a runner name": { runner_name: "GitHub Actions 9" }, "a runner id": { runner_id: 9 },
    "a step": { steps: [{ name: "Set up job" }] }, "no steps field": { steps: undefined }, "no created_at": { created_at: undefined },
  })) assert.equal(noRunnerMinutes({ ...job, ...over }, NOW), null, name);
  assert.equal(noRunnerMinutes({ ...job, runner_name: "" }, NOW) > 0, true, "an empty runner name is no runner");
});

test("lost: a run waiting on a deployment protection rule is the held case or the stale rule, never lost", async () => {
  // Held: the gate has not answered, `pending_deployments` names `publish`. Its own rule takes it.
  const held = world({ jobs: lostJobs(17 * 60), verdicts: { [HELD_SHA]: false, [MAIN_SHA]: true } });
  const h = await watch(held);
  assert.equal(h.out.codes, "A_SIGNER_GATE_HELD");
  assert.equal(h.out.held, String(HELD_ID));
  assert.equal(h.out.lost, "", "not also lost");
  assert.doesNotMatch(h.text, /LOST/);
  // The gate's verdict says it would not be cancelled: still not lost, only alarmed.
  const kept = world({ jobs: lostJobs(30), jobCreated: ago(30), verdicts: { [HELD_SHA]: true, [MAIN_SHA]: false } });
  const k = await watch(kept);
  assert.equal(k.out.lost, "");
  assert.match(k.text, /not cancelled: main's head root is not acknowledged/);
  // Another environment waits for an answer: the stale rule, with a pending deployment it is not lost.
  const other = lostWorld({ run: { ...lostWorld().run, status: "waiting" }, environments: ["alerts"] });
  const o = await watch(other);
  assert.equal(o.out.codes, "A_RUN_STALE");
  assert.equal(o.out.lost, "");
  const c = await cancelLost(other);
  assert.deepEqual(other.posts, []);
  assert.match(c.text, /not cancelled: a deployment waits for an answer on environment alerts, which is not a lost job/);
  // What it waits on cannot be read: never lost.
  const blind = lostWorld({ pendingFails: true });
  assert.equal((await watch(blind)).out.lost, "");
  assert.match((await cancelLost(blind)).text, /not cancelled: what it waits on could not be read/);
  assert.deepEqual(blind.posts, []);
});

test("lost: jobs that cannot be read in full leave the run alarmed and alone", async () => {
  for (const over of [{ jobsFail: true }, { jobs: lostJobs(), jobsTotal: 101 }]) {
    const w = lostWorld(over);
    const { out } = await watch(w);
    assert.equal(out.codes, "A_RUN_STALE");
    assert.equal(out.lost, "");
    const c = await cancelLost(w);
    assert.deepEqual(w.posts, []);
    assert.match(c.text, /not cancelled: its jobs could not be read in full/);
  }
  assert.equal(readJobs("o/r", 1, { exec: () => JSON.stringify({ jobs: "x" }) }), null);
  assert.equal(readJobs("o/r", 1, { exec: () => "not json" }), null);
});

test("lost: a cancel GitHub refuses is followed by one force-cancel, and both outcomes are in the summary", async () => {
  const accepted = lostWorld({ postFails: true, signerRuns: [{ id: LOST_ID, status: "queued" }] });
  const a = await cancelLost(accepted);
  assert.deepEqual(accepted.posts, [CANCEL(LOST_ID), FORCE(LOST_ID), DISPATCH], "cancel refused, force-cancel once, then the dispatch");
  assert.match(a.text, /the cancel was refused \(HTTP 409: Cannot cancel\); the force-cancel was accepted and the run reads completed: CANCELLED/);
  assert.equal(a.code, 0);
  const refused = lostWorld({ postFails: true, forceFails: true, signerRuns: [{ id: LOST_ID, status: "queued" }] });
  const r = await cancelLost(refused);
  assert.deepEqual(refused.posts, [CANCEL(LOST_ID), FORCE(LOST_ID)], "one force-cancel, never a second, and no dispatch for a run still standing");
  assert.equal(r.code, 1, "a refusal stays red");
  assert.match(r.text, /the cancel was refused \(HTTP 409: Cannot cancel\); the force-cancel was refused too \(HTTP 409: Cannot force-cancel\)/);
  assert.ok(r.text.includes(`gh run cancel ${LOST_ID}`));
  assert.match(r.text, /ghosts/);
});

test("lost: this watchdog run and a known ghost are never cancelled", async () => {
  const self = lostWorld();
  const s = await cancelLost(self, LOST_PAIR, { GITHUB_RUN_ID: String(LOST_ID) });
  assert.deepEqual(self.posts, []);
  assert.match(s.text, /not cancelled: it is this watchdog run/);
  const watching = await main([], { GITHUB_RUN_ID: String(LOST_ID), GITHUB_REPOSITORY: "o/r" }, { exec: lostWorld().exec, fetch: lostWorld().fetch, now: NOW, write: () => {} });
  assert.equal(watching, 0, "not even judged by the verdict");
  const ghostId = data.ghosts[0].id;
  const ghost = lostWorld({ run: { ...lostWorld().run, id: ghostId } });
  const g = await cancelLost(ghost, `${ghostId}:${PUBLISH_JOB}`);
  assert.deepEqual(ghost.posts, []);
  assert.match(g.text, /not cancelled: it is a known ghost/);
  const v = await watch(ghost);
  assert.equal(v.out.lost, "", "a ghost is said once as a ghost, not lost");
  assert.equal(v.code, 0);
});

test("lost: a run that changed since the watchdog looked is not cancelled", async () => {
  for (const [name, reread, why] of [
    ["finished", { ...lostWorld().run, status: "completed" }, /its status is completed/],
    ["another run answered", { ...lostWorld().run, id: LOST_ID + 1 }, /GitHub answered with another run/],
    ["another commit", { ...lostWorld().run, head_sha: MAIN_SHA }, /commit changed between two reads/],
    ["a re-run that is young", { ...lostWorld().run, created_at: ago(5), run_started_at: ago(5), run_attempt: 2 }, /it is younger than 10 min/],
  ]) {
    const w = lostWorld({ reread });
    const { text } = await cancelLost(w);
    assert.deepEqual(w.posts, [], name);
    assert.match(text, why, name);
  }
});

test("lost: candidates that are not 1 to 10 run:job pairs, or a bad read time, are not looked at", async () => {
  const eleven = Array.from({ length: MAX_CANCEL_CANDIDATES + 1 }, (_, i) => `${i + 1}:${i + 100}`).join(",");
  for (const ids of ["", "1;2", "1,,2", "x", "1", "1:", "1:2:3", "1:2+", "1:2+3+4+5+6+7", `${LOST_ID}`, "1:2,1:3", eleven]) {
    const w = lostWorld();
    const { text } = await cancelLost(w, ids);
    assert.deepEqual(w.posts, []);
    assert.deepEqual(w.calls, [], `nothing read for ${JSON.stringify(ids)}`);
    assert.match(text, /Nothing looked at/);
  }
  for (const readAt of [null, "", "2026-11-10", "2026-11-10T12:00:00+00:00", "2026-11-10 12:00:00Z", `${ago(3)}; x`, ago(-10)]) {
    const w = lostWorld();
    const { text } = await cancelLost(w, LOST_PAIR, {}, undefined, readAt);
    assert.deepEqual(w.posts, [], String(readAt));
    assert.deepEqual(w.calls, [], `nothing read for the read time ${String(readAt)}`);
    assert.match(text, /Nothing looked at/);
  }
  assert.deepEqual([...parseLostCandidates("1:2+3,4:5")], [["1", [2, 3]], ["4", [5]]]);
  assert.equal(ISO_UTC_RE.test(NOW.toISOString()), true);
});

test("lostDecision is the only judge, and says the first condition that fails", () => {
  const w = lostWorld();
  const ok = { run: w.run, jobs: lostJobs(), pendingEnvironments: [], now: NOW };
  assert.equal(lostDecision(ok).lost, true);
  assert.deepEqual(lostDecision(ok).jobs.map((j) => j.name), ["publish"]);
  for (const status of ["completed", "pending", "requested"]) assert.match(lostDecision({ ...ok, run: { ...w.run, status } }).why, /^its status is /, status);
  assert.match(lostDecision({ ...ok, run: { ...w.run, created_at: ago(9), run_started_at: ago(9) } }).why, /younger than 10 min/, "never a run younger than the bound");
  assert.match(lostDecision({ ...ok, jobs: null }).why, /could not be read in full/);
  assert.match(lostDecision({ ...ok, pendingEnvironments: null }).why, /could not be read/);
  assert.match(lostDecision({ ...ok, pendingEnvironments: undefined }).why, /could not be read/, "not asked is not empty");
  assert.match(lostDecision({ ...ok, selfRunId: LOST_ID }).why, /this watchdog run/);
  assert.match(lostDecision({ ...ok, ghostIds: new Set([LOST_ID]) }).why, /known ghost/);
});

test("lost: at most ten are handed to cancel-held, and at most twenty runs have their jobs read", async () => {
  const many = Array.from({ length: 25 }, (_, i) => ({ id: 60000000000 + i, name: "Plugins ingest", path: ".github/workflows/plugins-ingest.yml", status: "queued", event: "schedule", head_sha: LOST_SHA, created_at: ago(120), updated_at: ago(119), run_started_at: ago(120), run_attempt: 1, html_url: `https://github.com/o/r/actions/runs/${60000000000 + i}` }));
  const reads = [];
  const exec = (_gh, args) => {
    const url = args[1];
    if (/\/actions\/runs\/[0-9]+\/jobs\?/.test(url)) { reads.push(url); return JSON.stringify({ total_count: 1, jobs: [lostJobs(120)[2]] }); }
    if (url.endsWith("/pending_deployments")) return "[]";
    if (url.includes("/actions/workflows/")) return JSON.stringify({ total_count: 1, workflow_runs: [{ updated_at: ago(5) }] });
    if (url.includes("status=queued")) return JSON.stringify({ total_count: 25, workflow_runs: many });
    return JSON.stringify({ total_count: 0, workflow_runs: [] });
  };
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "wd-lost-"));
  const output = path.join(dir, "out.txt");
  let printed = "";
  await main([], { GITHUB_OUTPUT: output, GITHUB_REPOSITORY: "o/r" }, { exec, now: NOW, write: (t) => { printed += t; } });
  const out = Object.fromEntries(fs.readFileSync(output, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2)));
  assert.equal(MAX_LOST_READS, 20);
  assert.equal(reads.length, 20, "the jobs of twenty runs, not twenty-five");
  assert.equal(out.lost.split(",").length, 10);
  assert.equal(out.ids.split(",").length, 25, "all twenty-five are still alarmed, each with its id");
  assert.match(printed, /not cancelled in this pass: more than 10 lost runs/);
  assert.match(printed, /25 stale or untried runs, the jobs of the first 20 were read/);
});

test("lost: the cancel-held job has a second step for it, with the same limits", () => {
  const src = workflowFile("run-watchdog.yml");
  const job = /\n  cancel-held:\n([\s\S]*)$/.exec(src)[1];
  assert.match(job, /if: always\(\) && !cancelled\(\) && \(needs\.watchdog\.outputs\.held != '' \|\| needs\.watchdog\.outputs\.lost != ''\)/);
  assert.match(job, /node tools\/run-watchdog\.mjs --cancel-lost "\$LOST" --read-at "\$READ_AT"/);
  assert.match(job, /LOST: \$\{\{ needs\.watchdog\.outputs\.lost \}\}/);
  assert.match(job, /READ_AT: \$\{\{ needs\.watchdog\.outputs\.read_at \}\}/);
  assert.match(job, /pair='\[0-9\]\{1,20\}:\[0-9\]\{1,20\}\(\\\+\[0-9\]\{1,20\}\)\{0,4\}'/, "run:job+job pairs, digits only, up to five jobs");
  assert.match(job, /\^\$pair\(,\$pair\)\{0,9\}\$/, "up to ten pairs");
  assert.match(job, /\^\[0-9\]\{4\}-\[0-9\]\{2\}-\[0-9\]\{2\}T\[0-9\]\{2\}:\[0-9\]\{2\}:\[0-9\]\{2\}\(\\\.\[0-9\]\{1,3\}\)\?Z\$/, "the read time is an ISO UTC time, nothing else");
  assert.match(job, /timeout-minutes: 10/, "the two-minute grace and up to ten runs fit");
  assert.match(job, /if: needs\.watchdog\.outputs\.held != ''/, "the held step runs only for a held candidate");
  assert.match(job, /if: \$\{\{ !cancelled\(\) && needs\.watchdog\.outputs\.lost != '' \}\}/, "the lost step runs even when the held step failed");
  assert.equal([...job.matchAll(/\^\[0-9\]\{1,20\}\(,\[0-9\]\{1,20\}\)\{0,9\}\$/g)].length, 1, "the held ids are checked as digits, up to ten");
  assert.doesNotMatch(job, /environment:|secrets\./);
  assert.equal(src.match(/actions: write/g).length, 1, "still one job, and only it, writes to actions");
  const verdict = /\n  watchdog:\n([\s\S]*?)\n  alert-state:/.exec(src)[1];
  assert.match(verdict, /lost: \$\{\{ steps\.verdict\.outputs\.lost \}\}/);
  assert.match(verdict, /read_at: \$\{\{ steps\.verdict\.outputs\.read_at \}\}/);
});

// ── a ghost row nobody has asked GitHub to cancel is cancelled when it is lost ──

/** The data file with these ghost rows only (the rest as it is), so no test depends on which real row is untried today. */
const withGhosts = (ghosts) => ({ ...loadData(), ghosts });
const ROW = (over = {}) => ({ id: LOST_ID, workflow: "Signer", created_at: ago(18 * 60), ...over });

test("ghost rows: untried is `cancel_tried: false`; every other row is a refusal", () => {
  const s = ghostIdSets([ROW({ id: 1 }), ROW({ id: 2, cancel_tried: false }), ROW({ id: 3, cancel_tried: true })]);
  assert.deepEqual([...s.all], [1, 2, 3]);
  assert.deepEqual([...s.untried], [2]);
  assert.deepEqual([...s.refused], [1, 3], "a row with no cancel_tried is one GitHub refused, as the first six always were");
});

test("untried ghost: a lost one is no new page, is handed to cancel-held, and is cancelled with the Signer dispatch", async () => {
  const data = withGhosts([ROW({ cancel_tried: false })]);
  const w = lostWorld({ signerRuns: [{ id: LOST_ID, status: "queued" }] });
  const v = await watch(w, data);
  assert.equal(v.code, 0, "a ghost is never stale: nothing new to page");
  assert.equal(v.out.codes, "");
  assert.equal(v.out.ids, "");
  assert.equal(v.out.lost, LOST_PAIR);
  assert.match(v.text, new RegExp(`Stuck and never cancelled, LOST \\(no job has a runner\\): Signer #${LOST_ID}\\. This run's \`cancel-held\` job cancels them`));
  assert.match(v.text, /a person sets the row's `cancel_tried` to `true`/);
  assert.doesNotMatch(v.text, /Known ghosts/);
  const c = await cancelLost(w, LOST_PAIR, {}, data);
  assert.equal(c.code, 0);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID), DISPATCH]);
  assert.match(c.text, /CANCELLED/);
});

test("untried ghost: a refused cancel is force-cancelled once, and when both are refused the summary says to flip the row", async () => {
  const data = withGhosts([ROW({ cancel_tried: false })]);
  const w = lostWorld({ postFails: true, forceFails: true });
  const c = await cancelLost(w, LOST_PAIR, {}, data);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID), FORCE(LOST_ID)]);
  assert.equal(c.code, 1, "red until a person flips the row");
  assert.match(c.text, /the force-cancel was refused too .*a person sets this ghost row's `cancel_tried` to `true` in tools\/run-watchdog-data\.mjs/);
  const plain = await cancelLost(lostWorld({ postFails: true, forceFails: true }), LOST_PAIR, {}, withGhosts([]));
  assert.doesNotMatch(plain.text, /ghost row's/, "a run that is no ghost row is told as before");
  assert.match(plain.text, /adds its id to `ghosts`/);
});

test("tried ghost: a row GitHub refused (cancel_tried true, or no field) is never looked at, cancelled or listed as lost", async () => {
  for (const row of [ROW({ cancel_tried: true }), ROW()]) {
    const data = withGhosts([row]);
    const w = lostWorld();
    const v = await watch(w, data);
    assert.equal(v.out.lost, "", JSON.stringify(row));
    assert.equal(v.code, 0);
    assert.match(v.text, new RegExp(`Known ghosts \\(GitHub will neither cancel nor delete them, nothing to do\\): Signer #${LOST_ID}`));
    assert.ok(!w.calls.some((u) => u.includes("/jobs?")), "its jobs are not even read");
    const c = await cancelLost(w, LOST_PAIR, {}, data);
    assert.deepEqual(w.posts, []);
    assert.match(c.text, /not cancelled: it is a known ghost/);
  }
});

test("untried ghost: one that is not lost (a job in progress) keeps the old words, and nothing is cancelled", async () => {
  const data = withGhosts([ROW({ cancel_tried: false })]);
  const w = lostWorld({ jobs: [...lostJobs(), { name: "pages", status: "in_progress", runner_name: "GitHub Actions 7", runner_id: 7, steps: [{}], created_at: ago(3) }] });
  const v = await watch(w, data);
  assert.equal(v.out.lost, "");
  assert.match(v.text, /Stuck and not cancelled yet \(nobody has asked GitHub, and the watchdog cancels only a run with a job that never got a runner, so a run with no jobs is the owner's: `gh run cancel <id>`/);
  const c = await cancelLost(w, LOST_PAIR, {}, data);
  assert.deepEqual(w.posts, []);
  assert.match(c.text, /is in progress/);
});

test("untried ghost: after the stale lost runs, so a ghost never takes a real run's place among the ten", async () => {
  const stale = (id) => ({ id, name: "Plugins ingest", path: ".github/workflows/plugins-ingest.yml", status: "queued", event: "schedule", head_sha: LOST_SHA, created_at: ago(120), updated_at: ago(119), run_started_at: ago(120), run_attempt: 1, html_url: "u" });
  const runs = [stale(61000000001), stale(LOST_ID), stale(61000000002)];
  const exec = (_gh, args) => {
    const url = args[1];
    if (/\/actions\/runs\/[0-9]+\/jobs\?/.test(url)) return JSON.stringify({ total_count: 1, jobs: [lostJobs(120)[2]] });
    if (url.endsWith("/pending_deployments")) return "[]";
    if (url.includes("/actions/workflows/")) return JSON.stringify({ total_count: 1, workflow_runs: [{ updated_at: ago(5) }] });
    if (url.includes("status=queued")) return JSON.stringify({ total_count: 3, workflow_runs: runs });
    return JSON.stringify({ total_count: 0, workflow_runs: [] });
  };
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? "/tmp", "wd-ghost-"));
  const output = path.join(dir, "out.txt");
  const code = await main([], { GITHUB_OUTPUT: output, GITHUB_REPOSITORY: "o/r" }, { exec, now: NOW, write: () => {}, data: withGhosts([ROW({ cancel_tried: false })]) });
  const out = Object.fromEntries(fs.readFileSync(output, "utf8").trim().split("\n").map((l) => l.split(/=(.*)/s).slice(0, 2)));
  assert.equal(code, 1, "the two stale runs are red");
  assert.equal(out.ids, "61000000001,61000000002", "the ghost is not alarmed");
  assert.equal(out.lost, `61000000001:${PUBLISH_JOB},61000000002:${PUBLISH_JOB},${LOST_PAIR}`, "stale first, then the untried ghost");
});

// ── review of 837b87c8: F1 updated_at, F2 waiting jobs, F3 confirm the end, F5 no jobs ──

test("F1: a run updated less than its bound ago is not lost, even when its job is old; 50102488474's own two-second update is", async () => {
  const w = lostWorld();
  assert.equal(Date.parse(w.run.updated_at) - Date.parse(w.run.created_at), 2000, "the fixture is the real run's shape");
  assert.equal((await watch(w)).out.lost, LOST_PAIR);
  for (const [name, updated_at, why] of [
    ["updated 3 minutes ago (a `queue: max` group advanced)", ago(3), /it was updated less than 10 min ago/],
    ["updated 9 minutes ago", ago(9), /it was updated less than 10 min ago/],
    ["no updated_at", undefined, /when it was last updated could not be read/],
    ["an updated_at that is not a date", "soon", /when it was last updated could not be read/],
  ]) {
    const x = lostWorld({ run: { ...w.run, updated_at } });
    assert.equal((await watch(x)).out.lost, "", name);
    const c = await cancelLost(x);
    assert.deepEqual(x.posts, [], name);
    assert.match(c.text, why, name);
  }
  assert.equal(lostDecision({ run: { ...w.run, updated_at: ago(10) }, jobs: lostJobs(), pendingEnvironments: [], now: NOW }).lost, true, "exactly 10 minutes counts");
});

test("F2: a job `waiting` is on a protection rule and is never a lost runner", async () => {
  const w = lostWorld({ jobs: lostJobs(18 * 60, { status: "waiting" }) });
  const { out } = await watch(w);
  assert.equal(out.codes, "A_RUN_STALE");
  assert.equal(out.lost, "");
  const c = await cancelLost(w);
  assert.deepEqual(w.posts, []);
  assert.match(c.text, /no job has waited 10 min or more with no runner and no step/);
});

test("F3: CANCELLED only when the run reads completed after the wait; the wait is five seconds, once", async () => {
  assert.equal(CANCEL_SETTLE_MS, 5000);
  const w = lostWorld({ signerRuns: [{ id: LOST_ID, status: "queued" }] });
  const c = await cancelLost(w);
  assert.deepEqual(w.slept, [5000]);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID), DISPATCH]);
  assert.match(c.text, /CANCELLED \(the run reads completed\)/);
  // The read after the POST is after the wait: sleep is asked before the run is read again.
  const order = [];
  const x = lostWorld();
  const exec = x.exec;
  x.exec = (gh, args) => { order.push(args[1] === "-X" ? `POST ${args[3].split("/").pop()}` : "GET"); return exec(gh, args); };
  x.sleep = async () => { order.push("sleep"); };
  await cancelLost(x);
  const at = order.indexOf("POST cancel");
  assert.deepEqual(order.slice(at, at + 3), ["POST cancel", "sleep", "GET"], "the cancel, the wait, then the run is read");
});

test("F3: an accepted cancel that leaves the run standing is force-cancelled once, and CANCELLED waits for the second read", async () => {
  const w = lostWorld({ endsOn: "force", signerRuns: [{ id: LOST_ID, status: "queued" }] });
  const c = await cancelLost(w);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID), FORCE(LOST_ID), DISPATCH]);
  assert.deepEqual(w.slept, [5000, 20_000, 5000], "5 s, then 20 s more, then the force-cancel's 5 s");
  assert.match(c.text, /the cancel was accepted, but the run still reads queued after 25 s with nothing running; the force-cancel was accepted and the run reads completed: CANCELLED\./);
  assert.equal(c.code, 0);
});

test("F3: a run that survives both calls is red, is not reported cancelled, and a Signer is not dispatched for it", async () => {
  const w = lostWorld({ endsOn: "never", signerRuns: [] });
  const c = await cancelLost(w);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID), FORCE(LOST_ID)], "one force-cancel, never a second");
  assert.equal(c.code, 1);
  assert.doesNotMatch(c.text, /CANCELLED/);
  assert.match(c.text, /the force-cancel was accepted, but the run still reads queued after 5 s; the owner runs `gh run cancel 50102488474`/);
  assert.equal(c.text.includes("sign.yml dispatched"), false);
});

test("F3: an accepted cancel whose run cannot be read again is neither CANCELLED nor force-cancelled nor red", async () => {
  const w = lostWorld({ afterFails: true });
  const c = await cancelLost(w);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID)], "no force-cancel on a guess, no dispatch");
  assert.equal(c.code, 0);
  assert.doesNotMatch(c.text, /CANCELLED/);
  assert.match(c.text, /the cancel was accepted, but the run could not be read again; the next pass says whether it ended/);
});

test("F5: an untried ghost row with no jobs at all is never lost and keeps the `gh run cancel` advice", async () => {
  const data = withGhosts([ROW({ cancel_tried: false })]);
  const w = lostWorld({ jobs: [] }); // total_count 0, as the five 2026-12-07 runs read
  const v = await watch(w, data);
  assert.equal(v.out.lost, "");
  assert.equal(v.code, 0);
  assert.match(v.text, /Stuck and not cancelled yet \(nobody has asked GitHub, and the watchdog cancels only a run with a job that never got a runner, so a run with no jobs is the owner's: `gh run cancel <id>` for each, then drops its row\): Signer #50102488474\./);
  assert.doesNotMatch(v.text, /LOST/);
  const c = await cancelLost(w, LOST_PAIR, {}, data);
  assert.deepEqual(w.posts, []);
  assert.match(c.text, /no job has waited 10 min or more/);
  const src = fs.readFileSync(path.join(ROOT, "tools", "run-watchdog-data.mjs"), "utf8");
  assert.match(src, /These five have NO jobs at all/);
  assert.match(fs.readFileSync(path.join(ROOT, "docs", "RUNBOOK.md"), "utf8"), /The five 2026-12-07 incident rows have no jobs at all, so they never qualify/);
});

// ── review of ee8358a3: S2 never force-cancel cleanup jobs; F1 wait, then the same job ──

const afterCancel = (name, over = {}) => ({ id: 900000000001, name, status: "queued", conclusion: null, runner_id: null, runner_name: null, steps: [], created_at: new Date(NOW.getTime() + 3000).toISOString(), ...over });

test("S2: an always() cleanup job that appears after the cancel means no force-cancel, and it is not red", async () => {
  // plugins-moderation's `settled`, an `*-alert-save`: they run after a cancel, and the run stays standing meanwhile.
  const w = lostWorld({ endsOn: "never", jobsAfter: [...lostJobs(), afterCancel("settled")] });
  const c = await cancelLost(w);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID)], "no force-cancel, no dispatch");
  assert.equal(c.code, 0);
  assert.match(c.text, /the cancel was accepted; cleanup jobs running \(`settled`\), so no force-cancel; a later pass looks again\./);
  assert.doesNotMatch(c.text, /CANCELLED/);
  // No clock: a job with an id that was not there before the cancel stops the force, whatever its created_at says.
  const oldStamp = lostWorld({ endsOn: "never", jobsAfter: [...lostJobs(), afterCancel("alert-save", { id: 900000000002, status: "completed", conclusion: "success", created_at: ago(600) })] });
  await cancelLost(oldStamp);
  assert.deepEqual(oldStamp.posts, [CANCEL(LOST_ID)], "a new id is a new job, even one stamped long ago");
});

test("S2: cancelAndConfirm compares job ids before and after the cancel, and the jobs the watchdog saw", async () => {
  const run = (jobsAfter, args) => {
    const w = lostWorld({ endsOn: "never", jobsAfter });
    return cancelAndConfirm("o/r", LOST_ID, { exec: w.exec, sleep: w.sleep, ...args }).then((out) => ({ w, out }));
  };
  const before = new Set(lostJobs().map((j) => j.id));
  const forced = await run(lostJobs(), { before, wanted: [PUBLISH_JOB] });
  assert.deepEqual(forced.w.posts, [CANCEL(LOST_ID), FORCE(LOST_ID)], "the same jobs, still queued: GitHub ignored the cancel");
  const none = await run(lostJobs(), { before, wanted: [] });
  assert.deepEqual(none.w.posts, [CANCEL(LOST_ID)], "no job named: nothing to compare, nothing forced");
  assert.match(none.out.line, /none named/);
  // A job that was already there (an `always()` one waiting for its turn) starts running: not ignored, not forced.
  const waiting = { id: 900000000003, name: "alert-save", status: "queued", conclusion: null, runner_name: null, runner_id: null, steps: [], created_at: ago(600) };
  const started = await run([...lostJobs(), { ...waiting, status: "in_progress", runner_name: "GitHub Actions 3", runner_id: 3, steps: [{}] }], { before: new Set([...before, waiting.id]), wanted: [PUBLISH_JOB] });
  assert.deepEqual(started.w.posts, [CANCEL(LOST_ID)], "an old job id in progress means no force");
  assert.match(started.out.line, /cleanup jobs running \(`alert-save`\)/);
  const unknown = await run(lostJobs(), {});
  assert.deepEqual(unknown.w.posts, [CANCEL(LOST_ID)], "no ids from before the cancel: every job is new");
});

test("S2: a job in progress means no force-cancel", async () => {
  const w = lostWorld({ endsOn: "never", jobsAfter: [...lostJobs(), afterCancel("alert-save", { status: "in_progress", runner_name: "GitHub Actions 5", runner_id: 5, steps: [{}], created_at: ago(2) })] });
  const c = await cancelLost(w);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID)]);
  assert.equal(c.code, 0);
  assert.match(c.text, /cleanup jobs running \(`alert-save`\)/);
  // The next pass: a job in progress is not lost, only alarmed.
  const next = await watch(lostWorld({ jobs: [...lostJobs(), afterCancel("alert-save", { status: "in_progress", created_at: ago(2) })] }));
  assert.equal(next.out.lost, "");
  assert.equal(next.out.codes, "A_RUN_STALE");
});

test("S2: nothing running, nothing new, and the run still standing is force-cancelled, once", async () => {
  const w = lostWorld({ endsOn: "force", jobsAfter: lostJobs(), signerRuns: [{ id: LOST_ID, status: "queued" }] });
  const c = await cancelLost(w);
  assert.deepEqual(w.posts, [CANCEL(LOST_ID), FORCE(LOST_ID), DISPATCH]);
  assert.match(c.text, /the cancel was accepted, but the run still reads queued after 25 s with nothing running; the force-cancel was accepted and the run reads completed: CANCELLED\./);
  const stuck = lostWorld({ endsOn: "never", jobsAfter: lostJobs() });
  const s = await cancelLost(stuck);
  assert.deepEqual(stuck.posts, [CANCEL(LOST_ID), FORCE(LOST_ID)]);
  assert.equal(s.code, 1);
});

test("S2: a refused cancel is force-cancelled at once; jobs that cannot be read mean no force-cancel", async () => {
  const refused = lostWorld({ postFails: true, endsOn: "force" });
  await cancelLost(refused);
  assert.deepEqual(refused.posts.slice(0, 2), [CANCEL(LOST_ID), FORCE(LOST_ID)]);
  const blind = lostWorld({ endsOn: "never", afterJobsFail: true });
  const c = await cancelLost(blind);
  assert.deepEqual(blind.posts, [CANCEL(LOST_ID)]);
  assert.equal(c.code, 0);
  assert.match(c.text, /its jobs could not be read; nothing is force-cancelled on a guess/);
});

test("F1: cancel-held waits until two minutes after the watchdog read, once, and not at all when they have passed", async () => {
  assert.equal(LOST_RELEASE_GRACE_MS, 120_000);
  const w = lostWorld();
  const c = await cancelLost(w, LOST_PAIR, {}, undefined, ago(0.5)); // read 30 s ago
  assert.deepEqual(w.slept, [90_000, 5000], "the grace first, then the settle after the cancel");
  assert.match(c.text, /Waited 90 s so that two minutes passed since the watchdog read these jobs/);
  assert.deepEqual(w.posts[0], CANCEL(LOST_ID));
  const fresh = lostWorld();
  await cancelLost(fresh, LOST_PAIR, {}, undefined, new Date(NOW.getTime() - 1000).toISOString());
  assert.equal(fresh.slept[0], 119_000);
  const old = lostWorld();
  await cancelLost(old, LOST_PAIR, {}, undefined, ago(2));
  assert.deepEqual(old.slept, [5000], "exactly two minutes: nothing to wait for");
  const grace = lostWorld();
  await cancelLost(grace, LOST_PAIR, {}, undefined, ago(60));
  assert.deepEqual(grace.slept, [5000]);
});

test("F1: the job the watchdog saw is picked up in between: nothing is cancelled", async () => {
  // A `queue: max` group released it, and a runner took it within the minute.
  const picked = lostWorld({ jobs: lostJobs(18 * 60, { status: "in_progress", runner_name: "GitHub Actions 5", runner_id: 5, steps: [{ name: "Set up job" }], started_at: ago(0.5) }) });
  const a = await cancelLost(picked);
  assert.deepEqual(picked.posts, []);
  assert.match(a.text, /not cancelled: job `publish` is in progress/);
  // Its runner is assigned but it still reads queued: no longer "no runner".
  const assigned = lostWorld({ jobs: lostJobs(18 * 60, { runner_id: 5, runner_name: "GitHub Actions 5" }) });
  await cancelLost(assigned);
  assert.deepEqual(assigned.posts, []);
  // The job the watchdog named is gone, and another one waits in its place: not the same job.
  const replaced = lostWorld({ jobs: lostJobs(18 * 60, { id: PUBLISH_JOB + 1 }) });
  const b = await cancelLost(replaced);
  assert.deepEqual(replaced.posts, []);
  assert.match(b.text, new RegExp(`not cancelled: job ${PUBLISH_JOB} was queued with no runner and no step when the watchdog read it, and is not now`));
  // The same job, still queued: cancelled.
  const same = lostWorld();
  await cancelLost(same);
  assert.deepEqual(same.posts.slice(0, 1), [CANCEL(LOST_ID)]);
});

test("F1: the watchdog hands over the lost job ids and when it read them", async () => {
  const { out } = await watch(lostWorld());
  assert.equal(out.lost, `${LOST_ID}:${PUBLISH_JOB}`);
  assert.equal(out.read_at, NOW.toISOString());
  assert.match(out.read_at, ISO_UTC_RE);
  const two = await watch(lostWorld({ jobs: [...lostJobs(), { ...lostJobs()[2], id: PUBLISH_JOB + 1, name: "pages" }] }));
  assert.equal(two.out.lost, `${LOST_ID}:${PUBLISH_JOB}+${PUBLISH_JOB + 1}`, "every lost job of the run, up to five");
  const cancelled = lostWorld({ jobs: [...lostJobs(), { ...lostJobs()[2], id: PUBLISH_JOB + 1, name: "pages" }], signerRuns: [{ id: LOST_ID, status: "queued" }] });
  await cancelLost(cancelled, `${LOST_ID}:${PUBLISH_JOB}+${PUBLISH_JOB + 1}`);
  assert.deepEqual(cancelled.posts[0], CANCEL(LOST_ID), "both still queued: cancelled");
  const oneMoved = lostWorld({ jobs: [...lostJobs(), { ...lostJobs()[2], id: PUBLISH_JOB + 1, name: "pages", status: "in_progress" }] });
  await cancelLost(oneMoved, `${LOST_ID}:${PUBLISH_JOB}+${PUBLISH_JOB + 1}`);
  assert.deepEqual(oneMoved.posts, [], "one of them started: nothing");
});

// ── review of 528c17a6: force only when GitHub ignored the cancel, by job ids ──

test("S2: the job the watchdog saw now reads cancelled (or is gone): the run is ending, no force-cancel", async () => {
  for (const [name, jobsAfter] of [
    ["completed with a conclusion", lostJobs(18 * 60, { status: "completed", conclusion: "cancelled" })],
    ["still reading queued but with a conclusion", lostJobs(18 * 60, { conclusion: "cancelled" })],
    ["gone from the list", lostJobs().slice(0, 2)],
  ]) {
    const w = lostWorld({ endsOn: "never", jobsAfter });
    const c = await cancelLost(w);
    assert.deepEqual(w.posts, [CANCEL(LOST_ID)], name);
    assert.equal(c.code, 0, name);
    assert.match(c.text, new RegExp(`the cancel was accepted and the lost job no longer reads queued \\(job ${PUBLISH_JOB}\\), so the run is ending and nothing is force-cancelled`), name);
    assert.doesNotMatch(c.text, /CANCELLED/, name);
  }
});

test("S2: a new job id after the cancel means no force-cancel; the same ids, still queued, mean force", async () => {
  const fresh = lostWorld({ endsOn: "never", jobsAfter: [...lostJobs(), afterCancel("settled", { id: PUBLISH_JOB + 77 })] });
  await cancelLost(fresh);
  assert.deepEqual(fresh.posts, [CANCEL(LOST_ID)]);
  const ignored = lostWorld({ endsOn: "force", jobsAfter: lostJobs() });
  const c = await cancelLost(ignored);
  assert.deepEqual(ignored.posts.slice(0, 2), [CANCEL(LOST_ID), FORCE(LOST_ID)]);
  assert.match(c.text, /with nothing running; the force-cancel was accepted/);
});

// The workflow's concurrency: per job, so a newer run cannot kill an old run's cancel-held or alert-save.
function jobBlock(src, name) {
  const heads = [...src.matchAll(/^  ([a-z-]+):\s*$/gm)].filter((m) => m.index > src.indexOf("\njobs:\n"));
  const at = heads.findIndex((m) => m[1] === name);
  assert.ok(at >= 0, `run-watchdog.yml has no job ${name}`);
  return src.slice(heads[at].index, heads[at + 1]?.index);
}

test("concurrency is per job: watchdog and the alerts cancel in progress, alert-save and cancel-held never do, and no group is shared", () => {
  const src = workflowFile("run-watchdog.yml");
  assert.doesNotMatch(src, /^concurrency:/m);
  const want = {
    watchdog: ["run-watchdog", "true"],
    "alert-state": ["run-watchdog-alert-state", "true"],
    alert: ["run-watchdog-alert", "true"],
    "alert-save": ["run-watchdog-alert-save", "false"],
    "cancel-held": ["run-watchdog-cancel", "false"],
  };
  const groups = [];
  for (const [job, [group, cancel]] of Object.entries(want)) {
    const body = jobBlock(src, job);
    assert.match(body, new RegExp(`\n    concurrency:\n      group: ${group}\n      cancel-in-progress: ${cancel}\n`), `${job}: group ${group}, cancel-in-progress ${cancel}`);
    groups.push(group);
  }
  assert.equal(new Set(groups).size, groups.length, "one group per job: jobs of one run never cancel each other");
  const alert = jobBlock(src, "alert");
  assert.match(alert, /environment: alerts/);
  assert.match(alert, /if: always\(\) && !cancelled\(\) && needs\.watchdog\.result != 'cancelled' && needs\.alert-state\.result != 'cancelled'/, "no alarm on the outputs of a job a newer run cancelled");
  assert.match(jobBlock(src, "alert-save"), /needs: alert\n/);
});

// ── review of 8f453b02: a hang is `failure`, not `cancelled`; two waits before "ignored" ──

test("every step of the verdict and alert-state jobs has a timeout below the job's, so a hang reads failure and `alert` reports it", () => {
  const src = workflowFile("run-watchdog.yml");
  for (const [job, mustHave] of [["watchdog", { "The verdict": 4 }], ["alert-state", { "./.github/actions/alert-state": 4 }]]) {
    const body = jobBlock(src, job);
    const jobTimeout = Number(/\n    timeout-minutes: (\d+)\n/.exec(body)[1]);
    assert.equal(jobTimeout, 5);
    const steps = body.split(/\n      - /).slice(1);
    assert.ok(steps.length >= 3, `${job} has its steps`);
    for (const step of steps) {
      const m = /\n        timeout-minutes: (\d+)\n/.exec(`\n${step}`);
      const label = step.split("\n")[0];
      assert.ok(m, `${job}: the step \`${label}\` has no step timeout, so a hang in it would end the job as cancelled`);
      assert.ok(Number(m[1]) < jobTimeout, `${job}: \`${label}\` times out in ${m[1]} min, not below the job's ${jobTimeout}`);
    }
    for (const [needle, minutes] of Object.entries(mustHave)) {
      const step = steps.find((x) => x.includes(needle));
      assert.ok(step, `${job} has no step ${needle}`);
      assert.match(`\n${step}`, new RegExp(`\\n        timeout-minutes: ${minutes}\\n`), `${job}: ${needle} has ${minutes} min`);
    }
  }
  // The guard those timeouts make safe.
  assert.match(jobBlock(src, "alert"), /needs\.watchdog\.result != 'cancelled' && needs\.alert-state\.result != 'cancelled'/);
});

test("S3: a cancel is given 5 s and then 20 s more; a run that completes in the second wait is CANCELLED, not forced", async () => {
  assert.equal(CANCEL_SETTLE_LONG_MS, 20_000);
  const w = lostWorld({ endsOn: "never", jobsAfter: lostJobs(), completesOnRead: 2, signerRuns: [{ id: LOST_ID, status: "queued" }] });
  const c = await cancelLost(w);
  assert.deepEqual(w.slept, [5000, 20_000], "both waits, on the injected sleep");
  assert.deepEqual(w.posts, [CANCEL(LOST_ID), DISPATCH], "no force-cancel for a slow cancel");
  assert.match(c.text, /CANCELLED \(the run reads completed\)/);
  assert.equal(c.code, 0);
});

test("S3: what appears or ends during the second wait stops the force-cancel too", async () => {
  const appeared = lostWorld({ endsOn: "never", jobsAfter: lostJobs(), jobsAfterSecond: [...lostJobs(), afterCancel("settled")] });
  const a = await cancelLost(appeared);
  assert.deepEqual(appeared.slept, [5000, 20_000]);
  assert.deepEqual(appeared.posts, [CANCEL(LOST_ID)]);
  assert.match(a.text, /cleanup jobs running \(`settled`\)/);
  const ended = lostWorld({ endsOn: "never", jobsAfter: lostJobs(), jobsAfterSecond: lostJobs(18 * 60, { status: "completed", conclusion: "cancelled" }) });
  const b = await cancelLost(ended);
  assert.deepEqual(ended.slept, [5000, 20_000]);
  assert.deepEqual(ended.posts, [CANCEL(LOST_ID)]);
  assert.match(b.text, /the lost job no longer reads queued/);
  assert.equal(b.code, 0);
});

test("S3: the same state after both waits is ignored, and only then is the run force-cancelled; busy at the first look needs no second wait", async () => {
  const ignored = lostWorld({ endsOn: "force", jobsAfter: lostJobs() });
  await cancelLost(ignored);
  assert.deepEqual(ignored.slept, [5000, 20_000, 5000]);
  assert.deepEqual(ignored.posts.slice(0, 2), [CANCEL(LOST_ID), FORCE(LOST_ID)]);
  const busy = lostWorld({ endsOn: "never", jobsAfter: [...lostJobs(), afterCancel("settled")] });
  await cancelLost(busy);
  assert.deepEqual(busy.slept, [5000], "no force either way, so nothing more to wait for");
  const refused = lostWorld({ postFails: true, endsOn: "force" });
  await cancelLost(refused);
  assert.deepEqual(refused.slept, [5000], "a refused cancel is forced at once and waited on once");
});
