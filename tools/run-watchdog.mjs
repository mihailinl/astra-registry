// tools/run-watchdog.mjs: does a run in this repository hang, or has a workflow
// gone quiet?
//
// Why it exists. A run whose job never gets a runner holds its workflow's
// concurrency group for ever: `timeout-minutes` counts only once a job is on a
// runner, and the group has one running and one pending slot, so every newer
// run becomes the pending one and is cancelled by the next. `Moderation
// coverage` did not run from 2026-11-05 16:37 to 2026-11-10 11:00 UTC (run
// 42066476764: `check` succeeded, its `alert` job never got a runner; 69 newer
// runs cancelled, none succeeded). `Plugins ingest` lost 13 hours on 10-30 and
// `Signer` 67 runs on 10-22. Nothing watched run AGE, and the heartbeats have
// a 24-hour bound.
//
// Two verdicts, both red:
//   * STALE: a run in status queued / in_progress / pending / waiting /
//     requested that is older than `stale_minutes` (30). AGE decides, never
//     status: a healthy running run can report `queued`, and a young queued run
//     is not a problem.
//   * SILENT: a scheduled or waker-driven workflow with no live run for its
//     bound in tools/run-watchdog-data.mjs. A run is live when it succeeded, or
//     (only for a workflow whose row carries `verdict`) when it failed AFTER
//     reaching its own verdict: the workflow computed its answer and its last,
//     deliberate step turned the run red because the answer is red. That
//     workflow's own alert pages for its answer; paging "silent" as well, every
//     two minutes, was the bug of 2026-12-20 (Deadline watch ran every day
//     and ended red on DEADLINE_ROUND3_UNFIT, its last success 490 h before).
//     A run that failed before its verdict (checkout, setup, a crash in the
//     verdict step), was cancelled or never started is not live.
//   * SIGNER GATE HELD: a Signer run (sign.yml) waiting on environment
//     `publish` for more than `gate_held_minutes` (20). The TRUST-31 gate (the
//     plugins service's deployment protection rule) approves only a commit
//     whose root the owner acknowledged, and otherwise sends nothing, by
//     contract; sign.yml's concurrency group does not cancel in progress, so a
//     held run starves every later Signer. Run 49413588128 (1b0bbe01) did
//     that from 2026-12-14 22:53Z: 99 later Signer runs cancelled, nothing
//     signed for 17 hours. Such a run is reported under this code only (not
//     also as STALE): "re-run it or cancel it" is the wrong advice for it, and
//     the code says what is wrong. `--cancel-held` (the workflow's
//     `cancel-held` job, the only one with `actions: write`) cancels it when it
//     can never be approved and the run at main will be (`cancelDecision`),
//     or when its root IS acknowledged and the gate has left it unanswered
//     for over an hour (Signer 50756341127, 2026-12-21: 13 h, a lost event).
//   * LOST (a kind of stale, same code A_RUN_STALE, same ids): a run one of whose
//     jobs GitHub never gave a runner. The job is `queued` with no runner and
//     not one step for `LOST_JOB_MINUTES` (30; a Signer run 10), the run itself has not been
//     updated for as long, no job of the run is
//     `in_progress`, and no deployment protection rule still waits for an
//     answer (that is the held case above). Signer run 50102488474 was that
//     from 2026-12-17 16:33Z: the gate had approved its `publish` job
//     (deployments waiting, queued, waiting), then GitHub never started it, for
//     18 hours; `cancelDecision` refused it ("the held commit's root IS
//     acknowledged, so the gate may still approve it") and 15 later Signer runs
//     were cancelled behind it. Nothing was ever on a runner, so cancelling it
//     cannot interrupt a step or leave a key anywhere; `--cancel-lost` (the
//     `cancel-held` job again) does it, and for a Signer dispatches the next.
//     It first waits until two minutes after the watchdog read the jobs and
//     needs the same jobs still unstarted, and it force-cancels only a run
//     that ignored the cancel: the same jobs still queued, none in progress,
//     no job id new since (`cancelAndConfirm`; `always()` cleanup jobs run
//     after an ordinary cancel).
// The known ghosts in the data file are runs GitHub will neither cancel nor
// delete; they are said once and are never stale. A ghost row with
// `cancel_tried: false` is one nobody has asked GitHub to cancel yet: it is
// still never stale (no new page), but when it is LOST (all of the above) the
// `cancel-held` job cancels it like any lost run, force-cancel included. When
// GitHub refuses both, a person sets the row's `cancel_tried` to `true`, and it
// is left alone from then on. (The five 2026-12-07 rows have no jobs at all, so
// they never qualify: the owner's `gh run cancel <id>`.)
//
// Pure functions first, then a thin `gh api` layer. Outside TRUST-31's set.

import { execFileSync } from "node:child_process";
import fs from "node:fs";

import DATA from "./run-watchdog-data.mjs";

export const UNFINISHED = ["queued", "in_progress", "pending", "waiting", "requested"];
const MS_MINUTE = 60_000;

export const loadData = () => DATA;

/**
 * The ghost rows by what is known of them: `all`; `untried`, the rows with
 * `cancel_tried: false` (nobody has asked GitHub to cancel them); `refused`,
 * every other row (GitHub neither cancels, force-cancels nor deletes it), which
 * nothing here ever touches again.
 */
export function ghostIdSets(ghosts) {
  const all = new Set(ghosts.map((g) => g.id));
  const untried = new Set(ghosts.filter((g) => g.cancel_tried === false).map((g) => g.id));
  return { all, untried, refused: new Set([...all].filter((id) => !untried.has(id))) };
}

/** Minutes since this run (its latest attempt, once started) began waiting or working. */
export function runAgeMinutes(run, now) {
  const started = run.status === "in_progress" || (run.run_attempt ?? 1) > 1;
  const from = (started && run.run_started_at) || run.created_at;
  return (now.getTime() - Date.parse(from)) / MS_MINUTE;
}

/**
 * Sort the unfinished runs into stale, known ghosts and young ones.
 * Age decides; status only says whether a run is unfinished at all.
 * @param {object[]} runs workflow-run objects as the API returns them
 * @param {{ghostIds: Set<number>, untriedIds?: Set<number>, staleMinutes: number, now: Date, selfRunId?: number}} o
 *   untriedIds: the ghosts whose cancellation nobody has asked GitHub for yet (`cancel_tried: false`)
 */
export function classify(runs, { ghostIds, untriedIds = new Set(), staleMinutes, now, selfRunId }) {
  const out = { stale: [], ghosts: [], young: [] };
  for (const run of runs) {
    if (!UNFINISHED.includes(run.status)) continue;
    if (selfRunId !== undefined && run.id === selfRunId) continue;
    const entry = { id: run.id, name: run.name, status: run.status, event: run.event, minutes: Math.round(runAgeMinutes(run, now)), url: run.html_url };
    if (ghostIds.has(run.id)) out.ghosts.push(untriedIds.has(run.id) ? { ...entry, untried: true } : entry);
    else if (runAgeMinutes(run, now) > staleMinutes) out.stale.push(entry);
    else out.young.push(entry);
  }
  return out;
}

/**
 * Which watched workflows have no live run inside their bound?
 * @param {{workflow: string, max_minutes: number}[]} silence
 * @param {Map<string, string|null>} lastAlive workflow name -> ISO time of its newest live run (`lastAlive`), or null
 */
export function silent(silence, lastAlive, now) {
  const out = [];
  for (const w of silence) {
    const at = lastAlive.get(w.workflow) ?? null;
    const minutes = at === null ? null : Math.round((now.getTime() - Date.parse(at)) / MS_MINUTE);
    if (minutes === null || minutes > w.max_minutes) out.push({ workflow: w.workflow, max_minutes: w.max_minutes, minutes, last_success: at });
  }
  return out;
}

// ── a workflow whose own verdict is red is alive ───────────────────────────

/** The newest failed runs of one workflow that are read for a verdict. */
export const VERDICT_LOOKBACK = 5;

/**
 * Did this run get to its verdict, and was the verdict red? True only when the
 * run's jobs show, in job `job`: the job failed, step `step` (the one that
 * computes the verdict) succeeded, and step `red` (the deliberate "a red
 * verdict is a red run") is the one that failed. Steps are told apart by their
 * `name`, as the jobs API states it; a name that is not there, a verdict step
 * that failed or was skipped (a checkout that failed before it) and a `red`
 * step that did not fail are all "no".
 * @param {object[]|null} jobs a run's jobs, as `readJobs` returns them
 * @param {{job: string, step: string, red: string}} verdict the row's `verdict`
 */
export function reachedRedVerdict(jobs, verdict) {
  const job = (Array.isArray(jobs) ? jobs : []).find((j) => j?.name === verdict.job);
  if (job?.conclusion !== "failure") return false;
  const conclusion = (name) => (Array.isArray(job.steps) ? job.steps : []).find((s) => s?.name === name)?.conclusion;
  return conclusion(verdict.step) === "success" && conclusion(verdict.red) === "failure";
}

/**
 * The newest run of each watched workflow that reached its own red verdict,
 * for the rows that carry `verdict`: workflow name -> `{at, id, url}`. Only a
 * failed run newer than the workflow's last success and inside its bound is
 * read (its jobs are one more `gh api` call each, newest first, at most
 * `VERDICT_LOOKBACK` runs), so a healthy workflow costs one list and no jobs.
 * A list that cannot be read leaves the workflow with the success-only rule
 * (so it can only be paged, never hidden) and says so in `notes`.
 * @param {Map<string, string|null>} lastSuccess from `fetchLastSuccess`
 * @param {Date} now
 * @param {Date} [before] a past instant to reconstruct (`--now`); only runs created before it count
 */
export function fetchVerdictRuns(repo, silence, lastSuccess, exec, now, before) {
  const runs = new Map();
  const notes = [];
  for (const w of silence) {
    if (!w.verdict) continue;
    const success = lastSuccess.get(w.workflow);
    const floor = Math.max(now.getTime() - w.max_minutes * MS_MINUTE, success ? Date.parse(success) : -Infinity);
    try {
      const page = ghJson([`repos/${repo}/actions/workflows/${w.file}/runs?status=failure&per_page=${VERDICT_LOOKBACK}${before ? `&created=<${before.toISOString().slice(0, 19)}Z` : ""}`], { exec });
      for (const r of page.workflow_runs ?? []) {
        if (!(Date.parse(r?.updated_at) > floor)) continue;
        if (!reachedRedVerdict(readJobs(repo, r.id, { exec }), w.verdict)) continue;
        runs.set(w.workflow, { at: r.updated_at, id: r.id, url: r.html_url });
        break;
      }
    } catch (e) {
      notes.push(`${w.workflow}: its failed runs could not be read (${String(e?.message ?? e).split("\n")[0].slice(0, 120)}); only a success counts for it`);
    }
  }
  return { runs, notes };
}

/** When each watched workflow was last live: its last success, or the run that reached its own red verdict when that is newer. */
export function lastAlive(lastSuccess, verdictRuns) {
  const out = new Map(lastSuccess);
  for (const [workflow, v] of verdictRuns) {
    const success = out.get(workflow);
    if (success == null || Date.parse(v.at) > Date.parse(success)) out.set(workflow, v.at);
  }
  return out;
}

/**
 * The watched workflows that are alive and whose own verdict is red: their
 * newest run inside the bound reached a red verdict and is newer than their
 * last success. They are named in the summary and are neither silent nor red:
 * the workflow's own alert pages for its verdict.
 */
export function ownVerdictRed(silence, lastSuccess, verdictRuns, now) {
  const out = [];
  for (const w of silence) {
    const v = verdictRuns.get(w.workflow);
    if (!v) continue;
    const success = lastSuccess.get(w.workflow) ?? null;
    if (success !== null && Date.parse(success) >= Date.parse(v.at)) continue;
    const minutes = Math.round((now.getTime() - Date.parse(v.at)) / MS_MINUTE);
    if (minutes > w.max_minutes) continue;
    out.push({
      workflow: w.workflow, max_minutes: w.max_minutes, minutes, run: v.id, url: v.url,
      success_minutes: success === null ? null : Math.round((now.getTime() - Date.parse(success)) / MS_MINUTE),
    });
  }
  return out;
}

export const hours = (m) => (m >= 120 ? `${Math.round(m / 6) / 10} h` : `${m} min`);

// ── a Signer the TRUST-31 gate holds ───────────────────────────────────────

export const SIGNER_PATH = ".github/workflows/sign.yml";
export const GATE_ENVIRONMENT = "publish";
export const TRUST31_VERDICT_URL = "https://api.minice.ai/plugins/v1/trust31/verdict";
export const TRUST31_VERDICT_SCHEMA = "astra.plugins.trust31-verdict/1";
const HEX40 = /^[0-9a-f]{40}$/;
const RUN_ID_RE = /^[0-9]{1,20}$/;
const MAX_VERDICT_CHARS = 64 * 1024;
/** The most held runs one `--cancel-held` call looks at. */
export const MAX_CANCEL_CANDIDATES = 10;

/** Signer runs waiting long enough to be held by the gate, before `pending_deployments` is asked. */
export function gateSuspects(runs, { gateHeldMinutes, now, ghostIds = new Set(), selfRunId }) {
  return runs.filter((r) => r.status === "waiting" && r.path === SIGNER_PATH && !ghostIds.has(r.id)
    && r.id !== selfRunId && runAgeMinutes(r, now) > gateHeldMinutes);
}

/** sign.yml's job that waits on environment `publish`. */
export const GATE_JOB = "publish";

/**
 * Minutes since sign.yml's `publish` job was created, which is when the run
 * began waiting on the environment; null when the jobs cannot be read or name
 * no such job. Not the run's `created_at`: a run that queued for hours behind
 * a held one in the concurrency group (status `pending`) has no jobs yet, and
 * counting that queue would page A_SIGNER_GATE_HELD the moment the held run
 * ahead of it is cancelled (review of 0bd7de6c).
 */
export function gateWaitMinutes(repo, runId, { exec, now }) {
  const job = (readJobs(repo, runId, { exec }) ?? []).find((j) => j?.name === GATE_JOB);
  const at = Date.parse(job?.created_at ?? "");
  return Number.isFinite(at) ? (now.getTime() - at) / MS_MINUTE : null;
}

/**
 * The jobs of a run, or null when they cannot be read in full: a failed read, an
 * answer that is not a list, or more jobs than the one page of 100 holds (a job
 * on the next page could be the one that is running).
 */
export function readJobs(repo, runId, { exec }) {
  try {
    const page = ghJson([`repos/${repo}/actions/runs/${runId}/jobs?per_page=100`], { exec });
    if (!Array.isArray(page?.jobs)) return null;
    if (Number.isFinite(page.total_count) && page.total_count > page.jobs.length) return null;
    return page.jobs;
  } catch { return null; }
}

/** The environment names a `pending_deployments` answer waits on. */
export const pendingEnvironmentNames = (deployments) =>
  (Array.isArray(deployments) ? deployments : []).map((d) => d?.environment?.name).filter((n) => typeof n === "string");

/**
 * The TRUST-31 verdict the gate reads for a commit: `GET
 * {TRUST31_VERDICT_URL}?sha=<40 hex>`, public, no credential.
 * `{ok: true, root_acknowledged, verdict}` only for a 200 whose body is the
 * schema `astra.plugins.trust31-verdict/1`, names this sha and carries a
 * boolean `root_acknowledged`; anything else is `{ok: false, reason}`.
 * (tools/trust31-pr-check.mjs reads another endpoint of the same service the
 * same way: no redirect, a timeout, a size cap. It is inside TRUST-31's set,
 * so its read is not shared from here.)
 */
export async function readTrust31Verdict(sha, { fetch = globalThis.fetch, timeoutMs = 10_000 } = {}) {
  const no = (reason) => ({ ok: false, reason });
  if (typeof sha !== "string" || !HEX40.test(sha)) return no("the sha is not 40 lowercase hex");
  const abort = new AbortController();
  let timer;
  let answer;
  try {
    answer = await Promise.race([
      (async () => {
        const res = await fetch(`${TRUST31_VERDICT_URL}?sha=${sha}`, { method: "GET", redirect: "error", signal: abort.signal, headers: { accept: "application/json" } });
        return { status: res.status, text: await res.text() };
      })(),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`no answer in ${timeoutMs / 1000} s`)), timeoutMs); }),
    ]);
  } catch (e) {
    abort.abort();
    return no(`no answer (${String(e?.message ?? e).split("\n")[0].slice(0, 120)})`);
  } finally {
    clearTimeout(timer);
  }
  if (answer.status !== 200) return no(`HTTP ${answer.status}`);
  if (typeof answer.text !== "string" || answer.text.length > MAX_VERDICT_CHARS) return no("the answer is not a short JSON document");
  let body;
  try { body = JSON.parse(answer.text); } catch { return no("the answer is not JSON"); }
  if (body === null || typeof body !== "object" || Array.isArray(body)) return no("the answer is not a JSON object");
  if (body.schema !== TRUST31_VERDICT_SCHEMA) return no(`schema is not ${TRUST31_VERDICT_SCHEMA}`);
  if (body.sha !== sha) return no("the answer names another sha");
  if (typeof body.root_acknowledged !== "boolean") return no("root_acknowledged is not true or false");
  return { ok: true, root_acknowledged: body.root_acknowledged, verdict: typeof body.verdict === "string" ? body.verdict.slice(0, 40) : null };
}

/**
 * How long the gate may leave a run whose commit's root IS acknowledged waiting before it counts as unanswered.
 * The gate answers such a run within a minute; an hour is a lost event, not a slow one.
 */
export const GATE_UNANSWERED_MINUTES = 60;

/**
 * May the watchdog cancel this held Signer run? Only when every condition
 * holds; the first that does not is the reason it is not cancelled.
 *
 * Why it is safe: the gate approves a run only when its commit's root is the
 * acknowledged one, so a run whose commit is `root_acknowledged: false` can
 * never receive the signing key; it only holds the slot. A run at main, whose
 * root IS acknowledged, will be approved, and the next Signer run takes main.
 * A run whose commit IS acknowledged and that the gate has still not answered
 * after `GATE_UNANSWERED_MINUTES` is cancelled too, when main's head is
 * acknowledged: the event was lost, and the next run asks again.
 * Anything unread or unclear leaves the run alone and only alarms.
 */
export function cancelDecision({ run, environments, waitedMinutes, heldVerdict, mainSha, mainVerdict, gateHeldMinutes }) {
  const no = (why) => ({ cancel: false, why });
  if (run?.status !== "waiting") return no(`it is no longer waiting (status ${run?.status ?? "unknown"})`);
  if (run.path !== SIGNER_PATH) return no(`it is not a Signer run (${run.path ?? "no workflow path"})`);
  if (!environments.includes(GATE_ENVIRONMENT)) return no(`it is not waiting on environment ${GATE_ENVIRONMENT}`);
  if (typeof waitedMinutes !== "number" || !Number.isFinite(waitedMinutes)) return no(`how long its \`${GATE_JOB}\` job has waited could not be read`);
  if (!(waitedMinutes > gateHeldMinutes)) return no(`its \`${GATE_JOB}\` job has waited ${gateHeldMinutes} min or less`);
  if (!heldVerdict?.ok) return no(`the held commit's TRUST-31 verdict is unreadable (${heldVerdict?.reason ?? "not read"})`);
  if (heldVerdict.root_acknowledged === true) {
    // UNANSWERED: the gate approves an acknowledged commit within a minute, so one left waiting this long is a
    // protection-rule event the gate never answered (2026-12-21: Signer 50756341127, 13 h). A fresh run gets a
    // fresh event; the held one never reached a runner, so cancelling it interrupts nothing.
    if (!(waitedMinutes > GATE_UNANSWERED_MINUTES)) {
      return no(`the held commit's root IS acknowledged, so the gate may still approve it (cancelled as unanswered after ${GATE_UNANSWERED_MINUTES} min)`);
    }
    if (typeof mainSha !== "string" || !HEX40.test(mainSha)) return no("main's head could not be read");
    if (!mainVerdict?.ok) return no(`main's head TRUST-31 verdict is unreadable (${mainVerdict?.reason ?? "not read"})`);
    if (mainVerdict.root_acknowledged !== true) return no("main's head root is not acknowledged, so a new run would be held too");
    return { cancel: true, why: `the gate left an acknowledged commit unanswered for over ${GATE_UNANSWERED_MINUTES} min, and a new run at main's head gets a new request` };
  }
  if (heldVerdict.root_acknowledged !== false) return no("the held commit's TRUST-31 verdict is neither acknowledged nor refused");
  if (typeof mainSha !== "string" || !HEX40.test(mainSha)) return no("main's head could not be read");
  if (mainSha === run.head_sha) return no("main's head is the held commit, so a new run would be held the same way");
  if (!mainVerdict?.ok) return no(`main's head TRUST-31 verdict is unreadable (${mainVerdict?.reason ?? "not read"})`);
  if (mainVerdict.root_acknowledged !== true) return no("main's head root is not acknowledged either, so a new run would be held too");
  return { cancel: true, why: "its commit can never be approved and main's head will be" };
}

// ── a run one of whose jobs GitHub never gave a runner ─────────────────────

/** A job that has waited this long for a runner, with no step started, is lost. */
export const LOST_JOB_MINUTES = 30;
/**
 * The same for a Signer run. A lost one holds the signing slot, so every publication waits behind it, and its
 * `publish` job normally gets a runner in 15 s (160 successful runs of 2026-12-21: 23 s at p95, 1.5 min at worst).
 * Run 50904168521 that day held the slot 39 min under the 30-minute bound.
 */
export const LOST_SIGNER_JOB_MINUTES = 10;
/** The bound for this run. */
export const lostJobMinutesOf = (run) => (run?.path === SIGNER_PATH ? LOST_SIGNER_JOB_MINUTES : LOST_JOB_MINUTES);
/** The run statuses a lost run can have (`pending` has no jobs yet; `requested` none that were created). */
export const LOST_RUN_STATUSES = ["queued", "in_progress", "waiting"];
/** The most stale runs whose jobs one pass reads (one or two `gh api` calls each). */
export const MAX_LOST_READS = 20;
/**
 * `--cancel-lost` waits until this long after the watchdog job read the jobs,
 * and then needs the same job still queued with no runner and no step: a job
 * just released from a `queue: max` concurrency group gets its runner in about
 * a minute, and its `created_at` and the run's `updated_at` say nothing of it.
 */
export const LOST_RELEASE_GRACE_MS = 120_000;
/** The most lost job ids one run carries to `--cancel-lost`. */
export const MAX_LOST_JOB_IDS = 5;
const LOST_JOB_ID = /^[0-9]{1,20}$/;
/** An ISO UTC time as `toISOString` writes it, nothing else. */
export const ISO_UTC_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,3})?Z$/;
/** Only `queued`: a job `waiting` is on a protection rule (an environment), which the held path owns. */
const NO_RUNNER_STATUSES = ["queued"];

/**
 * Minutes this job has waited for a runner that never came: status queued, no
 * runner, not one step. null for a job that is anything else (a `waiting` job
 * waits on an environment's protection rule, which is not a lost runner), or
 * whose fields are not as GitHub states them (a missing `steps` is unknown, not
 * empty; a job that might have started is never lost).
 */
export function noRunnerMinutes(job, now) {
  if (!NO_RUNNER_STATUSES.includes(job?.status)) return null;
  if (job.runner_name || job.runner_id != null) return null;
  if (!Array.isArray(job.steps) || job.steps.length > 0) return null;
  const at = Date.parse(job.created_at ?? "");
  return Number.isFinite(at) ? (now.getTime() - at) / MS_MINUTE : null;
}

/**
 * Is this run LOST, so that cancelling it can interrupt nothing? Only when every
 * condition holds; the first that does not is the reason it is not.
 *
 * Why it is safe: no job of the run is on a runner (`in_progress`) so no step
 * runs and no secret was handed out, and the job that waits is not waiting for
 * an answer from a protection rule (`pending_deployments` is empty; the gate's
 * own held case keeps its own rule, `cancelDecision`). A job GitHub has not
 * started in its bound (`lostJobMinutesOf`), with nothing else running, will not start by itself.
 * Anything unread or unclear leaves the run alone and only alarms.
 *
 * @param {object} o
 * @param {object} o.run the workflow run as the API returns it
 * @param {object[]|null} o.jobs its jobs (`readJobs`), null when unreadable
 * @param {string[]|null|undefined} o.pendingEnvironments `pendingEnvironmentNames` of its pending deployments; null when unreadable, undefined when not asked (no job could be lost)
 */
export function lostDecision({ run, jobs, pendingEnvironments, now, lostJobMinutes = lostJobMinutesOf(run), ghostIds = new Set(), selfRunId }) {
  const no = (why) => ({ lost: false, why });
  if (!LOST_RUN_STATUSES.includes(run?.status)) return no(`its status is ${run?.status ?? "unknown"}, not queued, in progress or waiting`);
  if (selfRunId !== undefined && run.id === selfRunId) return no("it is this watchdog run");
  if (ghostIds.has(run.id)) return no("it is a known ghost");
  if (!(runAgeMinutes(run, now) >= lostJobMinutes)) return no(`it is younger than ${lostJobMinutes} min`);
  // A job's `created_at` can start its clock while it waits in a `queue: max` concurrency group; the run's own
  // `updated_at` moves when that queue does. (Run 50102488474: updated two seconds after it was created, 18 h ago.)
  const updated = Date.parse(run.updated_at ?? "");
  if (!Number.isFinite(updated)) return no("when it was last updated could not be read");
  if (!((now.getTime() - updated) / MS_MINUTE >= lostJobMinutes)) return no(`it was updated less than ${lostJobMinutes} min ago`);
  if (!Array.isArray(jobs)) return no("its jobs could not be read in full");
  const running = jobs.find((j) => j?.status === "in_progress");
  if (running) return no(`job \`${running.name ?? "?"}\` is in progress, so a step may be running`);
  const lost = jobs.map((j) => ({ id: j?.id, name: j?.name ?? "?", minutes: noRunnerMinutes(j, now) })).filter((j) => j.minutes !== null && j.minutes >= lostJobMinutes);
  if (lost.length === 0) return no(`no job has waited ${lostJobMinutes} min or more with no runner and no step`);
  if (!Array.isArray(pendingEnvironments)) return no("what it waits on could not be read");
  if (pendingEnvironments.length > 0) return no(`a deployment waits for an answer on environment ${pendingEnvironments.join(", ")}, which is not a lost job`);
  return { lost: true, why: "no job is running and the one that waits never got a runner", jobs: lost };
}

/**
 * The reads `lostDecision` needs for one run: its jobs, and, only when a job
 * could be lost, its pending deployments (null when that read fails).
 */
export function readLostFacts(repo, run, { exec, now, lostJobMinutes = lostJobMinutesOf(run) }) {
  const runId = run.id;
  const jobs = readJobs(repo, runId, { exec });
  if (!Array.isArray(jobs) || !jobs.some((j) => (noRunnerMinutes(j, now) ?? -1) >= lostJobMinutes)) return { jobs };
  let pendingEnvironments = null;
  try { pendingEnvironments = pendingEnvironmentNames(ghJson([`repos/${repo}/actions/runs/${runId}/pending_deployments`], { exec })); } catch { /* unread: never lost */ }
  return { jobs, pendingEnvironments };
}

const verdictText = (v) => (v?.ok ? `root_acknowledged ${v.root_acknowledged}${v.verdict ? ` (${v.verdict})` : ""}` : `unreadable (${v?.reason ?? "not read"})`);

/** The verdict as the text of $GITHUB_STEP_SUMMARY. */
export function render({ stale, ghosts, silentWorkflows, young, staleMinutes, now, held = [], gateHeldMinutes = 20, ownRed = [] }) {
  const red = stale.length > 0 || silentWorkflows.length > 0 || held.length > 0;
  const lines = [`## Run watchdog: ${red ? "RED" : "green"}`, `${now.toISOString()}`, ""];
  if (stale.length === 0) lines.push(`No unfinished run is older than ${staleMinutes} min.`);
  else {
    const lost = stale.filter((r) => r.lost);
    lines.push(`**${stale.length} STALE run(s)**, unfinished for more than ${staleMinutes} min (age decides, not status):`, "");
    for (const r of stale) {
      lines.push(`- ${r.name} #${r.id} (${r.event}): ${r.status} for ${hours(r.minutes)} ${r.url ?? ""}`.trimEnd());
      if (!r.lost) continue;
      lines.push(`  - LOST: ${r.lost.jobs.map((j) => `job \`${j.name}\` queued for ${hours(Math.round(j.minutes))}`).join(", ")} with no runner and no step; no job is in progress and no deployment waits for an answer, so nothing is mid-step`);
      lines.push(`  - ${r.lost.candidate ? "to be cancelled by this run's `cancel-held` job, which re-checks every condition first (force-cancel once, if the cancel is refused)" : `not cancelled in this pass: more than ${MAX_CANCEL_CANDIDATES} lost runs, the next pass takes the rest`}`);
    }
    if (lost.length < stale.length) lines.push("", "Re-run it, or cancel it, then see docs/RUNBOOK.md, \"A run that hangs\".");
    if (lost.length > 0) lines.push("", `${lost.length} of them LOST (a job never got a runner): the watchdog cancels those itself, nothing for a person to do unless the cancel is refused (then the summary of its \`cancel-held\` job says so).`);
  }
  lines.push("");
  if (silentWorkflows.length === 0) lines.push(ownRed.length === 0 ? "Every watched workflow has a successful run inside its bound." : "No watched workflow is silent: each has a successful run, or a run that reached its own verdict, inside its bound.");
  else {
    lines.push(`**${silentWorkflows.length} SILENT workflow(s)**, no successful run inside the bound (and, for a workflow that has its own verdict, no run that reached it):`, "");
    for (const s of silentWorkflows) {
      lines.push(`- ${s.workflow}: ${s.minutes === null ? "no successful run found" : `last success ${hours(s.minutes)} ago`}, bound ${hours(s.max_minutes)}`);
    }
  }
  if (ownRed.length > 0) {
    lines.push("", `${ownRed.length} workflow(s) alive, own verdict red (its own alert pages; not silent, not a red watchdog):`, "");
    for (const o of ownRed) {
      lines.push(`- ${o.workflow}: a run reached its red verdict ${hours(o.minutes)} ago${o.run ? ` (#${o.run})` : ""}; ${o.success_minutes === null ? "no successful run found" : `last success ${hours(o.success_minutes)} ago`}, bound ${hours(o.max_minutes)} ${o.url ?? ""}`.trimEnd());
    }
  }
  if (held.length > 0) {
    lines.push("", `**${held.length} Signer run(s) HELD by the TRUST-31 gate** (A_SIGNER_GATE_HELD): waiting on environment \`${GATE_ENVIRONMENT}\` for more than ${gateHeldMinutes} min. The gate approves only a commit whose root the owner acknowledged and otherwise sends nothing, and the held run blocks every later Signer run.`, "");
    for (const h of held) {
      lines.push(`- ${h.name} #${h.id} at ${h.sha}: waiting for ${hours(h.minutes)} ${h.url ?? ""}`.trimEnd());
      lines.push(`  - held commit's verdict: ${verdictText(h.heldVerdict)}`);
      lines.push(`  - main's head${h.mainSha ? ` ${h.mainSha}` : ""}: ${h.mainSha ? verdictText(h.mainVerdict) : "unreadable"}`);
      lines.push(`  - ${h.decision.cancel ? `to be cancelled by this run's \`cancel-held\` job, which re-checks every condition first: ${h.decision.why}` : `not cancelled: ${h.decision.why}`}`);
    }
    lines.push("", "If it is only alarmed: acknowledge the root on the site, or `gh run cancel <id>`; docs/RUNBOOK.md, \"A run that hangs\".");
  }
  lines.push("");
  const refused = ghosts.filter((g) => !g.untried);
  const untried = ghosts.filter((g) => g.untried);
  if (refused.length > 0) lines.push(`Known ghosts (GitHub will neither cancel nor delete them, nothing to do): ${refused.map((g) => `${g.name} #${g.id}`).join(", ")}.`);
  const handled = untried.filter((g) => g.lost);
  const waiting = untried.filter((g) => !g.lost);
  if (handled.length > 0) {
    lines.push(`Stuck and never cancelled, LOST (no job has a runner): ${handled.map((g) => `${g.name} #${g.id}${g.lost.candidate ? "" : " (next pass)"}`).join(", ")}. This run's \`cancel-held\` job cancels them like any lost run, with one force-cancel if GitHub refuses. If it refuses both, a person sets the row's \`cancel_tried\` to \`true\` in tools/run-watchdog-data.mjs, and the run is a known ghost from then on.`);
  }
  // The watchdog cancels only a run with a job that never got a runner; a ghost with no jobs at all (the 2026-12-07 rows) is the owner's.
  if (waiting.length > 0) lines.push(`Stuck and not cancelled yet (nobody has asked GitHub, and the watchdog cancels only a run with a job that never got a runner, so a run with no jobs is the owner's: \`gh run cancel <id>\` for each, then drops its row): ${waiting.map((g) => `${g.name} #${g.id}`).join(", ")}.`);
  if (young.length > 0) lines.push(`${young.length} run(s) in progress or queued and younger than ${staleMinutes} min: fine.`);
  return lines.join("\n") + "\n";
}

/** Red means a person looks: anything stale, silent or held. */
export const exitCode = ({ stale, silentWorkflows, held = [] }) => (stale.length > 0 || silentWorkflows.length > 0 || held.length > 0 ? 1 : 0);

/** The codes a verdict for the alarm channel carries. */
export function alarmCodes({ stale, silentWorkflows, held = [] }) {
  return [
    ...(stale.length > 0 ? ["A_RUN_STALE"] : []),
    ...(silentWorkflows.length > 0 ? ["A_WORKFLOW_SILENT"] : []),
    ...(held.length > 0 ? ["A_SIGNER_GATE_HELD"] : []),
  ];
}

/** The most ids one verdict carries: bot/lib/alert-verdict.mjs refuses a list longer than 40. */
export const MAX_ALARM_IDS = 40;

/**
 * The run ids a verdict for the alarm channel carries, digits only.
 *
 * The alarm state is keyed by (check, code, id), and a verdict without ids is
 * one pair per code: from 2026-11-23 the pair `A_RUN_STALE|` stood red for a
 * ghost, so a Signer that hung on 2026-12-14 was "the same red" and paged
 * nothing new. With the ids, a new stale run is a new pair and pages at once.
 */
export function alarmIds({ stale, held = [] }) {
  // The held runs first: a list cut at forty keeps the one the owner must act on.
  const ids = [...new Set([...held, ...stale].map((r) => String(r.id)))].filter((id) => RUN_ID_RE.test(id));
  return ids.slice(0, MAX_ALARM_IDS);
}

// ── cron: the longest gap a schedule leaves, for the canary ─────────────────

function field(spec, lo, hi) {
  const set = new Set();
  for (const part of spec.split(",")) {
    const [range, stepText] = part.split("/");
    const step = stepText === undefined ? 1 : Number(stepText);
    let [a, b] = range === "*" ? [lo, hi] : range.includes("-") ? range.split("-").map(Number) : [Number(range), stepText === undefined ? Number(range) : hi];
    if (![a, b, step].every(Number.isInteger) || step < 1) throw new Error(`cannot read cron field ${JSON.stringify(spec)}`);
    for (let v = a; v <= b; v += step) set.add(v);
  }
  return [...set].sort((x, y) => x - y);
}

/** Longest gap, in minutes, between two firings of a 5-field cron. Day-of-month, month and weekday: `*`, or a day list/range (monthly) / weekday (weekly). */
export function cronMaxGapMinutes(cron) {
  const [min, hour, dom, mon, dow] = cron.trim().split(/\s+/);
  if (mon !== "*") throw new Error(`month field in ${JSON.stringify(cron)} is not read`);
  const minutes = field(min, 0, 59), hrs = field(hour, 0, 23);
  const fires = hrs.flatMap((h) => minutes.map((m) => h * 60 + m));
  let gap = fires[0] + 1440 - fires[fires.length - 1];
  for (let i = 1; i < fires.length; i++) gap = Math.max(gap, fires[i] - fires[i - 1]);
  if (dow !== "*") return gap > 0 ? 7 * 1440 / field(dow, 0, 6).length : gap;
  if (dom !== "*") return 31 * 1440; // a day-of-month list: at most a month apart
  return gap;
}

/** The `cron:` expressions a workflow file schedules (comments are not schedules). */
export function cronsOf(yamlText) {
  return [...yamlText.matchAll(/^\s*-\s*cron:\s*["']?([^"'\n#]+?)["']?\s*(?:#.*)?$/gm)].map((m) => m[1].trim());
}

// ── the thin layer over `gh api` ────────────────────────────────────────────

export function ghJson(args, { exec = execFileSync } = {}) {
  return JSON.parse(exec("gh", ["api", ...args], { encoding: "utf8", maxBuffer: 64 << 20 }));
}

export function fetchUnfinished(repo, exec) {
  const runs = [];
  const notes = [];
  for (const status of UNFINISHED) {
    const page = ghJson([`repos/${repo}/actions/runs?status=${status}&per_page=100`], { exec });
    runs.push(...page.workflow_runs);
    if (page.workflow_runs.length === 100 && page.total_count > 100) notes.push(`${status}: ${page.total_count} runs, the first ${page.workflow_runs.length} were read`);
  }
  return { runs, notes };
}

/** `before`: a past instant to reconstruct (`--now`); only runs created before it count. */
export function fetchLastSuccess(repo, silence, exec, before) {
  const out = new Map();
  for (const w of silence) {
    const page = ghJson([`repos/${repo}/actions/workflows/${w.file}/runs?status=success&per_page=1${before ? `&created=<${before.toISOString().slice(0, 19)}Z` : ""}`], { exec });
    out.set(w.workflow, page.workflow_runs[0]?.updated_at ?? null);
  }
  return out;
}

/**
 * The Signer runs waiting on `publish`: `held`, past `gateHeldMinutes`, each
 * with both verdicts and the decision, and `waiting`, the ids of those not
 * past it yet, which are neither held nor stale. How long a run has waited is
 * its `publish` job's age (`gateWaitMinutes`); when the jobs cannot be read
 * the alarm falls back to the run's age and the decision never cancels. A
 * `pending_deployments` read that fails leaves that run out (it stays under
 * the stale rule); a verdict or main read that fails is "unreadable", which
 * never cancels.
 */
export async function findHeld(repo, runs, { exec, fetch, now, gateHeldMinutes, ghostIds, selfRunId }) {
  const held = [];
  const waiting = [];
  for (const run of gateSuspects(runs, { gateHeldMinutes, now, ghostIds, selfRunId })) {
    let environments;
    try { environments = pendingEnvironmentNames(ghJson([`repos/${repo}/actions/runs/${run.id}/pending_deployments`], { exec })); } catch { continue; }
    if (!environments.includes(GATE_ENVIRONMENT)) continue;
    const waitedMinutes = gateWaitMinutes(repo, run.id, { exec, now });
    if (!((waitedMinutes ?? runAgeMinutes(run, now)) > gateHeldMinutes)) {
      waiting.push(run.id);
      continue;
    }
    held.push({ run, environments, waitedMinutes });
  }
  if (held.length === 0) return { held: [], waiting };
  const { mainSha, mainVerdict } = await readMain(repo, { exec, fetch });
  const out = [];
  for (const { run, environments, waitedMinutes } of held) {
    const heldVerdict = await readTrust31Verdict(run.head_sha, { fetch });
    const decision = cancelDecision({ run, environments, waitedMinutes, heldVerdict, mainSha, mainVerdict, gateHeldMinutes });
    out.push({ id: run.id, name: run.name, sha: run.head_sha, minutes: Math.round(waitedMinutes ?? runAgeMinutes(run, now)), url: run.html_url, heldVerdict, mainSha, mainVerdict, decision });
  }
  return { held: out, waiting };
}

async function readMain(repo, { exec, fetch }) {
  let mainSha = null;
  try { mainSha = ghJson([`repos/${repo}/commits/main`], { exec }).sha ?? null; } catch { /* unread: never cancels */ }
  const mainVerdict = mainSha ? await readTrust31Verdict(mainSha, { fetch }) : { ok: false, reason: "main's head could not be read" };
  return { mainSha, mainVerdict };
}

/**
 * Which of these runs are LOST (`lostDecision`)? The stale runs, then the ghost
 * rows nobody has asked GitHub to cancel (`ghostIds` is only the refused ones).
 * A Map of run id -> `{jobs, jobIds, candidate}`; `candidate` is true for the
 * first `MAX_CANCEL_CANDIDATES`, the ones the `cancel-held` job is handed (as
 * `<run id>:<job id>+<job id>`, `lostCandidatesText`). Reads the
 * jobs of at most `MAX_LOST_READS` runs (`cut`: how many were left unread); a
 * read that fails leaves its run under the stale rule, alarmed and never
 * cancelled.
 */
export function findLost(repo, runs, { exec, now, ghostIds, selfRunId }) {
  const lost = new Map();
  let candidates = 0;
  const askable = runs.filter((r) => LOST_RUN_STATUSES.includes(r.status));
  const reads = askable.slice(0, MAX_LOST_READS);
  for (const run of reads) {
    const facts = readLostFacts(repo, run, { exec, now });
    const d = lostDecision({ run, ...facts, now, ghostIds, selfRunId });
    if (!d.lost) continue;
    // A candidate carries the ids of the lost jobs: `--cancel-lost` needs the same ones still unstarted.
    const jobIds = d.jobs.map((j) => j.id).filter((id) => Number.isSafeInteger(id) && id > 0).slice(0, MAX_LOST_JOB_IDS);
    const candidate = jobIds.length > 0 && candidates < MAX_CANCEL_CANDIDATES;
    if (candidate) candidates += 1;
    lost.set(run.id, { jobs: d.jobs, jobIds, candidate });
  }
  return { lost, cut: askable.length - reads.length };
}

/**
 * `--cancel-held <ids>`: the `cancel-held` job. Trusts nothing the watchdog
 * job decided: each id is read again, both verdicts are read again, and the
 * run and its pending deployments are read once more immediately before the
 * POST. Exit 0 whether or not anything was cancelled (the alarm is the
 * watchdog job's); 1 when a cancel GitHub was asked for failed.
 */
export async function cancelHeld(repo, idsText, { exec, fetch, now, gateHeldMinutes }) {
  const text = String(idsText ?? "");
  const ids = text.split(",");
  const lines = ["## Run watchdog: held Signer runs", ""];
  let failed = false;
  if (!/^[0-9]{1,20}(,[0-9]{1,20})*$/.test(text) || ids.length > MAX_CANCEL_CANDIDATES) {
    lines.push(`Nothing looked at: the candidates are not 1 to ${MAX_CANCEL_CANDIDATES} comma-separated run ids.`);
    return { text: `${lines.join("\n")}\n`, code: 0, cancelled: [] };
  }
  const cancelled = [];
  const { mainSha, mainVerdict } = await readMain(repo, { exec, fetch });
  for (const id of ids) {
    let decision;
    try {
      const first = ghJson([`repos/${repo}/actions/runs/${id}`], { exec });
      const heldVerdict = await readTrust31Verdict(first.head_sha, { fetch });
      // Immediately before the cancel: the run and what it waits on, again.
      const run = ghJson([`repos/${repo}/actions/runs/${id}`], { exec });
      const environments = pendingEnvironmentNames(ghJson([`repos/${repo}/actions/runs/${id}/pending_deployments`], { exec }));
      const waitedMinutes = gateWaitMinutes(repo, id, { exec, now });
      decision = String(run.id) !== id || String(first.id) !== id ? { cancel: false, why: "GitHub answered with another run" }
        : run.head_sha === first.head_sha
        ? cancelDecision({ run, environments, waitedMinutes, heldVerdict, mainSha, mainVerdict, gateHeldMinutes })
        : { cancel: false, why: "the run's commit changed between two reads" };
    } catch (e) {
      decision = { cancel: false, why: `it could not be read (${String(e?.message ?? e).split("\n")[0].slice(0, 120)})` };
    }
    if (!decision.cancel) {
      lines.push(`- #${id}: not cancelled: ${decision.why}.`);
      continue;
    }
    const refused = post(exec, `repos/${repo}/actions/runs/${id}/cancel`);
    if (refused === null) {
      cancelled.push(id);
      lines.push(`- #${id}: CANCELLED: ${decision.why}. The next Signer run takes main's head ${mainSha}.`);
    } else {
      failed = true;
      lines.push(`- #${id}: the cancel failed (${refused}); the owner runs \`gh run cancel ${id}\`.`);
    }
  }
  let dispatched = false;
  if (cancelled.length > 0) {
    const next = signerAfterCancel(repo, cancelled, { exec });
    lines.push("", next.line);
    dispatched = next.dispatched;
    if (next.failed) failed = true;
  }
  return { text: `${lines.join("\n")}\n`, code: failed ? 1 : 0, cancelled, dispatched };
}

/** `gh api -X POST <path>` for the cancel calls: the failure's first line, or null when GitHub accepted. */
function post(exec, path) {
  try {
    exec("gh", ["api", "-X", "POST", path], { encoding: "utf8", maxBuffer: 1 << 20 });
    return null;
  } catch (e) { return String(e?.message ?? e).split("\n")[0].slice(0, 120); }
}

/** How long a cancel is given before the run is read again, and then how much longer (`cancelAndConfirm`). */
export const CANCEL_SETTLE_MS = 5000;
export const CANCEL_SETTLE_LONG_MS = 20_000;
const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const defaultClock = () => new Date();

/**
 * Cancel a run, and say it ended only when it did: POST the cancel, wait
 * `CANCEL_SETTLE_MS`, read the run, and when it still stands wait
 * `CANCEL_SETTLE_LONG_MS` more and read it again (a cancel that takes twenty
 * seconds is slow, not ignored). A cancel is not a kill: jobs with
 * `always()` (a heartbeat, a page, an alert-state save) still run after it, and
 * the run stays `in_progress` for as long as they do. So a run that is not
 * `completed` is force-cancelled only when GitHub ignored the cancel: after
 * each wait its jobs are read again, and only if after BOTH waits every job the
 * watchdog saw lost (`wanted`) still reads
 * `queued` with no conclusion, no job is `in_progress`, and no job has an id
 * that was not in the list read before the cancel (`before`, a set of ids, no
 * clock). Otherwise "cleanup jobs running" or "the lost job ended", not red,
 * and a later pass looks again. A cancel GitHub REFUSED is force-cancelled at
 * once. After a force-cancel, wait and read again.
 * `{ended}`: the last read showed `completed`; `{failed}`: the run is not
 * ended and GitHub refused or ignored both calls with nothing left running;
 * neither: waiting on something (cleanup jobs, an unreadable run), the next
 * pass says.
 */
export async function cancelAndConfirm(repo, id, { exec, sleep = defaultSleep, before = new Set(), wanted = [] }) {
  const base = `repos/${repo}/actions/runs/${id}`;
  const settle = async (ms) => {
    await sleep(ms);
    try {
      const after = ghJson([base], { exec });
      return String(after.id) !== String(id) ? "another run" : after.status === "completed" ? "completed" : String(after.status ?? "unknown");
    } catch { return null; }
  };
  const refused = post(exec, `${base}/cancel`);
  let first;
  let waited = 0;
  if (refused === null) {
    for (const ms of [CANCEL_SETTLE_MS, CANCEL_SETTLE_LONG_MS]) {
      first = await settle(ms);
      waited += ms;
      if (first === "completed") return { ended: true, line: "CANCELLED (the run reads completed)." };
      if (first === null) return { line: "the cancel was accepted, but the run could not be read again; the next pass says whether it ended." };
      const jobs = readJobs(repo, id, { exec });
      if (jobs === null) return { line: `the cancel was accepted and the run still reads ${first}, and its jobs could not be read; nothing is force-cancelled on a guess, the next pass says.` };
      const names = (list) => list.map((j) => `\`${j?.name ?? "?"}\``).join(", ");
      const busy = jobs.filter((j) => j?.status === "in_progress" || !before.has(j?.id));
      if (busy.length > 0) return { line: `the cancel was accepted; cleanup jobs running (${names(busy)}), so no force-cancel; a later pass looks again.` };
      // GitHub ignored the cancel only if the jobs it was asked about still read queued, with no conclusion.
      const ended = wanted.filter((jid) => { const j = jobs.find((x) => x?.id === jid); return !j || j.status !== "queued" || Boolean(j.conclusion); });
      if (wanted.length === 0 || ended.length > 0) return { line: `the cancel was accepted and the lost job no longer reads queued (${wanted.length === 0 ? "none named" : `job ${ended.join(", ")}`}), so the run is ending and nothing is force-cancelled; a later pass looks again.` };
    }
  }
  const said = refused === null ? `the cancel was accepted, but the run still reads ${first} after ${waited / 1000} s with nothing running` : `the cancel was refused (${refused})`;
  const forceRefused = post(exec, `${base}/force-cancel`);
  if (forceRefused !== null) return { failed: true, line: `${said}; the force-cancel was refused too (${forceRefused}).` };
  const second = await settle(CANCEL_SETTLE_MS);
  if (second === "completed") return { ended: true, line: `${said}; the force-cancel was accepted and the run reads completed: CANCELLED.` };
  if (second === null) return { line: `${said}; the force-cancel was accepted, but the run could not be read again; the next pass says whether it ended.` };
  return { failed: true, line: `${said}; the force-cancel was accepted, but the run still reads ${second} after ${CANCEL_SETTLE_MS / 1000} s.` };
}

/**
 * The text `--cancel-lost` takes and `lost=` carries: `<run id>:<job id>+<job
 * id>,...`. Null unless it is 1 to `MAX_CANCEL_CANDIDATES` such pairs, each with
 * 1 to `MAX_LOST_JOB_IDS` job ids; else a Map of run id (string) -> job ids (numbers).
 */
export function parseLostCandidates(text) {
  if (typeof text !== "string") return null;
  const pairs = text.split(",");
  if (pairs.length > MAX_CANCEL_CANDIDATES) return null;
  const out = new Map();
  for (const pair of pairs) {
    const [run, jobs, ...rest] = pair.split(":");
    if (rest.length > 0 || !LOST_JOB_ID.test(run ?? "") || out.has(run)) return null;
    const ids = (jobs ?? "").split("+");
    if (ids.length > MAX_LOST_JOB_IDS || !ids.every((j) => LOST_JOB_ID.test(j))) return null;
    out.set(run, ids.map(Number));
  }
  return out;
}

/** `lost=`: the candidates, as `parseLostCandidates` reads them. */
export const lostCandidatesText = (lost) => [...lost].filter(([, l]) => l.candidate).map(([id, l]) => `${id}:${l.jobIds.join("+")}`).join(",");

/**
 * `--cancel-lost <run:job+job,...> --read-at <ISO time>`: the `cancel-held`
 * job's second step. Trusts nothing the watchdog job decided, except which
 * jobs it saw lost and when. It waits until `LOST_RELEASE_GRACE_MS` after that
 * read, reads each run's jobs and pending deployments again, and the run itself
 * immediately before the POST; `lostDecision` judges what it reads, and each
 * job the watchdog saw must still be queued with no runner and no step (one a
 * runner picked up in the meantime, say after a `queue: max` group released it,
 * stops the cancel). `cancelAndConfirm` says "CANCELLED" only when the run
 * reads completed afterwards, never force-cancels a run whose cleanup jobs are
 * running, and force-cancels once otherwise; every answer is in the summary.
 * Exit 0 whether or not anything was cancelled; 1 when a lost run is still
 * standing after both calls with nothing running (the watchdog's alarm stands,
 * and the owner's `gh run cancel` is named). Afterwards, for a Signer run that
 * ended, the same "dispatch one on main when none is on its way".
 */
export async function cancelLost(repo, idsText, { exec, now, ghostIds = new Set(), untriedIds = new Set(), selfRunId, sleep = defaultSleep, clock = defaultClock, readAt }) {
  const lines = ["## Run watchdog: lost runs", ""];
  const wanted = parseLostCandidates(idsText);
  const readMs = typeof readAt === "string" && ISO_UTC_RE.test(readAt) ? Date.parse(readAt) : NaN;
  const waitMs = readMs + LOST_RELEASE_GRACE_MS - clock().getTime();
  if (wanted === null || !Number.isFinite(readMs) || waitMs > LOST_RELEASE_GRACE_MS + 30_000) {
    lines.push(`Nothing looked at: the candidates are not 1 to ${MAX_CANCEL_CANDIDATES} \`run:job+job\` pairs, or the read time is not an ISO UTC time at most half a minute ahead of this clock.`);
    return { text: `${lines.join("\n")}\n`, code: 0, cancelled: [] };
  }
  if (waitMs > 0) {
    lines.push(`Waited ${Math.ceil(waitMs / 1000)} s so that two minutes passed since the watchdog read these jobs (a job a \`queue: max\` group just released gets its runner within about a minute).`, "");
    await sleep(waitMs);
  }
  const ids = [...wanted.keys()];
  let failed = false;
  const cancelled = [];
  const cancelledSigners = [];
  for (const id of ids) {
    let run = null;
    let facts = null;
    let decision;
    try {
      const first = ghJson([`repos/${repo}/actions/runs/${id}`], { exec });
      facts = readLostFacts(repo, first, { exec, now });
      // Immediately before the cancel: the run, again.
      run = ghJson([`repos/${repo}/actions/runs/${id}`], { exec });
      decision = String(run.id) !== id || String(first.id) !== id ? { lost: false, why: "GitHub answered with another run" }
        : run.head_sha !== first.head_sha ? { lost: false, why: "the run's commit changed between two reads" }
        : lostDecision({ run, ...facts, now, ghostIds, selfRunId });
      // The same jobs the watchdog saw, still unstarted.
      const moved = decision.lost ? wanted.get(id).filter((jid) => !facts.jobs.some((j) => j?.id === jid && noRunnerMinutes(j, now) !== null)) : [];
      if (moved.length > 0) decision = { lost: false, why: `job ${moved.join(", ")} was queued with no runner and no step when the watchdog read it, and is not now (a runner may have picked it up)` };
    } catch (e) {
      decision = { lost: false, why: `it could not be read (${String(e?.message ?? e).split("\n")[0].slice(0, 120)})` };
    }
    if (!decision.lost) {
      lines.push(`- #${id}: not cancelled: ${decision.why}.`);
      continue;
    }
    const what = `${run.name ?? "run"} #${id}: ${decision.jobs.map((j) => `job \`${j.name}\` never got a runner (${hours(Math.round(j.minutes))})`).join(", ")}`;
    const result = await cancelAndConfirm(repo, id, { exec, sleep, before: new Set(facts.jobs.map((j) => j?.id)), wanted: wanted.get(id) });
    if (result.ended) {
      cancelled.push(id);
      if (run.path === SIGNER_PATH) cancelledSigners.push(id);
    }
    if (!result.failed) {
      lines.push(`- ${what}: ${result.line}`);
      continue;
    }
    failed = true;
    const row = untriedIds.has(Number(id))
      ? `a person sets this ghost row's \`cancel_tried\` to \`true\` in tools/run-watchdog-data.mjs, after \`gh run cancel ${id}\`, so it is left alone from then on`
      : `the owner runs \`gh run cancel ${id}\`, and if GitHub keeps it, adds its id to \`ghosts\` in tools/run-watchdog-data.mjs`;
    lines.push(`- ${what}: ${result.line.replace(/\.$/, "")}; ${row}.`);
  }
  let dispatched = false;
  if (cancelledSigners.length > 0) {
    const next = signerAfterCancel(repo, cancelledSigners, { exec });
    lines.push("", next.line);
    dispatched = next.dispatched;
    if (next.failed) failed = true;
  }
  return { text: `${lines.join("\n")}\n`, code: failed ? 1 : 0, cancelled, dispatched };
}

/** The Signer run statuses that mean one is already on its way (`pending`: queued in the concurrency group). */
const SIGNER_ON_ITS_WAY = ["pending", "queued", "requested", "waiting", "in_progress"];

/**
 * After a cancel: is a Signer run already on its way? If none is, dispatch
 * sign.yml on main, so signing resumes now and not at the next hourly cron or
 * the next ingest (review of 0bd7de6c). The runs just cancelled are not
 * counted (GitHub may still list them as waiting for a moment). A read that
 * fails dispatches nothing: a second Signer run is harmless, but a guess is
 * not needed when the cron comes within the hour anyway.
 */
export function signerAfterCancel(repo, cancelledIds, { exec }) {
  const gone = new Set(cancelledIds.map(String));
  try {
    for (const status of SIGNER_ON_ITS_WAY) {
      const page = ghJson([`repos/${repo}/actions/workflows/sign.yml/runs?status=${status}&per_page=20`], { exec });
      const other = (page.workflow_runs ?? []).find((r) => !gone.has(String(r.id)));
      if (other) return { dispatched: false, line: `A Signer run is already ${status} (#${other.id}); nothing dispatched.` };
    }
  } catch (e) {
    return { dispatched: false, line: `Whether a Signer run is on its way could not be read (${String(e?.message ?? e).split("\n")[0].slice(0, 120)}); nothing dispatched, the hourly schedule runs it.` };
  }
  try {
    exec("gh", ["api", "-X", "POST", `repos/${repo}/actions/workflows/sign.yml/dispatches`, "-f", "ref=main"], { encoding: "utf8", maxBuffer: 1 << 20 });
    return { dispatched: true, line: "No Signer run was on its way: sign.yml dispatched on main." };
  } catch (e) {
    return { dispatched: false, failed: true, line: `No Signer run was on its way, and dispatching sign.yml failed (${String(e?.message ?? e).split("\n")[0].slice(0, 120)}); the hourly schedule runs it, or \`gh workflow run sign.yml --ref main\`.` };
  }
}

export async function main(argv = process.argv.slice(2), env = process.env, { exec = execFileSync, fetch = globalThis.fetch, now = new Date(), write = (s) => process.stdout.write(s), data = loadData(), sleep, clock = defaultClock } = {}) {
  const repo = env.GITHUB_REPOSITORY ?? "mihailinl/astra-registry";
  const { all: ghostIds, untried: untriedIds, refused: refusedIds } = ghostIdSets(data.ghosts);
  const selfRunId = env.GITHUB_RUN_ID ? Number(env.GITHUB_RUN_ID) : undefined;
  const flagValue = (name) => argv[argv.indexOf(name) + 1];
  const answer = (out) => {
    write(out.text);
    if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, out.text);
    return out.code;
  };
  if (argv.includes("--cancel-held")) return answer(await cancelHeld(repo, flagValue("--cancel-held"), { exec, fetch, now, gateHeldMinutes: data.gate_held_minutes }));
  if (argv.includes("--cancel-lost")) return answer(await cancelLost(repo, flagValue("--cancel-lost"), { exec, now, ghostIds: refusedIds, untriedIds, selfRunId, sleep, clock, readAt: flagValue("--read-at") }));
  const asOf = argv.includes("--now") ? new Date(flagValue("--now")) : now;
  const past = argv.includes("--now") ? asOf : undefined;
  const fetched = fetchUnfinished(repo, exec);
  const notes = fetched.notes;
  // Reconstructing a past instant: a run created after it was not there. (Runs that have finished since cannot be seen as they were.)
  const runs = past ? fetched.runs.filter((r) => Date.parse(r.created_at) < past.getTime()) : fetched.runs;
  // What a run waits on is read now, so a reconstructed past instant does not ask.
  const { held, waiting } = past ? { held: [], waiting: [] } : await findHeld(repo, runs, { exec, fetch, now: asOf, gateHeldMinutes: data.gate_held_minutes, ghostIds, selfRunId });
  // A Signer that has waited on `publish` less than the bound is young, however long it queued before.
  const gateIds = new Set([...held.map((h) => h.id), ...waiting]);
  const classified = classify(runs.filter((r) => !gateIds.has(r.id)), {
    ghostIds, untriedIds, staleMinutes: data.stale_minutes, now: asOf, selfRunId,
  });
  // A stale run may be LOST: a job GitHub never gave a runner. It stays stale (same code, same id) and is marked.
  // So may a ghost row nobody has asked GitHub to cancel: it is not stale and pages nothing, but it is cancelled too.
  // A Signer run is looked at from `LOST_SIGNER_JOB_MINUTES`, before it is stale: when it is lost, it joins the stale ones.
  const staleIds = new Set(classified.stale.map((r) => r.id));
  const youngIds = new Set(classified.young.map((r) => r.id));
  const youngSigners = runs.filter((r) => youngIds.has(r.id) && r.path === SIGNER_PATH && runAgeMinutes(r, asOf) >= LOST_SIGNER_JOB_MINUTES);
  const lookAt = youngSigners.concat(runs.filter((r) => staleIds.has(r.id)), runs.filter((r) => untriedIds.has(r.id) && r.id !== selfRunId));
  const { lost, cut } = past ? { lost: new Map(), cut: 0 } : findLost(repo, lookAt, { exec, now: asOf, ghostIds: refusedIds, selfRunId });
  if (cut > 0) notes.push(`${lookAt.length} stale or untried runs, the jobs of the first ${MAX_LOST_READS} were read for the lost-job rule`);
  const lostYoung = classified.young.filter((r) => lost.has(r.id));
  const stale = [...lostYoung, ...classified.stale].map((r) => (lost.has(r.id) ? { ...r, lost: lost.get(r.id) } : r));
  const ghosts = classified.ghosts.map((g) => (lost.has(g.id) ? { ...g, lost: lost.get(g.id) } : g));
  const young = [...classified.young.filter((r) => !lost.has(r.id)), ...runs.filter((r) => waiting.includes(r.id)).map((r) => ({ id: r.id, name: r.name, status: r.status }))];
  // Alive is a success, or (rows with `verdict` only) a run that failed after reaching its own red verdict.
  const lastSuccess = fetchLastSuccess(repo, data.silence, exec, past);
  const verdictRuns = fetchVerdictRuns(repo, data.silence, lastSuccess, exec, asOf, past);
  notes.push(...verdictRuns.notes);
  const silentWorkflows = silent(data.silence, lastAlive(lastSuccess, verdictRuns.runs), asOf);
  const ownRed = ownVerdictRed(data.silence, lastSuccess, verdictRuns.runs, asOf);
  const result = { stale, ghosts, young, silentWorkflows, ownRed, held, staleMinutes: data.stale_minutes, gateHeldMinutes: data.gate_held_minutes, now: asOf };
  let text = render(result);
  if (notes.length > 0) text += `\nNot every run was read: ${notes.join("; ")}.\n`;
  write(text);
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, text);
  // `held` and `lost`: the candidates for the `cancel-held` job, which decides again by itself.
  const candidates = held.filter((h) => h.decision.cancel).map((h) => String(h.id)).slice(0, MAX_CANCEL_CANDIDATES);
  // When the jobs were read, for `--cancel-lost`'s two-minute grace: after the reads, so it is never early.
  const readAt = clock().toISOString();
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `status=${exitCode(result) ? "red" : "green"}\ncodes=${alarmCodes(result).join(",")}\nids=${alarmIds(result).join(",")}\nheld=${candidates.join(",")}\nlost=${lostCandidatesText(lost)}\nread_at=${readAt}\n`);
  return exitCode(result);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try { process.exitCode = await main(); } catch (e) { process.stderr.write(`run-watchdog: ${e.message}\n`); process.exitCode = 2; }
}
