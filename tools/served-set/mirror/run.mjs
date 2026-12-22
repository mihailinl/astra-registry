#!/usr/bin/env node
// Mirror the signed set a catalogue host serves into branch `signed`
// (contract ROLL-65). `mirror-signed.yml` runs it with no argument.
//
// The plugins service signs the catalogue; GitHub fetches it here, so that the
// oldest clients, which read Pages, keep getting it and the service needs no
// GitHub credential to give it to them. This job holds no key and signs
// nothing. What it may commit is decided from signatures alone (decide.mjs).
//
// **The signer goes first**, for as long as that is short. sign.yml writes the
// same branch, and a run of it can carry a withdrawal. Sharing its concurrency
// group would not protect it: GitHub keeps one waiting run per group, so a
// mirror run that joined the queue would cancel the signer run already in it.
// So the mirror has a group of its own, and waits here while a run of sign.yml
// is between the start of its `prepare` job and the end of its `publish` job.
// `prepare` writes down the head it judged against, and `publish` refuses the
// whole artifact, a new withdrawal included, when that head has moved: a push
// in between would cost the oldest clients that withdrawal until the next run.
// A run that is only queued is not waited for, because some run of sign.yml is
// open nearly all the time. After five minutes the mirror goes on, because the
// push is fast-forward only on the head it judged: whoever is second is
// refused by git, and plans again on the new head.
//
// **Exit 0 means that `signed` is not behind the host**: the set is committed
// now or already there, less a document of an equal serial that stays the
// signer's (ROLL-65 (e), (f)). Every other ending is exit 1, so whoever
// dispatched the run can read its conclusion and needs nothing else.

import fs from "node:fs";
import { pathToFileURL } from "node:url";

import { compiledRootKeys } from "../../../bot/lib/roots.mjs";
import { REPO_ROOT } from "../../lib/sources.mjs";
import { CATALOGUE_HOSTS, WITNESS_REREAD_MS } from "../catalogue-host.mjs";
import { MIRROR_WORKFLOW, signedCommits } from "../provenance.mjs";
import { SIGNER_WORKFLOW } from "../main-vs-signed.mjs";
import { blobRawAt, gitMaybe, gitText } from "../../signer/git.mjs";
import { SIGNER_TRAILER, buildSignedCommit, commitMessage, pushSigned } from "../../signer/run.mjs";
import { SIGNED_BRANCH, SIGNED_FILES, fetchSignedHead, headAssetFiles, inertLine, maxIndexBytes, serialsAt } from "../../signer/signed.mjs";
import { trailersOf } from "../../signer/trailers.mjs";
import { DECIDE_CODES, decideMirror } from "./decide.mjs";
import { firstCompleteSet } from "./fetch.mjs";

/** ROLL-65 (c): everything is read again after 60 s (WITNESS_REREAD_MS), five times in all. */
export const TRIES = 5;
/** ROLL-65 (b): how often the head may move under one set before the run gives up on it. */
export const JUDGED_AGAIN = 3;
/** ROLL-65 (b): how long one run waits for the signer, all its waits together: ten polls 30 s apart, five minutes. */
export const SIGNER_POLLS = 10;
export const SIGNER_POLL_MS = 30_000;
/** sign.yml's jobs that need `signed` to stay where it is: the one that reads its head, and the one that writes on it. */
const SIGNER_JOBS = Object.freeze({ reads: "prepare", writes: "publish" });

/** The `Signer:` trailer of a commit this workflow makes: its file's name, as sign.yml's is. */
export const MIRROR_TRAILER = MIRROR_WORKFLOW.split("/").pop();

/** Who the commit says made it: a name of its own, so that the two writers of the branch read apart, at the Actions bot's address. */
const IDENTITY = Object.freeze({ name: "astra-registry mirror", email: "41898282+github-actions[bot]@users.noreply.github.com" });

const MAIN_REF = "refs/astra-mirror/main";
const SHA = /^[0-9a-f]{40}$/;
const failed = (code, why) => ({ action: "refuse", code, why: inertLine(why) });

/**
 * What nothing may go back from: the head when it verifies, else its newest
 * ancestor that does, else null. The branch only ever goes forward, so what a
 * bad head was pushed over is still under it.
 */
export function floorOf({ root, head, rootKeys }) {
  if (!head.present) return null;
  if (head.verified) return head;
  for (const sha of gitText(["rev-list", "--topo-order", "--skip=1", head.sha], { root }).split("\n").filter(Boolean)) {
    const older = fetchSignedHead({ root, fetch: false, ref: sha, rootKeys });
    if (older.verified) return older;
  }
  return null;
}

/** Everything decide.mjs asks of `main`, answered by git at the remote's `main` as it is now. */
export function mainFacts({ root, remote = "origin", floor }) {
  const fetched = gitMaybe(["fetch", "--quiet", "--no-tags", remote, `+refs/heads/main:${MAIN_REF}`], { root });
  if (!fetched.ok) throw new Error(`main could not be fetched: ${fetched.error}`);
  const at = (sha) => ({
    sha,
    trust: blobRawAt({ root, ref: sha, path: SIGNED_FILES.trust }),
    root: blobRawAt({ root, ref: sha, path: SIGNED_FILES.root }),
  });
  const tip = gitText(["rev-parse", "--verify", `${MAIN_REF}^{commit}`], { root });
  const listSerialAt = (sha) => serialsAt({ root, sha }).revocations;
  const trailers = floor ? trailersOf(gitText(["log", "-1", "--format=%B", floor.sha], { root })) : {};
  const named = (trailer) => (SHA.test(String(trailers[trailer] ?? "")) ? trailers[trailer] : null);
  return {
    tip: at(tip),
    contains: (ancestor, descendant) => gitMaybe(["merge-base", "--is-ancestor", ancestor, descendant], { root }).ok,
    indexSerialAt: (sha) => serialsAt({ root, sha }).index,
    floorSource: named("Source-Commit"),
    floorIndexSource: named("Index-Source-Commit"),
    floorAssets: () => headAssetFiles({ root, sha: floor.sha }),
    newestWithListSerial(serial) {
      // Newest first, and DEC-9's count never rises on the way back along
      // main's own line, so the first commit at or below the serial is it.
      const line = gitText(["rev-list", "--first-parent", tip], { root }).split("\n");
      let from = 0;
      let to = line.length;
      while (from < to) {
        const middle = (from + to) >> 1;
        if (listSerialAt(line[middle]) <= serial) to = middle;
        else from = middle + 1;
      }
      return from < line.length && listSerialAt(line[from]) === serial ? at(line[from]) : null;
    },
  };
}

/**
 * Whether a run of sign.yml is between the start of `prepare` and the end of
 * `publish`, asked of the Actions API with the run's own token: the newest
 * runs, then the jobs of each that is not over.
 *
 * The jobs decide and the run's own status does not. Between the two jobs a
 * run is `queued` or `waiting` again, for a runner or for the environment,
 * and that is the very moment `prepare` has read the head and nothing has
 * been pushed. A run whose `prepare` has not started has read no head yet.
 *
 * @returns {() => Promise<string|null>} what is waited for, or null
 */
export function signerPublishingLookup({ repo, token, fetchImpl = fetch, api = "https://api.github.com" }) {
  const file = SIGNER_WORKFLOW.split("/").pop();
  const list = async (rel, member) => {
    const res = await fetchImpl(`${api}/repos/${repo}/actions/${rel}`, {
      headers: { Accept: "application/vnd.github+json", Authorization: `Bearer ${token}`, "User-Agent": "astra-registry-mirror" },
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) throw new Error(`the runs of ${file} could not be read (HTTP ${res.status})`);
    const answer = (await res.json())?.[member];
    if (!Array.isArray(answer)) throw new Error(`the runs of ${file} could not be read (no ${member} in the answer)`);
    return answer;
  };
  return async () => {
    const runs = await list(`workflows/${file}/runs?per_page=100`, "workflow_runs");
    for (const run of runs.filter((r) => r.status !== "completed")) {
      const jobs = await list(`runs/${run.id}/jobs?per_page=100`, "jobs");
      const status = (name) => jobs.find((j) => j.name === name)?.status;
      // GitHub lists a job only once the jobs it needs are over, so a
      // `publish` that is not in the answer is one that is still to come.
      if (["in_progress", "completed"].includes(status(SIGNER_JOBS.reads)) && status(SIGNER_JOBS.writes) !== "completed") {
        return `${file} run ${run.id} is between its ${SIGNER_JOBS.reads} and its ${SIGNER_JOBS.writes}`;
      }
    }
    return null;
  };
}

/** What `commitMessage` (tools/signer/run.mjs) reads, for a set that may be committed. */
export function recordOf({ set, documents, sourceCommit, indexSourceCommit }) {
  return {
    source_commit: sourceCommit,
    index_source_commit: indexSourceCommit,
    documents,
    serials: { index: documents.index.serial, revocations: documents.revocations.serial },
    alerts: [`Mirrored from ${set.host}, whose witness was written at ${set.witness.at}.`],
  };
}

/** The signer's own message, with this workflow in the `Signer:` trailer, so that B.4's trailers have one spelling. */
export function mirrorMessage(record, runUrl) {
  const theirs = `\nSigner: ${SIGNER_TRAILER}\n`;
  const message = commitMessage(record, runUrl);
  if (message.split(theirs).length !== 2) throw new Error("the signer's commit message has no one `Signer:` trailer to put the mirror's name in");
  return message.replace(theirs, `\nSigner: ${MIRROR_TRAILER}\n`);
}

/**
 * The whole run: read a set, judge it, let the signer go first, push.
 *
 * A complete set that is refused is read again like an incomplete one. The
 * second host can be a switch behind the first, and `main` can move between
 * two reads; both are over within a minute, and a run that gave up on them
 * would be red about nothing. A set that is really wrong is refused five
 * times, and costs four minutes.
 *
 * @param {object} o
 * @param {string} o.root
 * @param {string} o.runUrl
 * @param {() => Promise<string|null>} o.signerPublishing  the signer run to wait for, or null (`signerPublishingLookup`)
 * @param {number} [o.runAttempt]  which attempt of the run this is: a re-run keeps the run's address
 * @returns {Promise<{action: "committed", sha: string, set: object, documents: object, moved: string[], notes: string[]}
 *   | {action: "unchanged", set: object, documents: object, notes: string[]} | {action: "repeated", sha: string} | {action: "refuse", code: string, why: string}>}
 */
export async function mirror({
  root, remote = "origin", runUrl, runAttempt = 1, signerPublishing, hosts = CATALOGUE_HOSTS, rootKeys = compiledRootKeys().keys,
  maxBytes = maxIndexBytes(), fetchImpl = fetch, sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  clock = () => new Date(), log = (line) => console.log(line),
}) {
  /** One set against the head and `main` as they are now. */
  const judge = (set) => {
    try {
      const head = fetchSignedHead({ root, remote, rootKeys });
      const floor = floorOf({ root, head, rootKeys });
      const main = mainFacts({ root, remote, floor });
      return { ...decideMirror({ set, head, floor, main, now: clock().toISOString(), rootKeys, maxIndexBytes: maxBytes }), set, head };
    } catch (e) {
      return failed(DECIDE_CODES.git, e?.message ?? e);
    }
  };

  let polls = SIGNER_POLLS;
  /** Wait while the signer is at work. An answer nobody can read is waited for too: it is not the same as nobody there. */
  const signerFirst = async () => {
    for (; ; polls--) {
      let busy;
      try { busy = await signerPublishing(); } catch (e) { busy = inertLine(e?.message ?? e); }
      if (busy === null) return;
      if (polls === 0) { log(`note  ${busy}; ${(SIGNER_POLLS * SIGNER_POLL_MS) / 60_000} minutes are up, so this run goes on (ROLL-65 (b))`); return; }
      if (polls === SIGNER_POLLS) log(`note  ${busy}; the signer goes first`);
      await sleep(SIGNER_POLL_MS);
    }
  };

  /** Put a set that may be committed on the branch, judging it again whenever the head moved under it. */
  const land = async (decided) => {
    for (let again = 0; ; again++) {
      await signerFirst();
      const parent = decided.head.sha;
      const sha = buildSignedCommit({
        root, files: decided.files, parent, identity: IDENTITY, message: mirrorMessage(recordOf(decided), runUrl),
      });
      // Git is what refuses: the commit is a child of the head that was judged,
      // so over any other head it is no fast-forward (`pushSigned`).
      const pushed = pushSigned({ root, remote, sha, parent });
      if (pushed.pushed) return { ...decided, action: "committed", sha };
      if (pushed.head === parent) return failed(DECIDE_CODES.git, `the push was refused: ${pushed.reason}`);
      if (again === JUDGED_AGAIN) return failed(DECIDE_CODES.moved, `\`${SIGNED_BRANCH}\` moved ${JUDGED_AGAIN + 1} times under one set`);
      log(`note  \`${SIGNED_BRANCH}\` moved while this run waited; judging the set again on its new head`);
      decided = judge(decided.set);
      if (decided.action !== "commit") return decided;
    }
  };

  // One run makes at most one commit: SERVE-90 finds a commit by its `Run:`
  // trailer, and two that cite one run read as a forgery. A re-run has the same
  // address, so what an earlier attempt made is all this run will make.
  if (runAttempt > 1) {
    const head = fetchSignedHead({ root, remote });
    const made = head.present ? signedCommits({ root, ref: head.sha }).find((c) => c.trailers.Run === runUrl) : null;
    if (made?.sha === head.sha) return { action: "repeated", sha: made.sha };
    if (made) {
      return failed(DECIDE_CODES.repeated,
        `this run already made ${made.sha.slice(0, 12)}, and \`${SIGNED_BRANCH}\` has moved on since; dispatch a new run instead of re-running this one`);
    }
  }

  let last = null;
  for (let attempt = 1; attempt <= TRIES; attempt++) {
    if (attempt > 1) await sleep(WITNESS_REREAD_MS);
    const { set, incomplete } = await firstCompleteSet({ hosts, fetchImpl, clock });
    for (const i of incomplete) log(`note  try ${attempt} of ${TRIES}: ${i.code}: ${i.why}`);
    if (!set) {
      last = failed(incomplete[0]?.code, `no catalogue host gave a complete set: ${incomplete.map((i) => i.why).join("; ")}`);
      continue;
    }
    last = judge(set);
    if (last.action === "commit") last = await land(last);
    if (last.action !== "refuse") return last;
    log(`note  try ${attempt} of ${TRIES}: ${last.code}: ${set.host}: ${last.why}`);
    // A branch that keeps moving is not something a fresh read of the host changes.
    if (last.code === DECIDE_CODES.moved) return last;
  }
  return last;
}

function output(pairs) {
  const file = process.env.GITHUB_OUTPUT;
  if (file) fs.appendFileSync(file, Object.entries(pairs).map(([k, v]) => `${k}=${v}\n`).join(""));
}

/** Say what a run did, in its log and its outputs, and answer the exit status: 0 only when `signed` is not behind the host. */
export function report(done) {
  output({ committed: String(done.action === "committed"), signed_sha: done.action === "committed" ? done.sha : "" });
  if (done.action === "refuse") {
    console.error(`::error::${done.code}: ${done.why}. Nothing was committed; \`${SIGNED_BRANCH}\` and Pages keep what they have.`);
    return 1;
  }
  if (done.action === "repeated") {
    console.log(`ok    an earlier attempt of this run made ${done.sha}, which is \`${SIGNED_BRANCH}\`'s head; a run commits once`);
    return 0;
  }
  for (const note of done.notes) console.log(`note  ${note}`);
  const { index, revocations } = done.documents;
  console.log(
    `ok    ${done.set.host}: catalogue ${index.serial} (${index.decision}), list ${revocations.serial} (${revocations.decision}); ` +
    (done.action === "committed" ? `${SIGNED_BRANCH} ${done.sha} pushed with a new ${done.moved.join(", ")}` : `\`${SIGNED_BRANCH}\` has nothing to take from it`),
  );
  return 0;
}

async function main(argv) {
  if (argv.length) throw new Error("tools/served-set/mirror/run.mjs takes no argument: there is nothing to aim a mirror run at");
  const { GITHUB_SERVER_URL: server = "https://github.com", GITHUB_REPOSITORY: repo, GITHUB_RUN_ID: run, GITHUB_RUN_ATTEMPT: runAttempt, GITHUB_TOKEN: token } = process.env;
  // Without these the commit could not name the run that made it, and the
  // signer could not be asked about, so there is no such thing as a local run.
  if (!repo || !run || !runAttempt || !token) {
    throw new Error("this runs in mirror-signed.yml alone: GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT and GITHUB_TOKEN are not all set");
  }
  return report(await mirror({
    root: REPO_ROOT, runUrl: `${server}/${repo}/actions/runs/${run}`, runAttempt: Number(runAttempt), signerPublishing: signerPublishingLookup({ repo, token }),
  }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exit(await main(process.argv.slice(2)));
}
