// TRUST-31's question before a signing, and the withdrawal-only decision it
// leads to (contract 6.43.0; a trust-root file since 6.48.0).
//
// The key-holding job's `--step sign` (tools/signer/run.mjs) asks the public
// verdict read about the Source-Commit and GITHUB_WORKFLOW_SHA before any
// document is signed. `askVerdicts` turns the answers into one of three
// outcomes, and `verdictHold` turns `hold` into the sentence the signing plan
// (`planSigning`, tools/signer/signed.mjs) keeps everything but the
// withdrawal list at `signed`'s head with.
//
// It imports nothing: the read is a GET this module builds and `fetchVerdict` sends.

// ── TRUST-31: the signer asks before it signs (contract 6.43.0) ────────────
//
// Shadow used to withhold bot calls and nothing else. This job holds no bot
// token and read nothing from the plugins service, so a commit in shadow — one
// the owner stopped with «Вернуть» included — was signed and served at the
// next run, and a stop did not stop what installations are served. So before
// it signs, the publish job asks the public verdict read about the two commits
// it runs: the Source-Commit, whose scripts produce the bytes, and
// GITHUB_WORKFLOW_SHA, whose sign.yml runs them. They differ on
// `workflow_run` and `schedule`.
//
// The answer can only withhold a signing; it never chooses a byte. Three
// outcomes for the run:
//
//   live    every answer is `live`: sign as planned;
//   refuse  an answer is `shadow` without `root_acknowledged: true` (false,
//           or a service that predates the member), `unjudged` past
//           VERDICT_BUDGET_MS, or an error (a 3xx, a 4xx other than those
//           below, a 200 naming another commit): sign nothing, the step
//           fails, `signed` keeps its head;
//   hold    an answer is `shadow` with `root_acknowledged: true` (the bot is
//           stopped for a cause outside the root, so the code that would sign
//           is the code the owner accepted), or there is no answer — a
//           transport error or no connection within 10 s, 404, a 5xx or 429
//           that persists through retries within the budget, a 200 without
//           this read's shape, or the 422 below: the withdrawal-only run
//           (`verdictHold`), because a withdrawal only takes away and has to
//           keep going out (TRUST-38). The catalogue, its assets, trust.json
//           and root.json are kept at `signed`'s head unless they are
//           unchanged; a re-sign of identical content is not a change.
//
// This lives in a root file on purpose (contract 6.48.0 names it), so a writer
// cannot take the question out without the owner. It was in plan.mjs until
// the narrowing plan's step 3 moved the catalogue build out of the job that
// holds the key: plan.mjs is the build's planner now, and not root code.

/**
 * The service API base, as `bot/lib/service.mjs` compiles it in (BOT-20).
 * Spelt here and not imported: service.mjs is the bot's client and imports its
 * OIDC module, which the job that holds the key has no reason to load. A test
 * (bot/tests/signer-verdict.test.mjs) holds the two equal.
 */
export const VERDICT_API_BASE = "https://api.minice.ai/plugins/v1/";

/** The read, relative to VERDICT_API_BASE (contract 6.43.0, TRUST-31 "A read for the signer"). */
export const VERDICT_PATH = "trust31/verdict";
/** The whole wait for an `unjudged` or a 5xx, and the cap on one wait. */
export const VERDICT_BUDGET_MS = 300_000;
export const VERDICT_STEP_MS = 30_000;
/** A 5xx or a 429 without `Retry-After` waits this long before asking again. */
export const VERDICT_RETRY_MS = 10_000;
/** No connection within this is no answer. */
export const VERDICT_TIMEOUT_MS = 10_000;

const SHA_RE = /^[0-9a-f]{40}$/;
/** "The form of the service's other public reads, under the area `plugins`"; the name is the service's. */
const VERDICT_SCHEMA_RE = /^astra\.plugins\.[a-z0-9][a-z0-9.-]*\/[1-9][0-9]*$/;
const VERDICT_WORDS = new Set(["live", "shadow", "unjudged"]);

/** The URL asked for one commit. Refuses a sha that is not 40 lowercase hex before anything is sent. */
export function verdictUrl(sha, base = VERDICT_API_BASE) {
  if (!SHA_RE.test(String(sha))) throw new Error(`the verdict read takes 40 lowercase hex, not ${JSON.stringify(sha)}`);
  const url = new URL(VERDICT_PATH, base);
  url.searchParams.set("sha", sha);
  return url.toString();
}

/** `Retry-After` in seconds, as milliseconds; null when absent or not a number of seconds. */
function retryAfterMs(headers) {
  const raw = headers?.get ? headers.get("retry-after") : headers?.["retry-after"];
  if (raw === null || raw === undefined || !/^\s*\d+\s*$/.test(String(raw))) return null;
  return Number(String(raw).trim()) * 1000;
}

/**
 * One answer, read.
 *
 * `answer` is `{status, headers, body}` (body the response text), or `{error}`
 * when no response came. Returns `{kind, detail, waitMs?, rootAcknowledged?}`,
 * kind one of `live`, `shadow`, `unjudged`, `retry`, `unreadable`, `error`;
 * `rootAcknowledged` is the 200's boolean, or null when the member is absent
 * (a service that predates it).
 */
export function readVerdictAnswer(sha, answer) {
  if (!answer || answer.error !== undefined) {
    return { kind: "unreadable", detail: `no answer: ${answer?.error ?? "nothing came back"}` };
  }
  const { status, headers } = answer;
  let body = null;
  try { body = JSON.parse(answer.body ?? ""); } catch { body = null; }
  if (status === 200) {
    const keys = body && typeof body === "object" && !Array.isArray(body) ? Object.keys(body).sort().join(",") : "";
    const shaped = (keys === "schema,sha,verdict" ||
        (keys === "root_acknowledged,schema,sha,verdict" && typeof body.root_acknowledged === "boolean")) &&
      VERDICT_SCHEMA_RE.test(String(body.schema)) && VERDICT_WORDS.has(body.verdict);
    if (!shaped) {
      return { kind: "unreadable", detail: "a 200 without the verdict read's shape {schema, sha, verdict, root_acknowledged}" };
    }
    if (body.sha !== sha) {
      return { kind: "error", detail: `the answer names ${JSON.stringify(body.sha)}, not the commit asked about` };
    }
    const rootAcknowledged = typeof body.root_acknowledged === "boolean" ? body.root_acknowledged : null;
    if (body.verdict === "unjudged") {
      return { kind: "unjudged", detail: "unjudged", waitMs: retryAfterMs(headers) ?? VERDICT_RETRY_MS, rootAcknowledged };
    }
    if (body.verdict === "shadow") {
      return {
        kind: "shadow", rootAcknowledged,
        detail: rootAcknowledged === true ? "shadow, root acknowledged"
          : rootAcknowledged === false ? "shadow, root not acknowledged" : "shadow, no root_acknowledged",
      };
    }
    return { kind: body.verdict, detail: body.verdict, rootAcknowledged };
  }
  if (status === 404) return { kind: "unreadable", detail: "404, the service does not serve the read" };
  // A service that does not have the route yet answers every unknown
  // `plugins/v1/` path with 422 {"error":"invalid"} (measured on api.minice.ai
  // 2026-11-29, before the read was built). The sha was checked by
  // `verdictUrl` before it was sent, so for this request that answer can only
  // mean the operation is missing: no answer, not an error.
  if (status === 422 && body?.error === "invalid") {
    return { kind: "unreadable", detail: "422 invalid to a well-formed sha: the service does not have the read yet" };
  }
  // 429 is "ask later", as the read's 30-a-minute limit answers; treated as a 5xx.
  if (status >= 500 || status === 429) {
    return { kind: "retry", detail: `HTTP ${status}`, waitMs: retryAfterMs(headers) ?? VERDICT_RETRY_MS };
  }
  return { kind: "error", detail: `HTTP ${status}${body?.error ? ` ${body.error}` : ""}` };
}

/**
 * Ask about every commit, waiting as the answers say, within one budget.
 *
 * Effects are passed in, so every branch runs in a test with no network:
 * `ask(url)` resolves to an answer `readVerdictAnswer` reads (or rejects,
 * which is no answer); `sleep(ms)`; `clock()` in milliseconds.
 *
 * @returns {Promise<{outcome: "live"|"refuse"|"hold", answers: {sha: string, kind: string, detail: string}[], message: string}>}
 */
export async function askVerdicts({
  shas, ask, sleep, clock = Date.now, base = VERDICT_API_BASE,
  budgetMs = VERDICT_BUDGET_MS, stepMs = VERDICT_STEP_MS,
}) {
  const commits = [...new Set(shas)];
  const start = clock();
  const answers = [];
  for (const sha of commits) {
    const url = verdictUrl(sha, base);
    let read;
    for (;;) {
      let answer;
      try { answer = await ask(url); } catch (e) { answer = { error: e?.message ?? String(e) }; }
      read = readVerdictAnswer(sha, answer);
      if (read.kind !== "unjudged" && read.kind !== "retry") break;
      const left = budgetMs - (clock() - start);
      if (left <= 0) {
        read = read.kind === "unjudged"
          ? { kind: "error", detail: `still unjudged after ${Math.round(budgetMs / 1000)} s` }
          : { kind: "unreadable", detail: `${read.detail}, through every retry for ${Math.round(budgetMs / 1000)} s` };
        break;
      }
      await sleep(Math.max(0, Math.min(read.waitMs, stepMs, left)));
    }
    answers.push({ sha, kind: read.kind, detail: read.detail, rootAcknowledged: read.rootAcknowledged ?? null });
    // A refusal needs no second answer; a shadow does, to know whether every answer carries the root.
    if (refuses(answers.at(-1))) break;
  }
  const name = (a) => `${a.sha.slice(0, 12)} (${a.detail})`;
  const refused = answers.filter(refuses);
  if (refused.length) {
    return {
      outcome: "refuse",
      answers,
      message:
        `TRUST-31's verdict read withholds this signing: ${refused.map(name).join(", ")}. Nothing is signed and ` +
        "`signed` keeps its head; a commit in shadow is signed once the service reads it `live` (the owner's " +
        "acknowledgement, or `main` back at an accepted tree).",
    };
  }
  const held = answers.filter((a) => a.kind === "unreadable" || a.kind === "shadow");
  if (held.length) {
    const unread = held.filter((a) => a.kind === "unreadable");
    const stopped = held.filter((a) => a.kind === "shadow");
    return {
      outcome: "hold",
      answers,
      message: [
        unread.length ? `TRUST-31's verdict read gave no answer for ${unread.map(name).join(", ")}` : null,
        stopped.length ? `TRUST-31 holds ${stopped.map(name).join(", ")} in shadow for a cause outside the trust root` : null,
      ].filter(Boolean).join("; "),
    };
  }
  return { outcome: "live", answers, message: `TRUST-31 reads ${answers.map((a) => a.sha.slice(0, 12)).join(" and ")} live` };
}

/** An answer that signs nothing: an error, or a shadow without the root acknowledged. */
const refuses = (a) => a.kind === "error" || (a.kind === "shadow" && a.rootAcknowledged !== true);

/** The `hold` sentence the signing plan takes for the withdrawal-only run (`planSigning`, signed.mjs), or null when the verdict was `live`. */
export function verdictHold(verdict) {
  if (!verdict || verdict.outcome === "live") return null;
  if (verdict.outcome !== "hold") throw new Error(`a ${verdict.outcome} verdict signs nothing, so it plans nothing`);
  return `${verdict.message}, so only the withdrawal list may be signed (TRUST-31, contract 6.43.0)`;
}


/**
 * One GET of TRUST-31's verdict read, as `askVerdicts` reads it.
 *
 * No token, no body, no cookie: the read is public, and this job holds the
 * index key. A connection that does not answer within VERDICT_TIMEOUT_MS is no
 * answer. Redirects are not followed, so the one URL asked is the one URL
 * `verdictUrl` built under VERDICT_API_BASE.
 */
export async function fetchVerdict(url, { fetchImpl = globalThis.fetch } = {}) {
  const res = await fetchImpl(url, {
    method: "GET",
    redirect: "manual",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(VERDICT_TIMEOUT_MS),
  });
  return { status: res.status, headers: res.headers, body: await res.text() };
}
