// How a catalogue host is read from outside: its names, one document, its
// witness, and what a client makes of the trust.json it is given.
//
// Two readers share this, and it is why it is a module of its own:
// `host-vs-signed.mjs` compares a host with `signed` and pages, and `mirror/`
// carries what a host serves into `signed` (contract ROLL-65). A witness one
// of them believes has to be a witness the other believes, and a key one of
// them accepts a key the other accepts. Nothing here compares anything with
// `signed`, and nothing here decides what may be published.

import { publicKeyFromBase64 } from "../../bot/lib/sign.mjs";
import { minutesSince, withinGrace } from "./report.mjs";

/** The primary catalogue host's name (DEC-18). Also where SERVE-52's and INV-40's probes go, and nowhere else (M-12). */
export const HOST = "registry.minice.ai";

/** What a new client fetches, minus the file. The paths in SIGNED_FILES are relative to it. */
export const HOST_BASE = `https://${HOST}/`;

/** The RU edition's catalogue host (DEC-18), served direct from the RU box from 2026-10-15 ~19:50Z. */
export const RU_HOST = "registry.knice.tech";

/**
 * Every host DEC-18 means by "both hosts" or "the catalogue host", from the
 * day each one serves. `registry.minice.ai` is first; `registry.knice.tech`
 * joins it in this list at the commit that adds it here, which is this one.
 */
export const CATALOGUE_HOSTS = Object.freeze([HOST, RU_HOST]);

/** How long one request may take. */
export const FETCH_TIMEOUT_MS = 20_000;

// ── the witness, and the ticket gate it stands in for ──────────────────────

/** `astra.plugins.served/1`'s path (SERVE-109), relative to the host's base. */
export const SERVED_JSON_PATH = "registry/v1/served.json";

/** SERVE-109's freshness bound: a witness written before this, read now, is a witness failure. */
export const WITNESS_GRACE_MINUTES = 15;

/** SERVE-109's "reads it again after 60 s before it alarms on a difference". */
export const WITNESS_REREAD_MS = 60_000;

/** A witness `at` ahead of its own read by more than this is a clock neither side can be trusted to have read right. */
export const WITNESS_FORWARD_SKEW_MS = 60_000;

const WITNESS_SCHEMA = "astra.plugins.served/1";
const ERROR_SCHEMA = "astra.plugins.error/1";
const WITNESS_AT_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

/**
 * Whether a response's headers show a CDN served it from cache rather than
 * passing the request to the origin's gate: an `Age` over zero, or a known
 * cache-status header saying so (Cloudflare's `cf-cache-status`, gcore's
 * `Cache`, the generic `x-cache`). Table 5-A gives a gated document "no edge
 * copy", so a hit here is evidence about the edge — a copy the CDN kept from
 * before the host armed, or before this read — never evidence that the
 * origin is now gated (mirrors ops #583's `cdnHit`).
 */
function cdnCacheHit(got) {
  const age = Number.parseInt(got?.age ?? "", 10);
  if (Number.isFinite(age) && age > 0) return true;
  for (const v of [got?.cfCacheStatus, got?.cache, got?.xCache]) {
    if (typeof v === "string" && v.toUpperCase().includes("HIT")) return true;
  }
  return false;
}

/**
 * Is `got` — an already-failed read of `index.json` or `stats.json` on
 * `host` — INV-30's armed state (mirrors ops #583's `isArmedRefusal`
 * exactly, so both monitors agree)? All of these, never only the status:
 *
 *   * any 4xx (Table 5-A names 422 and 503 as today's statuses, not a closed
 *     list);
 *   * a `Cache-Control` naming `no-store`;
 *   * on `HOST` (`registry.minice.ai`) alone — the CDN-fronted host —
 *     headers that are not a CDN's own cached copy of the refusal
 *     (`cdnCacheHit`). `RU_HOST` is served direct from the RU box with no
 *     CDN in front of it (DEC-18), so an `Age` header there answers a
 *     different question (or none) and is never evidence of a stale edge
 *     copy of a gated document;
 *   * a JSON body that is exactly §0.8's refusal shape: `schema`
 *     `"astra.plugins.error/1"`, `error` `"unauthenticated"`, and a string
 *     `message`.
 *
 * Anything else returns `false`, so the caller's existing unreachable/
 * redirect branch reports it exactly as it always has — SERVE-39's "stays a
 * failure, as today" needs no second code path.
 *
 * @param {object} got
 * @param {string} [host]
 */
export function isArmedGateRefusal(got, host = HOST) {
  if (!got || got.ok) return false;
  if (!(got.status >= 400 && got.status <= 499)) return false;
  if (typeof got.cacheControl !== "string" || !got.cacheControl.toLowerCase().includes("no-store")) return false;
  if (host === HOST && cdnCacheHit(got)) return false;
  if (!got.body) return false;
  let body;
  try {
    body = JSON.parse(got.body);
  } catch {
    return false;
  }
  return body?.schema === ERROR_SCHEMA && body?.error === "unauthenticated" && typeof body?.message === "string";
}

/**
 * SERVE-109's clock, both edges: `null` when `at` checks out, otherwise the
 * sentence SERVE-39 reports. `readAt` is when THIS witness read returned
 * (`fetchWitness`'s own clock), never the job's start — a run can be minutes
 * old by the time a reread completes, and both bounds are about the witness.
 */
function witnessClockProblem(at, readAt, graceMinutes = WITNESS_GRACE_MINUTES) {
  const atMs = Date.parse(at);
  const readAtMs = Date.parse(readAt);
  if (!Number.isFinite(atMs) || !Number.isFinite(readAtMs)) return "`at` is unreadable";
  if (readAtMs - atMs < -WITNESS_FORWARD_SKEW_MS) {
    return `names \`at\` ${((atMs - readAtMs) / 1000).toFixed(0)}s ahead of this read, past the 60 s clock-skew bound`;
  }
  if (!withinGrace(at, readAt, graceMinutes)) {
    const mins = minutesSince(at, readAt);
    return `was written ${mins === null ? "at an unreadable time" : `${mins.toFixed(1)} minutes`} before this read, past SERVE-109's ${graceMinutes}-minute bound`;
  }
  return null;
}

/**
 * One read of `served.json` on its own: Table 5-N's members and SERVE-109's
 * clock, with no `signed` head to compare it with. `{doc}` when the witness
 * can be used, `{message}` when SERVE-109 calls it a witness failure:
 * missing, unreadable, the wrong schema or members, or off either clock edge.
 * Shared by the comparison below and by the mirror (tools/served-set/mirror/fetch.mjs),
 * so that a witness one of them believes is a witness the other believes.
 *
 * @returns {{doc: object, message: null} | {doc: null, message: string}}
 */
export function readWitness(fetched) {
  const unusable = (message) => ({ doc: null, message });
  if (!fetched?.ok) return unusable(`could not be read (${fetched?.error ?? "no answer"})`);
  let doc;
  try {
    doc = JSON.parse(fetched.body);
  } catch (e) {
    return unusable(`is not readable JSON (${e.message})`);
  }
  if (!doc || typeof doc !== "object" || doc.schema !== WITNESS_SCHEMA) {
    return unusable(`names schema ${JSON.stringify(doc?.schema ?? null)}, not ${WITNESS_SCHEMA} (Table 5-N)`);
  }
  const idx = doc.index;
  if (!idx || typeof idx !== "object" || !Number.isSafeInteger(idx.serial) || idx.serial < 0 || typeof idx.sha256 !== "string" || !HEX64_RE.test(idx.sha256)) {
    return unusable("index.serial is missing or not a non-negative integer, or index.sha256 is missing or not 64 lowercase hex (Table 5-N)");
  }
  if (!("stats" in doc) || !(doc.stats === null || (doc.stats && typeof doc.stats === "object" && typeof doc.stats.sha256 === "string" && HEX64_RE.test(doc.stats.sha256)))) {
    return unusable("stats is missing, or is neither null nor {sha256: 64 lowercase hex} (Table 5-N)");
  }
  if (typeof doc.at !== "string" || !WITNESS_AT_RE.test(doc.at)) {
    return unusable("`at` is missing or not a §0.7 time (Table 5-N)");
  }
  // The regex alone admits calendar nonsense a Date happily normalises
  // instead of rejecting — `T24:00:00Z`, or `02-30` rolled into March. A
  // round trip through Date catches both: the instant it parses to must
  // print back out, byte for byte, as the string that was sent.
  const atMs = Date.parse(doc.at);
  const roundTrip = Number.isFinite(atMs) ? new Date(atMs).toISOString().replace(".000Z", "Z") : null;
  if (roundTrip !== doc.at) {
    return unusable(`names \`at\` ${JSON.stringify(doc.at)}, which is not a real instant (Table 5-N)`);
  }
  const clockProblem = witnessClockProblem(doc.at, fetched.readAt);
  if (clockProblem) return unusable(clockProblem);
  return { doc, message: null };
}

/**
 * Fetch `served.json` once. Never thrown: a network failure is `{ok: false}`,
 * as `fetchHost` treats one. `readAt` is this read's own clock (SERVE-109),
 * taken the moment the response arrives, not when the caller started; `clock`
 * is what a test hands in instead of the wall clock.
 */
export async function fetchWitness({ host = HOST, fetchImpl = fetch, clock = () => new Date() } = {}) {
  const url = new URL(SERVED_JSON_PATH, `https://${host}/`).toString();
  try {
    const res = await fetchImpl(url, {
      cache: "no-store",
      redirect: "manual",
      headers: { "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": "astra-registry-served-set" },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    const readAt = clock().toISOString();
    if (res.status !== 200) {
      let body = null;
      try {
        body = await res.text();
      } catch {
        body = null;
      }
      return { ok: false, url, status: res.status, body, error: `HTTP ${res.status}`, readAt };
    }
    return { ok: true, url, status: 200, body: await res.text(), error: null, readAt };
  } catch (e) {
    return { ok: false, url, status: null, body: null, error: String(e?.message ?? e), readAt: clock().toISOString() };
  }
}

// ── one document ───────────────────────────────────────────────────────────

/** A failure placeholder, shared by every `fetchOne`/`fetchWitness` catch — one shape, never retyped at each call site. */
export function fetchFailed(url, e) {
  return { ok: false, url, status: null, body: null, error: String(e?.message ?? e), age: null, cacheControl: null, cfCacheStatus: null, cache: null, xCache: null };
}

/**
 * Fetch one document from a catalogue host.
 *
 * `redirect: "manual"`: INV-26 asks for the file's bytes at this address, and
 * a 3xx is the host sending the reader somewhere else, which is reported as
 * itself rather than followed into a comparison of someone else's bytes.
 *
 * Every header this file or `isArmedGateRefusal` reads is read on every
 * status, not only 200 — `null` where a header is absent is not itself a
 * finding either way, only something that check cannot compare. `body` is
 * likewise read on every status, since a gated refusal's JSON `error` is
 * read from it too (INV-30; SERVE-108).
 *
 * **On a 200, a body-read failure is NOT caught here.** It propagates to the
 * caller's own `catch`, exactly as it did before `isArmedGateRefusal` needed
 * a body read off other statuses too: catching it locally would turn a
 * genuine read failure into `{ok: true, body: null}` — a 200 whose `body`
 * does not equal `signed`'s bytes, which a run inside SERVE-39's 30-minute
 * grace reads as "not synced yet, and said so" (a false pass hiding a real
 * outage) and a run past the grace crashes on, since nothing here expects
 * `body.length` to be called on `null`.
 *
 * `read` is how a 200's body is taken: as text for the comparisons here, as
 * bounded bytes for the mirror, which hashes and re-publishes them.
 */
export async function fetchOne({ url, fetchImpl, read = (res) => res.text() }) {
  const res = await fetchImpl(url, {
    cache: "no-store",
    redirect: "manual",
    headers: { "Cache-Control": "no-cache", Pragma: "no-cache", "User-Agent": "astra-registry-served-set" },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  const header = (name) => (typeof res.headers?.get === "function" ? res.headers.get(name) : null);
  const age = header("age");
  const cacheControl = header("cache-control");
  const cfCacheStatus = header("cf-cache-status");
  const cache = header("cache");
  const xCache = header("x-cache");
  if (res.status !== 200) {
    let body = null;
    try {
      body = await res.text();
    } catch {
      body = null;
    }
    return { ok: false, url, status: res.status, body, error: `HTTP ${res.status}`, age, cacheControl, cfCacheStatus, cache, xCache };
  }
  return { ok: true, url, status: 200, body: await read(res), error: null, age, cacheControl, cfCacheStatus, cache, xCache };
}

// ── what a client makes of it ──────────────────────────────────────────────

/**
 * The index keys a client would verify with at `now`, from the trust.json it
 * was served: Astra's `index_keys_valid_at`. A key whose window is unreadable
 * or does not contain `now` is no key, whoever delegated it.
 */
export function keysValidAt(trustText, now) {
  const entries = JSON.parse(trustText)?.signed?.index_keys;
  const at = Date.parse(now);
  return (Array.isArray(entries) ? entries : [])
    .filter((e) => typeof e?.key_id === "string" && typeof e.public_key === "string")
    .filter((e) => (e.not_before ?? null) === null || at >= Date.parse(e.not_before))
    .filter((e) => (e.not_after ?? null) === null || at <= Date.parse(e.not_after))
    .map((e) => ({ key_id: e.key_id, publicKey: publicKeyFromBase64(e.public_key) }));
}

/** Whether a JSON text names a member twice. `JSON.parse` keeps the last one; the client refuses the document. */
export function hasDuplicateMembers(text, parsed) {
  const named = [...text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)].filter((m) => m[1]).length;
  const kept = (v) => (v === null || typeof v !== "object" ? 0
    : Object.values(v).reduce((n, x) => n + kept(x), Array.isArray(v) ? 0 : Object.keys(v).length));
  return named !== kept(parsed);
}
