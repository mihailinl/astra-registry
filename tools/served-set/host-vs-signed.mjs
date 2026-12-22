// SERVE-39's catalogue-host half, and the path probes SERVE-52 and INV-40 are
// checked by (registry plan RC-R2-3, commit (i)).
//
// ── what the host is held to ───────────────────────────────────────────────
//
// `https://registry.minice.ai/registry/v1/` serves the four signed-set
// documents (SERVE-1; DEC-18), each "exactly that file's bytes at the last
// `signed` commit the service accepted, identical after content decoding,
// except a withdrawal list past its `expires_at`" (INV-26). SERVE-39 fails
// when a document the host serves differs from `signed`'s head more than 30
// minutes after that head was committed. That is the Pages half's rule with
// two differences, and both are why this is a module of its own rather than a
// second base URL handed to `serve39`:
//
//   * **no latch.** Pages carries D5's arming latch because every shipped
//     0.2.x daemon reads it and arming is one-way in the field. The host has
//     no old clients: it serves `signed`'s withdrawal list from its first
//     answer, so all four documents are compared from the first run;
//   * **an expired list is not served** (TRUST-38; TRUST-46). When `signed`'s
//     head carries a list whose `expires_at` has passed, the correct answer
//     from the host is NOT those bytes, and a 200 carrying them is the breach;
//
//   * **the withdrawal list may be the other signer's** (SERVE-30's «Two
//     signers», contract 7.4.0). The plugins service signs the list with its
//     own key, so the host's copy is not `signed`'s bytes even when nothing is
//     wrong. `otherSignersList` says what it must be instead. The other
//     three documents stay byte-for-byte.
//
// **Since 5.4.0 (DEC-18) there are two catalogue hosts, not one.**
// `registry.minice.ai` is served through Cloudflare, proxied in front of the
// same origin; from 2026-10-15 ~19:50Z, `registry.knice.tech` is a new RU
// client's compiled URL, served direct from the RU box because Cloudflare is
// throttled in Russia. DEC-18 says plainly that "from the day it serves, a
// requirement on 'both hosts' or on the catalogue host reads it too", so the
// byte-equality rule above runs unchanged over each of `CATALOGUE_HOSTS`,
// each reported on its own: `serve39Host` takes a `host` and `serve39Hosts`
// below runs it once per host and merges the findings, so one host being down
// never hides what the other reports.
//
// **The path probes stay scoped to `registry.minice.ai` alone.** M-12's
// refusal below is specific to that origin's own judgement of direct peers
// through its CDN; the RU box is a different origin with no such history, and
// DEC-18 does not ask for the probes to cover it.
//
// DEC-18 also binds a CDN's cache to the origin's own `max-age` ("MUST NOT
// keep a copy past" it). `hostAgeVerdict`/`hostAgeVerdicts`, beside
// `serve39Host`, check that bound from each host's `Age` and `Cache-Control`
// response headers — as a warning that does not fail the job today (see
// `AGE_OVER_MAX_AGE_IS_FATAL`).
//
// ── what the probes are for, and the one address they may be sent to ───────
//
// SERVE-52: nothing under `registry/v1/` but the four documents. INV-40: no
// plugin artifact anywhere on the host. A CDN offers no directory listing, so
// both are checked by asking for named paths and expecting each to be
// unserved (SERVE-39's Why). The list is fixed, has a floor of eleven, and
// gains the name of one real artifact from the catalogue at four prefixes.
//
// **It is sent to `registry.minice.ai` through the CDN and to nothing else**
// (attack M-12). Every name on it is a 404 at the origin. The origin's vhost
// judges direct peers, and its judgement was written for "our own probes,
// which read the five fixed names": the eleventh distinct 404 from one address
// overflows `http-probing` and bans that address port-blind for four hours
// across api, auth and both storefronts. Through the CDN the lines go to a log
// crowdsec never acquires. So:
//
//   * the base is a constant, as `PAGES_BASE` is, and `probeExtraPaths`
//     refuses any other — the suite hands it a `fetchImpl`, never a host;
//   * every URL it builds is checked, after resolution, to name that host, so
//     a catalogue filename cannot steer a request elsewhere;
//   * there is no `--resolve`, no address and no lookup override here at all.
//     The name is resolved by the runner's resolver, which follows the public
//     CNAME to gcore. **What this module does not do** is refuse an answer
//     from an origin address, as ops' D6 prober does with its configured
//     `origin_addresses`: those addresses are the plugins service's, and this
//     repository is public. A resolver that returned the origin would put
//     these probes on the acquired log, and ops' prober is where that case
//     pages.

import { createHash } from "node:crypto";

import { INDEX_SCHEMA, REVOCATIONS_SCHEMA, REVOCATION_TTL_DAYS, verifyEnvelope } from "../../bot/lib/sign.mjs";
import { stableStringify } from "../lib/canonical.mjs";
import { isTime } from "../lib/time.mjs";
import { SIGNED_FILES, contentOf } from "../signer/plan.mjs";
import {
  CATALOGUE_HOSTS, FETCH_TIMEOUT_MS, HOST, HOST_BASE, RU_HOST, WITNESS_REREAD_MS,
  fetchFailed, fetchOne, fetchWitness, hasDuplicateMembers, isArmedGateRefusal, keysValidAt, readWitness,
} from "./catalogue-host.mjs";
import { GRACE_MINUTES, finding, minutesSince, verdict, withinGrace } from "./report.mjs";

/**
 * The suffix a non-primary catalogue host's codes carry, so the channel's
 * compact (de-duplicated) code list still shows which host a finding was
 * about, without changing `HOST`'s own codes at all — `serve39Host`'s default
 * `host` is `HOST`, so every code `registry.minice.ai` can raise is spelled
 * exactly as it was before DEC-18 added a second host.
 */
const HOST_CODE_SUFFIX = Object.freeze({ [HOST]: "", [RU_HOST]: "_RU" });

// ── SERVE-39 on an armed host (registry plan SERVE-39; contract INV-30,
// SERVE-108, SERVE-109, Table 5-N; since 6.0.0; review of PR #467 applied
// here — ops #583 fixed the same gaps in the prober, and the shapes below
// mirror it so both monitors agree) ─────────────────────────────────────────
//
// Since 6.0.0 a catalogue host MAY require a catalogue ticket for
// `registry/v1/index.json` and `stats/v1/stats.json` (INV-30) and for
// nothing else — `registry/v1/trust.json`, `registry/v1/revocations.json`
// and `registry/v1/root.json` are never gated (OD-6), so a 4xx on any of
// those is still a failure, exactly as a 404 or a 500 always was.
//
// A ticketless read answering INV-30's armed shape — any 4xx, a
// `Cache-Control` naming `no-store` that is not itself a CDN's own cached
// copy of the refusal, and a JSON body `{"schema": "astra.plugins.error/1",
// "error": "unauthenticated", "message": <string>}` — is the armed state
// SERVE-39 reads as "not a difference". Anything else (another status,
// `no-store` missing, a CDN cache hit, a body that is not exactly this
// shape) is not that shape, so it falls straight through to the finding
// every other failure has always gotten.
//
// `index.json`'s bytes, on the armed state, cannot be read ticketless, so
// SERVE-39 compares the host with `signed` through its witness instead
// (`registry/v1/served.json`, SERVE-109; Table 5-N): `index.sha256` against
// the SHA-256 of `signed`'s head `index.json`, and `index.serial` against its
// `signed.serial`. `stats.json` is fetched too (never compared — it is in no
// `signed` commit) only to tell INV-30's armed gate apart from an outage.
//
// A witness that is missing, unreadable, the wrong schema or members, or off
// either clock edge — more than 15 minutes stale, or more than 60 s ahead of
// the moment it was read — is a witness failure and always an immediate
// finding, read again once after SERVE-109's 60 s first. A witness that
// checks out but NAMES OTHER BYTES than `signed`'s head is read the same way
// a plain byte difference is everywhere else in this file: a note while
// `signed`'s own head is still within SERVE-39's 30-minute grace, a finding
// (after one more 60 s read) once that grace has passed.

/** `stats/v1/stats.json`'s path: fetched, never compared (SERVE-39's own words). */
export const STATS_PATH = "stats/v1/stats.json";

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Does `got`'s body merely CLAIM `error: "unauthenticated"` on a 4xx,
 * whether or not it is INV-30's exact armed shape? Point 1's stats.json
 * rule needs this distinction: a host that tried to answer unauthenticated
 * but got the shape wrong (no `no-store`, the wrong schema or message, a
 * CDN's cached copy) is a fault worth a finding; a host that simply does
 * not serve `stats/v1/stats.json` at all — SERVE-109 allows that — is not.
 */
function looksUnauthenticated(got) {
  if (!got || got.ok) return false;
  if (!(typeof got.status === "number" && got.status >= 400 && got.status <= 499)) return false;
  let body;
  try {
    body = JSON.parse(got.body ?? "");
  } catch {
    return false;
  }
  return body?.error === "unauthenticated";
}

/**
 * One read of `served.json`, judged against `signed`'s head (Table 5-N;
 * §0.7). `null` means the witness checks out. Otherwise `{kind, message}`:
 * `"malformed"` for anything `readWitness` refuses, which is always an
 * immediate finding regardless of `signed`'s own grace; `"mismatch"` for a
 * witness that reads fine but names other bytes or another serial than
 * `signed`'s head, which the caller may read as a note while `signed`'s head
 * is still within its own 30-minute grace, exactly as an unarmed host's stale
 * bytes are today.
 */
function witnessProblem({ fetched, head }) {
  const { doc, message } = readWitness(fetched);
  if (!doc) return { kind: "malformed", message };
  const idx = doc.index;
  const wantHex = createHash("sha256").update(String(head.bytes?.index ?? ""), "utf8").digest("hex");
  if (idx.sha256 !== wantHex) {
    return { kind: "mismatch", message: `names index.sha256 ${idx.sha256}, not \`signed\`@${head.sha.slice(0, 12)}'s index.json (${wantHex})` };
  }
  const wantSerial = head.documents?.index?.signed?.serial;
  if (Number.isInteger(wantSerial) && idx.serial !== wantSerial) {
    return { kind: "mismatch", message: `names index.serial ${idx.serial}, not \`signed\`@${head.sha.slice(0, 12)}'s ${wantSerial}` };
  }
  return null;
}

/**
 * The armed-host comparison (SERVE-39; SERVE-109): `served.json` read once.
 * A malformed witness is always read again after `WITNESS_REREAD_MS` before
 * being reported — it "stays an immediate failure" regardless of grace. A
 * mismatch is read again only when `excused` is false: while `signed`'s head
 * is still within SERVE-39's own grace, one read is enough to log the note,
 * exactly as an unarmed host's stale bytes cost no retry either.
 *
 * @param {{host: string, head: object, excused?: boolean, fetchImpl?: typeof fetch, sleepImpl?: (ms: number) => Promise<void>}} o
 */
export async function armedWitnessVerdict({ host, head, excused = false, fetchImpl = fetch, sleepImpl = defaultSleep }) {
  let fetched = await fetchWitness({ host, fetchImpl });
  let problem = witnessProblem({ fetched, head });
  let rereadAttempted = false;
  if (problem && (problem.kind === "malformed" || !excused)) {
    rereadAttempted = true;
    await sleepImpl(WITNESS_REREAD_MS);
    fetched = await fetchWitness({ host, fetchImpl });
    problem = witnessProblem({ fetched, head });
  }
  return { problem, fetched, rereadAttempted };
}

/**
 * The fixed names SERVE-52 and INV-40 are probed with. None may be served.
 *
 * Under `registry/v1/`: what a mis-configured static root or a sloppy deploy
 * leaves beside the four — detached signatures, backups, editor files, a
 * directory index, the stats document one directory too high, a VCS
 * directory. Anywhere: a plugin bundle at the paths an artifact mirror would
 * use. The catalogue adds one real artifact name at the same four prefixes.
 */
export const EXTRA_PATHS = Object.freeze([
  "registry/v1/",
  "registry/v1/extra.json",
  "registry/v1/index.json.sig",
  "registry/v1/revocations.json.sig",
  "registry/v1/index.json.bak",
  "registry/v1/index.json~",
  "registry/v1/stats.json",
  "registry/v1/moderation-log.json",
  "registry/v1/.git/HEAD",
  "plugin.astraplugin",
  "plugins/plugin.astraplugin",
  "download/plugin.astraplugin",
  "releases/plugin.astraplugin",
]);

/** The plan's floor: eleven or more distinct names (RC-R2-3; attack M-12). */
export const EXTRA_PATHS_FLOOR = 11;

/** Where an artifact mirror would put a bundle (INV-40). */
export const ARTIFACT_PREFIXES = Object.freeze(["", "plugins/", "download/", "releases/"]);

const ARTIFACT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*\.astraplugin$/;

if (new Set(EXTRA_PATHS).size !== EXTRA_PATHS.length || EXTRA_PATHS.length < EXTRA_PATHS_FLOOR) {
  throw new Error(`EXTRA_PATHS holds ${new Set(EXTRA_PATHS).size} distinct names and the floor is ${EXTRA_PATHS_FLOOR}`);
}

class Refused extends Error {}

/**
 * Fetch the four signed documents, and `stats/v1/stats.json` beside them
 * (point 3: fetched ticketless, never compared — SERVE-39's own words say
 * `stats` is in no `signed` commit), from a catalogue host.
 *
 * `head`, `headClock` and `now`, when given, let an armed `index.json`
 * (SERVE-39's armed state; `isArmedGateRefusal`) be compared with `signed`
 * through `served.json` instead (SERVE-109; Table 5-N): the result lands at
 * `served.witness`, resolved — reread included — before this returns, so
 * `serve39Host` stays a synchronous read of already-settled data like every
 * other comparison in this file. `excused` here is the SAME formula
 * `serve39Host` itself uses (`withinGrace(headClock, now, GRACE_MINUTES)`),
 * so the decision to skip a mismatch's reread here agrees with the decision
 * to read that mismatch as a note there. Omitted (as every call before 6.0.0
 * omitted them), `served.witness` is simply never set, and nothing else
 * changes.
 *
 * @param {{host?: string, fetchImpl?: typeof fetch, head?: object|null, headClock?: string|null, now?: string, sleepImpl?: (ms: number) => Promise<void>}} opts
 */
export async function fetchHost({ host = HOST, fetchImpl = fetch, head = null, headClock = null, now = new Date().toISOString(), sleepImpl = defaultSleep } = {}) {
  const base = `https://${host}/`;
  const served = {};
  for (const [name, rel] of Object.entries(SIGNED_FILES)) {
    const url = new URL(rel, base).toString();
    try {
      served[name] = await fetchOne({ url, fetchImpl });
    } catch (e) {
      served[name] = fetchFailed(url, e);
    }
  }
  {
    const url = new URL(STATS_PATH, base).toString();
    try {
      served.stats = await fetchOne({ url, fetchImpl });
    } catch (e) {
      served.stats = fetchFailed(url, e);
    }
  }
  if (head?.present && isArmedGateRefusal(served.index, host)) {
    const excused = withinGrace(headClock, now, GRACE_MINUTES);
    served.witness = await armedWitnessVerdict({ host, head, excused, fetchImpl, sleepImpl });
  }
  return served;
}

/** Fetch the four documents and stats.json from every catalogue host, keyed by host. */
export async function fetchHosts({ hosts = CATALOGUE_HOSTS, fetchImpl = fetch, head = null, headClock = null, now, sleepImpl } = {}) {
  const byHost = {};
  for (const host of hosts) byHost[host] = await fetchHost({ host, fetchImpl, head, headClock, now, sleepImpl });
  return byHost;
}

/** The withdrawal list's `expires_at`, if `signed`'s head carries a readable one. */
function listExpiry(head) {
  const at = head?.documents?.revocations?.signed?.expires_at;
  return typeof at === "string" && Number.isFinite(Date.parse(at)) ? at : null;
}

/**
 * How old the service's own copy may be when it was issued before `signed`'s.
 * Its signer re-signs on its own timer, at least every 6 hours, and the service
 * stops preferring its own list at 12; an hour of slack on top. Past that, a
 * copy older than `signed`'s means that signer has stopped.
 */
export const OTHER_LIST_MAX_AGE_MINUTES = 13 * 60;

/**
 * Whether a withdrawal list that is not `signed`'s bytes is the other signer's
 * copy (SERVE-30, contract 7.4.0): `{same: true, of}`, `{same: false, why}`, or
 * `{passing: sentence}` for a list that is on its way to being main's.
 *
 * It must be a list a client takes: signed by a key the host's own trust.json
 * delegates and whose window contains now, with sound times. The key must not
 * be the one that signed `signed`'s copy: that signer's lists are on `signed`,
 * and other bytes from it are an old or a rewound copy.
 *
 * And it must be the RIGHT list: the serial and entries of `signed`'s copy, or
 * of the list main implies. A serial `signed` has not reached is judged against
 * main and never believed, or a host could serve an empty list at serial 9999
 * and have this check blame the registry. When the host has main's list and
 * `signed` does not yet, SERVE-85 is what pages, on a clock no re-sign resets.
 *
 * Entries are compared as a set: a client reads no meaning into their order.
 *
 * @param {object} o
 * @param {string} o.body        what the host served
 * @param {object} o.signedDoc   `signed`'s list, parsed, whole
 * @param {string|null} o.trust  the trust.json the host serves: the one its clients verify with. It is itself
 *                               held to `signed`'s bytes, so a host cannot delegate a key of its own quietly
 * @param {{serial: number, revocations: object[], changedAt: string|null}|null} o.main  what the checkout's main implies; null if it does not build
 * @param {number|null} o.mainSerialNow  the list serial of the remote's main, read AFTER the hosts were
 * @param {string} o.now
 */
export function otherSignersList({ body, signedDoc, trust, main = null, mainSerialNow = null, now }) {
  const not = (why) => ({ same: false, why });
  const want = signedDoc?.signed;
  let doc;
  try {
    doc = JSON.parse(body);
  } catch {
    return not("it is not JSON");
  }
  let verified;
  try {
    if (hasDuplicateMembers(body, doc)) return not("it names a member twice, which a client refuses");
    // Every key named on `signed`'s copy is the registry's: in a planned
    // rotation there are two, and one signature is enough to be an old copy.
    const registrys = new Set((signedDoc?.signatures ?? []).map((s) => s?.key_id));
    verified = verifyEnvelope(doc, REVOCATIONS_SCHEMA, keysValidAt(trust ?? "", now).filter((k) => !registrys.has(k.key_id)));
  } catch (e) {
    return not(`it could not be verified under the host's own trust.json (${String(e?.message ?? e)})`);
  }
  if (!verified.ok) {
    return not(`no key that the host's trust.json delegates for now, other than those that signed \`signed\`'s copy, signed it (${verified.reason})`);
  }
  const got = doc.signed;
  if (got?.schema !== REVOCATIONS_SCHEMA) return not("its schema is not the withdrawal list's");
  if (!isTime(got.issued_at) || !isTime(got.expires_at)) return not("one of its times is not a time");
  const age = minutesSince(got.issued_at, now);
  if (age < -GRACE_MINUTES) return not(`it was issued in the future, at ${got.issued_at}`);
  if (Date.parse(got.expires_at) <= Date.parse(now)) return not("it has expired");
  if (minutesSince(got.issued_at, got.expires_at) > REVOCATION_TTL_DAYS * 24 * 60) {
    return not(`it is good for more than ${REVOCATION_TTL_DAYS} days, so an old copy would outlive a withdrawal`);
  }
  if (!Array.isArray(got.revocations)) return not("it has no `revocations` array");

  const asSet = (entries) => entries.map((e) => stableStringify(e)).sort().join("\n");
  const isListOf = (l) => Array.isArray(l?.revocations) && got.serial === l.serial && asSet(got.revocations) === asSet(l.revocations);
  // Main's list counts only from `signed`'s serial up: a run whose checkout is
  // older than `signed`'s head would otherwise take a list both have left.
  const mains = main !== null && !(main.serial < want?.serial) ? main : null;
  const of = isListOf(want) ? "signed" : isListOf(mains) ? "main" : null;
  if (of === null) {
    if (got.serial === want?.serial || got.serial === mains?.serial) {
      return not(`it carries serial ${got.serial} with other entries than ${got.serial === want?.serial ? "`signed`" : "main"}'s, and a client keeps whichever it read first`);
    }
    // An advisory that merged after this job's checkout. Only as far as main
    // has really gone, and only for this run: the next one checks it out.
    if (main !== null && got.serial > main.serial && mainSerialNow !== null && got.serial <= mainSerialNow) {
      return { passing: "main moved while this run read, and the next run judges the list" };
    }
    // Two advisories close together: the service has signed the first, and has
    // the usual grace for the second. It runs from main's own commit, which no
    // host can move.
    if (mains !== null && got.serial > want?.serial && got.serial < mains.serial && withinGrace(mains.changedAt, now)) {
      return { passing: `main reached serial ${mains.serial} at ${mains.changedAt}, and the service has ${GRACE_MINUTES} minutes to follow` };
    }
    return not(`its serial is ${JSON.stringify(got.serial)}; \`signed\`'s is ${JSON.stringify(want?.serial)} and main's ${main ? main.serial : "could not be built"}`);
  }
  if (Date.parse(got.issued_at) < Date.parse(want?.issued_at) && age > OTHER_LIST_MAX_AGE_MINUTES) {
    return not(`it was issued at ${got.issued_at}, before \`signed\`'s and more than ${OTHER_LIST_MAX_AGE_MINUTES / 60} hours ago: the service's signer has stopped`);
  }
  return { same: true, of };
}

/**
 * Whether a catalogue host may be ahead of `signed` at all (contract ROLL-65
 * (h)). False until rollout step S5: until then sign.yml signs every catalogue
 * and the hosts copy it, so a host with a newer one is a split view, and
 * pages like any other difference. The change that turns this on is the one
 * that schedules the mirror, once the plugins service signs the catalogue.
 */
export const HOST_MAY_BE_AHEAD = false;

/**
 * How long a host may then serve a newer catalogue than `signed` holds before
 * it is a finding. The service signs and serves it first and the mirror
 * carries it here afterwards, so a host that is ahead is the mirror's delay
 * until that hour is over.
 */
export const AHEAD_GRACE_MINUTES = 60;

/**
 * For how many minutes the catalogue a host serves can have been ahead of
 * `signed`'s, or null when it is not ahead but another one.
 *
 * Ahead is a catalogue its clients take (signed by a key the host's own
 * trust.json delegates for now, not expired) that `main` explains. At
 * `signed`'s serial that is the same content signed later: two catalogues with
 * one serial and other content are two answers to one question. At a higher
 * serial it is one main has really reached, as `otherSignersList` asks of a
 * list; a serial past DEC-9's count was made from nothing on main.
 *
 * Counted from its own `issued_at`, the one clock both sides can read. A
 * catalogue signed again within the hour starts the hour again, so a service
 * that never stops publishing can hide a mirror that has stopped for as long
 * as it keeps that up.
 */
function minutesAhead({ body, signedDoc, trust, mainSerialNow, now }) {
  try {
    const doc = JSON.parse(body);
    if (!verifyEnvelope(doc, INDEX_SCHEMA, keysValidAt(trust, now)).ok) return null;
    const [got, held] = [doc.signed, signedDoc.signed];
    if (!isTime(got.issued_at) || !isTime(got.expires_at) || Date.parse(got.expires_at) <= Date.parse(now)) return null;
    const newer = got.serial === held.serial
      ? Date.parse(got.issued_at) > Date.parse(held.issued_at) && stableStringify(contentOf(doc)) === stableStringify(contentOf(signedDoc))
      : got.serial > held.serial && mainSerialNow !== null && got.serial <= mainSerialNow;
    const minutes = minutesSince(got.issued_at, now);
    return newer && minutes >= -GRACE_MINUTES ? minutes : null;
  } catch {
    return null;
  }
}

/** The `expires_at` of a withdrawal list as served has passed. False when it cannot be read: that is drift, not expiry. */
function servedListExpired(body, now) {
  try {
    return Date.parse(JSON.parse(body)?.signed?.expires_at) <= Date.parse(now);
  } catch {
    return false;
  }
}

/**
 * SERVE-39 for one catalogue host, over facts and nothing else.
 *
 * Defaults to `HOST` (`registry.minice.ai`) so every call and test from
 * before DEC-18's second host is unchanged, byte for byte, code for code.
 *
 * @param {object} o
 * @param {string} [o.host]          which catalogue host this is (DEC-18)
 * @param {object} o.head           from fetchSignedHead
 * @param {string|null} o.headClock the `signed` head's committer time, RFC 3339
 * @param {object} o.served         from fetchHost
 * @param {object|null} [o.mainList]       the list main implies, from `mainsList` (SERVE-30)
 * @param {number|null} [o.mainSerialNow]  the remote main's list serial, read after the hosts
 * @param {number|null} [o.mainIndexSerialNow]  its catalogue serial, read with it
 * @param {boolean} [o.mayBeAhead]  ROLL-65 (h); a suite asks for both answers
 * @param {string} o.now
 * @param {number} [o.graceMinutes]
 */
export function serve39Host({
  host = HOST, head, headClock, served, mainList = null, mainSerialNow = null, mainIndexSerialNow = null,
  mayBeAhead = HOST_MAY_BE_AHEAD, now, graceMinutes = GRACE_MINUTES,
}) {
  const findings = [];
  const waiting = [];
  const notes = [];
  const hexes = [];
  const suffix = HOST_CODE_SUFFIX[host] ?? "";

  if (!head?.present) {
    // Unlike Pages, there is no "before the signer" state to wait out: this
    // comparison lands after `signed` has existed for weeks. A missing branch
    // is a finding.
    findings.push(finding(
      "SERVE_39_NO_SIGNED_BRANCH",
      `there is no \`signed\` branch to compare ${host} with, so the catalogue host is serving bytes nothing publishes.`,
    ));
    return verdict({ findings, waiting, hexes, notes });
  }

  hexes.push(head.sha);
  const age = minutesSince(headClock, now);
  const excused = withinGrace(headClock, now, graceMinutes);
  const expiry = listExpiry(head);
  const expired = expiry !== null && Date.parse(expiry) <= Date.parse(now);
  notes.push(
    `${host} against \`signed\`@${head.sha.slice(0, 12)}, committed ${headClock}, ` +
    `${age === null ? "an unreadable time" : `${age.toFixed(1)} minutes`} ago; its list expires ${expiry ?? "at an unreadable time"}`,
  );

  for (const [name, rel] of Object.entries(SIGNED_FILES)) {
    const want = head.bytes?.[name];
    const got = served?.[name];
    if (typeof want !== "string") {
      findings.push(finding(
        "SERVE_39_SIGNED_INCOMPLETE",
        `\`signed\`@${head.sha.slice(0, 12)} has no ${rel}; a published commit missing one of D2's four files is ` +
        "a commit no client can be served from.",
      ));
      continue;
    }

    let other = null;
    if (name === "revocations") {
      // TRUST-38: the service removes an expired list from the origin, and
      // TRUST-46: the edge does not serve it stale. So a 200 with one is the
      // breach, whoever signed it and whether or not `signed` has a newer one,
      // with no grace: it is already past the moment a client must stop
      // trusting it.
      if (got?.ok && servedListExpired(got.body, now)) {
        findings.push(finding(
          `SERVE_39_HOST_EXPIRED_LIST${suffix}`,
          `${got.url} still serves ${got.body === want ? `\`signed\`@${head.sha.slice(0, 12)}'s` : "a"} withdrawal list past its own expires_at. ` +
          "TRUST-38 removes an expired list from the origin and TRUST-46 forbids the edge serving it stale.",
        ));
        continue;
      }
      if (expired && !got?.ok) {
        notes.push(`\`signed\`'s list expired at ${expiry} and ${host} does not serve it (${got?.error ?? "no answer"}), as TRUST-38 asks`);
        continue;
      }
      // The other signer's copy of the same list is not a difference (SERVE-30).
      if (got?.ok && got.body !== want) {
        other = otherSignersList({
          body: got.body, signedDoc: head.documents?.revocations, trust: served?.trust?.ok ? served.trust.body : null,
          main: mainList, mainSerialNow, now,
        });
        if (other.same || other.passing) {
          notes.push(
            other.same
              ? `${host} serves the withdrawal list under the service's own key, with the serial and entries of ${other.of === "main" ? "main's, ahead of `signed`@" : "`signed`@"}` +
                `${head.sha.slice(0, 12)} (SERVE-30, two signers)`
              : `${host} serves a withdrawal list that is neither \`signed\`'s nor main's yet: ${other.passing}`,
          );
          continue;
        }
      }
    }

    if (name === "index" && !got?.ok && isArmedGateRefusal(got, host)) {
      // INV-30's armed state (since 6.0.0): a ticketless index.json refuses
      // with INV-30's shape, which is not a difference (SERVE-39) — the host
      // is compared through served.json instead (SERVE-109; Table 5-N).
      // trust.json, revocations.json and root.json never reach this branch
      // (OD-6: they are never gated, so a 4xx on one of them falls through to
      // the finding below, as always).
      const w = served?.witness;
      const problem = w?.problem ?? null;
      if (!w || (problem && (problem.kind === "malformed" || !excused))) {
        findings.push(finding(
          `SERVE_39_HOST_WITNESS_FAILS${suffix}`,
          `${host} refuses a ticketless ${rel} as INV-30's armed state (${got.status} unauthenticated, Cache-Control: ` +
          `no-store), so SERVE-39 compares it through served.json instead — and that witness ${problem?.message ?? "was never read"} ` +
          "(SERVE-109). A gate the registry cannot compare from outside is one the registry cannot vouch for.",
        ));
      } else if (problem) {
        // a sha256/serial mismatch, but `signed`'s own head is still inside
        // SERVE-39's 30-minute grace: a note, exactly as an unarmed host's
        // stale bytes read today a few lines below.
        notes.push(
          `${host}'s served.json witness ${problem.message}, but \`signed\`@${head.sha.slice(0, 12)} is only ` +
          `${age?.toFixed(1)} minutes old; the service has ${graceMinutes}`,
        );
      } else {
        notes.push(
          `${host} is armed (INV-30): a ticketless ${rel} answers ${got.status} unauthenticated with Cache-Control: ` +
          `no-store, and served.json's witness names \`signed\`@${head.sha.slice(0, 12)}'s index.json, read ` +
          `${w.rereadAttempted ? "on its reread" : "on the first read"}`,
        );
      }
      continue;
    }

    if (!got?.ok) {
      const code = typeof got?.status === "number" && got.status >= 300 && got.status < 400
        ? `SERVE_39_HOST_REDIRECT${suffix}`
        : `SERVE_39_HOST_UNREACHABLE${suffix}`;
      findings.push(finding(
        code,
        `${got?.url ?? rel} could not be read as the document itself: ${got?.error ?? "no answer"}. Every new client ` +
        "that refreshes now gets the same answer.",
      ));
      continue;
    }
    if (got.body === want) continue;
    if (excused) {
      notes.push(`${rel} on ${host} is not \`signed\`'s yet, ${age?.toFixed(1)} minutes in; the service has ${graceMinutes}`);
      continue;
    }
    const ahead = mayBeAhead && name === "index" && served?.trust?.ok
      ? minutesAhead({ body: got.body, signedDoc: head.documents?.index, trust: served.trust.body, mainSerialNow: mainIndexSerialNow, now })
      : null;
    if (ahead !== null && ahead <= AHEAD_GRACE_MINUTES) {
      notes.push(`${host} serves a newer catalogue than \`signed\`@${head.sha.slice(0, 12)}, issued ${ahead.toFixed(1)} minutes ago; the mirror has ${AHEAD_GRACE_MINUTES} (ROLL-65)`);
      continue;
    }
    findings.push(finding(
      `SERVE_39_HOST_DRIFT${suffix}`,
      `${host} serves a ${rel} that is not \`signed\`@${head.sha.slice(0, 12)}'s, ` +
      `${age === null ? "at an unreadable time" : `${age.toFixed(0)} minutes`} after that commit (served ` +
      `${got.body.length} bytes, \`signed\` holds ${want.length}). A split view between the branch and the ` +
      "catalogue host is what SERVE-39 exists to find." +
      (ahead === null ? "" : ` The host's is the newer one, issued ${ahead.toFixed(0)} minutes ago, and the mirror has not carried it here.`) +
      (other?.why ? ` Nor is it the other signer's copy of that list (SERVE-30): ${other.why}.` : ""),
    ));
  }

  // stats/v1/stats.json (point 3): fetched ticketless, never compared — it
  // is in no `signed` commit (SERVE-39's own words). SERVE-109 allows a host
  // with no stats document at all, so this is deliberately not symmetric
  // with index.json's gate:
  //
  //   * a 200, or INV-30's exact armed shape, is silent — both are the host
  //     doing something SERVE-109 already accounts for;
  //   * a 4xx whose body CLAIMS `error: "unauthenticated"` but fails
  //     `isArmedGateRefusal` — missing `no-store`, the wrong schema or
  //     message, or a CDN's cached copy — is a fault: a gate the registry
  //     cannot tell apart from a real refusal is one it cannot read at all,
  //     exactly as SERVE-39 reports a host document it cannot read;
  //   * everything else not serving the document — a 404, a 5xx, a 3xx, a
  //     transport failure — is simply a host with no stats document, which
  //     SERVE-39 never required and logs as a note, not a finding.
  {
    const got = served?.stats;
    if (!(got?.ok || isArmedGateRefusal(got, host))) {
      if (looksUnauthenticated(got)) {
        findings.push(finding(
          `SERVE_39_HOST_UNREACHABLE${suffix}`,
          `${got.url} answers unauthenticated on ${STATS_PATH} but not INV-30's exact armed shape (missing ` +
          "Cache-Control: no-store, the wrong refusal body, or a CDN's own cached copy) — a gate the registry " +
          "cannot tell apart from a real refusal is one it cannot read at all.",
        ));
      } else {
        notes.push(
          `${host}'s ${STATS_PATH} answered ${got?.error ?? `HTTP ${got?.status}`}; SERVE-109 allows a host with ` +
          "no stats document, and SERVE-39 never compares its bytes.",
        );
      }
    }
  }

  return verdict({ findings, waiting, hexes, notes });
}

/**
 * SERVE-39's catalogue-host half, over every host DEC-18 means by "the
 * catalogue host" or "both hosts", each compared and reported on its own.
 *
 * `head.present` is checked once, not once per host: there being no `signed`
 * branch is one finding, not a duplicate per host, since it says nothing
 * about either host's serving and everything about `signed`.
 *
 * @param {object} o
 * @param {string[]} [o.hosts]
 * @param {object} o.head
 * @param {string|null} o.headClock
 * @param {Record<string, object>} o.servedByHost keyed by host, each from `fetchHost`; the other members are `serve39Host`'s
 * @param {string} o.now
 * @param {number} [o.graceMinutes]
 */
export function serve39Hosts({
  hosts = CATALOGUE_HOSTS, head, headClock, servedByHost, mainList = null, mainSerialNow = null, mainIndexSerialNow = null,
  mayBeAhead = HOST_MAY_BE_AHEAD, now, graceMinutes = GRACE_MINUTES,
}) {
  if (!head?.present) return serve39Host({ host: hosts[0] ?? HOST, head, headClock, served: {}, now, graceMinutes });
  const findings = [];
  const waiting = [];
  const notes = [];
  const hexes = [];
  for (const host of hosts) {
    const v = serve39Host({
      host, head, headClock, served: servedByHost?.[host] ?? {}, mainList, mainSerialNow, mainIndexSerialNow, mayBeAhead, now, graceMinutes,
    });
    findings.push(...v.findings);
    waiting.push(...v.waiting);
    hexes.push(...v.hexes);
    notes.push(...v.notes);
  }
  return verdict({ findings, waiting, hexes, notes });
}

/**
 * DEC-18: "a CDN's cache MUST NOT keep a copy past the origin's `max-age`" —
 * bytes that are correct (serve39Host already catches a BYTE difference) but
 * STALE at the edge past the bound the origin set for them.
 *
 * `AGE_GRACE_SECONDS` is DEC-18's own 30 s grace on top of `max-age`.
 */
const AGE_GRACE_SECONDS = 30;

/**
 * The one constant that promotes `SERVE_39_HOST_AGE_OVER_MAX_AGE` from a
 * warning (printed, job stays green) to a finding (job goes red).
 *
 * **2026-10-15: `false`, on purpose, and that is a known gap, not a design
 * choice to keep.** Measured today, gcore serves `registry.minice.ai` with
 * `Age` 190–1264 s against whatever `max-age` the origin sends — already well
 * past any reasonable grace — so a failing version of this check would be red
 * from the moment it merged, for a cause nobody has fixed yet: either gcore's
 * cache configuration, or the already-planned move of that host's traffic
 * behind Cloudflare (DEC-18). Flip this to `true` once one of those lands, or
 * once the operator decides the warning has stood long enough on its own;
 * nothing else in this file needs to change.
 */
export const AGE_OVER_MAX_AGE_IS_FATAL = false;

function parseMaxAgeSeconds(cacheControl) {
  const m = /(?:^|,)\s*max-age=(\d+)/i.exec(String(cacheControl ?? ""));
  return m ? Number(m[1]) : null;
}

/**
 * DEC-18's Age-vs-max-age bound, for one host's four documents.
 *
 * Silent (a note, never a finding) wherever `Age` or `max-age` is unreadable:
 * a host served direct from its origin, with no CDN in front of it, may carry
 * neither header at all, and that is correct, not a fault this check can see.
 * `served` entries that `serve39Host` already reports as unreachable or
 * redirected are skipped here too — one finding per cause, not two.
 *
 * @param {{host?: string, served: object}} o
 */
export function hostAgeVerdict({ host = HOST, served }) {
  const findings = [];
  const notes = [];
  for (const [name, rel] of Object.entries(SIGNED_FILES)) {
    const got = served?.[name];
    if (!got?.ok) continue;
    // `Number(null)` is 0, not NaN, and 0 is a finite age that would pass the
    // check below for a header that was never there — so a null/absent `Age`
    // is excluded before Number() ever sees it, not folded into the same
    // "unreadable" branch by its arithmetic.
    const ageSeconds = got.age == null ? NaN : Number(got.age);
    const maxAge = parseMaxAgeSeconds(got.cacheControl);
    if (!Number.isFinite(ageSeconds) || maxAge === null) {
      notes.push(
        `${host} ${rel}: no readable Age/max-age to hold to DEC-18's bound ` +
        `(Age ${got.age ?? "absent"}, Cache-Control ${got.cacheControl ?? "absent"})`,
      );
      continue;
    }
    if (ageSeconds > maxAge + AGE_GRACE_SECONDS) {
      const f = finding(
        "SERVE_39_HOST_AGE_OVER_MAX_AGE",
        `${got.url}: Age ${ageSeconds}s is past max-age ${maxAge}s plus DEC-18's ${AGE_GRACE_SECONDS}s grace — a CDN ` +
        `cache held this document ${ageSeconds - maxAge}s longer than the origin allowed (warning only; see ` +
        "AGE_OVER_MAX_AGE_IS_FATAL).",
      );
      if (AGE_OVER_MAX_AGE_IS_FATAL) findings.push(f);
      else notes.push(`WARN  ${f.code}: ${f.message}`);
    } else {
      notes.push(`${host} ${rel}: Age ${ageSeconds}s is within max-age ${maxAge}s (+${AGE_GRACE_SECONDS}s grace)`);
    }
  }
  return verdict({ findings, notes });
}

/** The Age-vs-max-age check, over every catalogue host, each reported on its own. */
export function hostAgeVerdicts({ hosts = CATALOGUE_HOSTS, servedByHost }) {
  const findings = [];
  const notes = [];
  for (const host of hosts) {
    const v = hostAgeVerdict({ host, served: servedByHost?.[host] ?? {} });
    findings.push(...v.findings);
    notes.push(...v.notes);
  }
  return verdict({ findings, notes });
}

/**
 * The one real artifact name the probes add, from `signed`'s catalogue.
 *
 * The first bundle `filename`, sorted, of any release in the catalogue
 * (`signed.plugins[].releases[].artifacts.<platform>.filename`) that is a plain
 * `<name>.astraplugin`. The filename is the catalogue's, and the catalogue is
 * authors' text, so a name that is anything else — a slash, a dot-dot, a
 * query — is not probed at all.
 */
export function artifactNameFrom(index) {
  const names = new Set();
  for (const p of index?.signed?.plugins ?? []) {
    for (const r of p?.releases ?? []) {
      for (const a of Object.values(r?.artifacts ?? {})) {
        if (typeof a?.filename === "string" && ARTIFACT_NAME.test(a.filename)) names.add(a.filename);
      }
    }
  }
  return [...names].sort()[0] ?? null;
}

/** Every path the probes ask for: the fixed list, then the artifact name at each prefix. */
export function probePaths(artifactName) {
  const out = [...EXTRA_PATHS];
  if (artifactName && ARTIFACT_NAME.test(artifactName)) {
    for (const prefix of ARTIFACT_PREFIXES) out.push(`${prefix}${artifactName}`);
  }
  return [...new Set(out)];
}

/**
 * Ask for each probe path and report any the host serves.
 *
 * Refuses, by throwing, any base but `HOST_BASE` and any URL whose host is not
 * `HOST` — the refusal M-12 asks for, and the only way a caller can learn that
 * it pointed the list somewhere it must never go.
 *
 * "Served" is a 2xx, or a 3xx, which is the host pointing a reader at the
 * thing (INV-40's "serve or mirror"). A 4xx is the answer wanted. A 5xx or no
 * answer says nothing either way and is counted, not judged: the documents'
 * comparison above is what pages on a host that is down.
 *
 * @param {{paths: string[], base?: string, fetchImpl?: typeof fetch}} o
 * @returns {Promise<{served: {path: string, status: number}[], unanswered: string[], asked: number}>}
 */
export async function probeExtraPaths({ paths, base = HOST_BASE, fetchImpl = fetch }) {
  if (base !== HOST_BASE) {
    throw new Refused(
      `SERVE-52's path list is sent to ${HOST_BASE} through the CDN and to nothing else (attack M-12); refusing ` +
      `${JSON.stringify(base)}. The origin judges direct peers, and the eleventh 404 bans the address for four hours.`,
    );
  }
  const served = [];
  const unanswered = [];
  for (const p of paths) {
    const url = new URL(p, base);
    if (url.protocol !== "https:" || url.hostname !== HOST || url.port !== "") {
      throw new Refused(`probe path ${JSON.stringify(p)} resolves to ${url.origin}, not ${HOST_BASE}; refusing it`);
    }
    try {
      const res = await fetchImpl(url.toString(), {
        method: "GET",
        cache: "no-store",
        redirect: "manual",
        headers: { "User-Agent": "astra-registry-served-set" },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (res.status >= 200 && res.status < 400) served.push({ path: p, status: res.status });
      else if (res.status >= 500) unanswered.push(`${p} (HTTP ${res.status})`);
    } catch (e) {
      unanswered.push(`${p} (${String(e?.message ?? e)})`);
    }
  }
  return { served, unanswered, asked: paths.length };
}

/** SERVE-52's and INV-40's findings, from what the probes saw. */
export function extraPathVerdict({ probes }) {
  const findings = [];
  const notes = [];
  for (const s of probes.served) {
    const artifact = s.path.endsWith(".astraplugin");
    findings.push(finding(
      artifact ? "INV_40_HOST_SERVES_ARTIFACT" : "SERVE_52_HOST_SERVES_EXTRA",
      artifact
        ? `${HOST_BASE}${s.path} answered ${s.status}: the catalogue host serves or points at a plugin bundle, and ` +
          "any download host but GitHub releases derives an origin identity the client refuses (INV-40)."
        : `${HOST_BASE}${s.path} answered ${s.status}: the catalogue host serves something under registry/v1/ ` +
          "beyond the four signed-set documents (SERVE-52).",
    ));
  }
  notes.push(
    `${probes.asked} probe path(s) asked of ${HOST}: ${probes.served.length} served, ${probes.unanswered.length} ` +
    `unanswered${probes.unanswered.length ? ` (${probes.unanswered.slice(0, 5).join("; ")})` : ""}`,
  );
  return verdict({ findings, notes });
}
