// A listed release whose archive is gone: seen, confirmed, withheld, lifted.
//
// ── what failed ────────────────────────────────────────────────────────────
//
// 2026-12-17: the signed catalogue (serial 197) listed dwertyfa-prime-ai
// 0.2.29. Its author had deleted the GitHub releases v0.2.27 to v0.2.29 while
// signing was stalled for 26 hours, and the archive mirror (contract 6.44.0,
// SERVE-118) fetches only after signing, so it never had a copy. GitHub,
// `registry.minice.ai` and `registry.knice.tech` all answered 404 for the
// archive: every Astra that updated to 0.2.29 got a failed install, and the
// plugins service's PluginsArchiveMirrorBehind alarm fired for ever. game-buddy
// was the same with its only version. The one tool the registry had was a yank,
// which a moderator has to make and which is never undone (contract B.3), so a
// release the author put back could never return.
//
// ── what this does ─────────────────────────────────────────────────────────
//
// Two halves, in two jobs of `plugins-moderation.yml`, because the job that
// writes `main` reaches no network (`commit`'s header says why):
//
//   `assets`  (contents: read, no token, no secret) reads. For each listed
//             listing it probes its newest release, and the next older one
//             while each is gone, and every version `withheld.json` names. It
//             hands on what it saw as observations: ids, versions, digests, a
//             verdict and the time of the read. Never a body, never a URL.
//   `commit`  decides, from the observations re-checked against its own
//             tree and from the memory in `state/assets-gone.json`.
//
// **Gone** is: for every artifact of the release, both catalogue hosts' mirror
// and the GitHub download answer 404 or serve other bytes than the pinned
// sha256 (`readArtifact`). A 5xx, a 403 or 429 (a rate limit), a timeout or
// anything else is `unknown`, which changes nothing. **A version is withheld
// only on two gone reads at least `CONFIRM_AFTER_MS` apart**, with no read in
// between that found it: the first gone read is remembered in
// `state/assets-gone.json`, a read that finds it forgets it, and a sighting no
// second gone read follows within `SUSPECT_TTL_MS` expires.
//
// Withholding writes `plugins/<id>/withheld.json` (`tools/lib/withheld.mjs`),
// which the catalogue generator reads: the version leaves the catalogue, the
// newest version still installable becomes the latest, and a listing with none
// left leaves the catalogue as a listing whose every version is yanked does.
// The act writes one episode with the author's notice (en, ru), once.
//
// **It lifts itself.** A withheld version whose archive is reachable again AS
// THE SAME BYTES (its sha256 on a mirror, or the GitHub download hashing to the
// pinned digest) leaves the record in the next run, and the record goes when it
// is empty. A new version the author publishes is newer than every withheld one
// and becomes the latest by the normal flow; nothing here holds it.
//
// ── what bounds it ─────────────────────────────────────────────────────────
//
// It acts on at most `MAX_NEW_EPISODES_PER_RUN` listings in one run, the ones
// seen gone first; the rest keep their memory and are withheld by the next
// runs, and the run warns: many releases vanishing at once is more often
// GitHub misbehaving than many authors deleting releases in the same half
// hour, and the warning is where a person looks. It acts only when the run is
// live (`shadow: false`), like every other write of the moderation run.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { stableStringify } from "../../tools/lib/canonical.mjs";
import { compareSemver } from "../../tools/lib/semver.mjs";
import { loadSources } from "../../tools/lib/sources.mjs";
import { isTime } from "../../tools/lib/time.mjs";
import {
  WITHHELD_SCHEMA, readWithheld, versionDigests, withheldPath, withheldVersions,
} from "../../tools/lib/withheld.mjs";
import { safeRepo, safeTag } from "./safe.mjs";

/** The first-sighting memory, outside `plugins/` so a sighting moves no catalogue serial. */
export const STATE_FILE = "state/assets-gone.json";
export const STATE_SCHEMA = "astra.registry.assets-gone/1";

/** Two gone reads at least this far apart withhold a version: three runs of the ten-minute schedule. */
export const CONFIRM_AFTER_MS = 30 * 60 * 1000;
/** An observation older than this, or later than `now` plus the skew, is not this run's read. */
export const OBSERVATION_MAX_AGE_MS = 2 * 60 * 60 * 1000;
export const OBSERVATION_MAX_SKEW_MS = 5 * 60 * 1000;
export const MAX_OBSERVATIONS = 2000;
/**
 * A first sighting with no second gone read within this long expires. A run
 * every ten minutes gives a gone release some thirty chances to be confirmed
 * in six hours, so a sighting still unconfirmed then has been read only as
 * unknown (or not at all) for that long, and two 404s with six hours of
 * nothing known between them are not the two consecutive reads the rule asks
 * for. Expiring costs a release that really is gone thirty more minutes.
 */
export const SUSPECT_TTL_MS = 6 * 60 * 60 * 1000;
/** More listings than this confirmed gone in one run is read as an outage: the oldest are withheld, the rest wait a run. */
export const MAX_NEW_EPISODES_PER_RUN = 3;
/** How many versions of one listing a run walks down while each is gone. */
export const MAX_WALK = 10;
export const READ_TIMEOUT_MS = 15_000;
/**
 * The catalogue hosts whose mirror serves `registry/v1/archives/<sha256>`
 * (SERVE-118). The order is on purpose: the first passes the question on as it
 * is, with no cache in between, the second goes through a CDN, where the same
 * question costs more. The second is asked only when the first ANSWERED that it
 * has no such archive (or other bytes). Both hosts serve the same files, so a
 * first host that gave no answer is `unknown`, and GitHub is asked instead.
 */
export const MIRROR_BASES = Object.freeze([
  "https://registry.knice.tech/registry/v1/archives/",
  "https://registry.minice.ai/registry/v1/archives/",
]);
export const VERDICTS = Object.freeze(["gone", "present", "unknown", "back"]);

const SHA256_RE = /^[0-9a-f]{64}$/;
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const iso = (d) => `${new Date(d).toISOString().slice(0, 19)}Z`;
const keyOf = (id, version) => `${id}@${version}`;
const sameList = (a, b) => Array.isArray(a) && Array.isArray(b) && a.join(",") === b.join(",");

// ── reading ─────────────────────────────────────────────────────────────────

/** One HEAD: the status and the declared length, or a null status for no answer (a timeout, a refused connection). */
async function headOf(fetchImpl, url, { redirect = "manual", timeoutMs = READ_TIMEOUT_MS } = {}) {
  try {
    const res = await fetchImpl(url, {
      method: "HEAD", redirect, signal: AbortSignal.timeout(timeoutMs),
      headers: { "user-agent": "astra-registry-bot" },
    });
    try { await res.body?.cancel?.(); } catch { /* nothing to free */ }
    const length = res.headers?.get?.("content-length");
    return { status: res.status, length: length === null || length === undefined || length === "" ? null : Number(length) };
  } catch {
    return { status: null, length: null };
  }
}

/** 404 is gone; 2xx and 3xx are there; anything else, or no answer, is unknown. */
export function readOf(status) {
  if (status === 404) return "gone";
  if (Number.isInteger(status) && status >= 200 && status < 400) return "present";
  return "unknown";
}

/** The artifacts of a version record a probe can read, or null when one cannot be read safely. */
function artifactsOf(doc) {
  const repo = safeRepo(doc?.release?.repo);
  const tag = safeTag(doc?.release?.tag);
  if (!repo || !tag || !isObj(doc?.artifacts)) return null;
  const prefix = `https://github.com/${repo}/releases/download/`;
  const out = [];
  for (const a of Object.values(doc.artifacts)) {
    if (typeof a?.url !== "string" || !a.url.startsWith(prefix) || !SHA256_RE.test(String(a?.sha256 ?? ""))) return null;
    out.push({ url: a.url, sha256: a.sha256, size: Number.isSafeInteger(a.size) ? a.size : null });
  }
  return out.length ? { repo, tag, artifacts: out } : null;
}

/**
 * The bytes a run may download to hash, across all its reads. The mirror
 * covers almost every listed archive (57 of 62 latest artifacts, 9 MiB
 * missing, measured 2026-12-17), so GitHub is hashed only for the few it
 * lacks; past the budget a read is `unknown`, which neither acts nor clears.
 */
export const HASH_BUDGET_BYTES = 256 * 1024 * 1024;
export const newBudget = (bytes = HASH_BUDGET_BYTES) => ({ left: bytes });

/**
 * The sha256 of a body read to at most `limit` bytes. `{status: null}` is no
 * answer; `sha256: null` is a body longer than `limit` (other bytes);
 * `over: true` is a body the run's budget cannot pay for. `limit` bytes are
 * reserved from the budget before the request, and the part not read is
 * given back after it.
 */
async function hashBody(fetchImpl, url, { limit, timeoutMs, budget }) {
  // Reserved before the first await, so reads running side by side cannot all
  // pass the check and then spend the same bytes; what is not read is refunded.
  if (limit > budget.left) return { status: null, over: true };
  budget.left -= limit;
  const read = { bytes: 0 };
  try {
    return await hashWithin(fetchImpl, url, { limit, timeoutMs, read });
  } finally {
    budget.left += limit - Math.min(read.bytes, limit);
  }
}

async function hashWithin(fetchImpl, url, { limit, timeoutMs, read }) {
  let res;
  try {
    res = await fetchImpl(url, { method: "GET", redirect: "follow", signal: AbortSignal.timeout(timeoutMs * 8), headers: { "user-agent": "astra-registry-bot" } });
  } catch {
    return { status: null };
  }
  const drop = async () => { try { await res.body?.cancel?.(); } catch { /* nothing to free */ } };
  if (res.status < 200 || res.status >= 300) { await drop(); return { status: res.status }; }
  const length = Number(res.headers?.get?.("content-length"));
  if (Number.isFinite(length) && length > limit) { await drop(); return { status: res.status, sha256: null }; }
  try {
    const hash = crypto.createHash("sha256");
    let seen = 0;
    for await (const chunk of res.body ?? []) {
      seen += chunk.length;
      read.bytes = seen;
      if (seen > limit) { await drop(); return { status: res.status, sha256: null }; }
      hash.update(chunk);
    }
    return { status: res.status, sha256: hash.digest("hex") };
  } catch {
    return { status: null };
  }
}

/**
 * Everything one artifact's reads say, in one shape for both questions a run
 * asks (is a listed release gone; is a withheld one back):
 *
 *   mirror     `present` when a catalogue host serves the digest's path AND
 *              the bytes are the pinned ones (the declared length is the
 *              record's size, or else the body hashes to the digest: a
 *              record whose size is wrong does not make a good copy gone);
 *              `gone` when every host answers 404 or serves other bytes;
 *              else `unknown`.
 *   github     asked only when no mirror has it: `gone` on a 404 or on a
 *              download that is other bytes, `present` on the pinned bytes,
 *              else `unknown`.
 *   sameBytes  true when either serves the pinned bytes, false when neither
 *              can, null when a read could not say.
 *
 * GitHub's release API is not read: a release that still exists but whose
 * download is gone or other bytes installs nothing, so its 200 keeps nothing.
 */
export async function readArtifact(a, { fetchImpl = fetch, timeoutMs = READ_TIMEOUT_MS, maxBytes = 256 * 1024 * 1024, budget = newBudget() } = {}) {
  const limit = a.size ?? maxBytes;
  let mirror = "gone";
  for (const base of MIRROR_BASES) {
    const url = `${base}${a.sha256}`;
    const h = await headOf(fetchImpl, url, { timeoutMs });
    if (h.status === 200) {
      if (a.size !== null && h.length === a.size) { mirror = "present"; break; }
      // Another length, or none: the digest decides, not the record's size,
      // which can be wrong while the sha256 is right. Hashed up to the length
      // the host declares (never past maxBytes), within the run's budget.
      const declared = Number.isSafeInteger(h.length) && h.length >= 0 ? Math.min(h.length, maxBytes) : limit;
      const body = await hashBody(fetchImpl, url, { limit: declared, timeoutMs, budget });
      if (body.sha256 === a.sha256) { mirror = "present"; break; }
      if (body.status === null || readOf(body.status) === "unknown") mirror = "unknown";
      continue;
    }
    if (readOf(h.status) !== "gone") { mirror = "unknown"; break; }
  }
  if (mirror === "present") return { mirror, github: null, sameBytes: true };
  const head = await headOf(fetchImpl, a.url, { timeoutMs });
  const read = readOf(head.status);
  if (read === "gone") return { mirror, github: "gone", sameBytes: mirror === "gone" ? false : null };
  if (read === "unknown") return { mirror, github: "unknown", sameBytes: null };
  const body = await hashBody(fetchImpl, a.url, { limit, timeoutMs, budget });
  if (body.sha256 === a.sha256) return { mirror, github: "present", sameBytes: true };
  if (body.status === 404) return { mirror, github: "gone", sameBytes: mirror === "gone" ? false : null };
  if (body.status === null || readOf(body.status) !== "present") return { mirror, github: "unknown", sameBytes: null };
  // A body that is other bytes: Astra pins the digest and refuses it.
  return { mirror, github: "gone", sameBytes: mirror === "gone" ? false : null };
}

/** Each artifact of a version record, read; null when the record cannot be read safely. */
async function readArtifacts(doc, opts) {
  const r = artifactsOf(doc);
  if (!r) return null;
  const out = [];
  for (const a of r.artifacts) out.push(await readArtifact(a, opts));
  return out;
}

/**
 * Is this listed release gone? `present` when any artifact is reachable as
 * its pinned bytes; `gone` only when every artifact is 404 or other bytes on
 * GitHub AND on both mirrors; `unknown` otherwise.
 */
export async function probeGone(doc, opts = {}) {
  const reads = await readArtifacts(doc, opts);
  if (!reads) return "unknown";
  if (reads.some((r) => r.sameBytes === true)) return "present";
  return reads.every((r) => r.sameBytes === false) ? "gone" : "unknown";
}

/**
 * Is a withheld release back as the same bytes? `back` when every artifact is
 * reachable as its pinned bytes, on a mirror or on GitHub. Different bytes
 * under the old name are not the release that was withheld, and read `gone`.
 */
export async function probeBack(doc, opts = {}) {
  const reads = await readArtifacts(doc, opts);
  if (!reads) return "unknown";
  if (reads.every((r) => r.sameBytes === true)) return "back";
  return reads.some((r) => r.sameBytes === null) ? "unknown" : "gone";
}

/**
 * What a run probes, from the tree: per listed listing, the versions to walk
 * newest first (not yanked, not staging, not withheld) and the withheld ones.
 */
export function probePlan(root) {
  const { plugins } = loadSources(root);
  const plan = [];
  const problems = [];
  for (const p of plugins) {
    if (!isObj(p.doc) || p.doc.unlisted === true) continue;
    const held = readWithheld(root, p.dir);
    if (held.error) { problems.push(`${withheldPath(p.dir)}: ${held.error}`); continue; }
    const w = withheldVersions(held.doc);
    const docs = p.versions.map((v) => v.doc)
      .filter((d) => isObj(d) && d.yanked !== true && d.staging !== true && typeof d.version === "string" && versionDigests(d))
      .sort((a, b) => -compareSemver(a.version, b.version));
    plan.push({
      id: p.dir,
      walk: docs.filter((d) => !w.has(d.version)).slice(0, MAX_WALK),
      back: docs.filter((d) => w.has(d.version)),
    });
  }
  return { plan, problems };
}

/**
 * The `assets` job: every observation this run makes, sorted. Each is
 * `{id, version, sha256, verdict, at}` and nothing else.
 *
 * Four at a time, no more: the mirror hosts bound how many archive requests one
 * address may have open. A refusal would send the question on to the next host,
 * or read a gone archive as `unknown`.
 */
export async function runProbe({
  root, fetchImpl = fetch, clock = () => new Date(), timeoutMs = READ_TIMEOUT_MS, concurrency = 4, budget = newBudget(),
} = {}) {
  const { plan, problems } = probePlan(root);
  const out = [];
  const seen = (id, doc, verdict) => out.push({ id, version: doc.version, sha256: versionDigests(doc), verdict, at: iso(clock()) });
  const queue = [...plan];
  const worker = async () => {
    for (let item = queue.shift(); item; item = queue.shift()) {
      for (const doc of item.walk) {
        const verdict = await probeGone(doc, { fetchImpl, timeoutMs, budget });
        seen(item.id, doc, verdict);
        if (verdict !== "gone") break;
      }
      for (const doc of item.back) seen(item.id, doc, await probeBack(doc, { fetchImpl, timeoutMs, budget }));
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, concurrency) }, worker));
  out.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : compareSemver(a.version, b.version)));
  return { observations: out, problems };
}

// ── deciding ────────────────────────────────────────────────────────────────

/**
 * The observations `commit` was handed, re-checked against its own tree:
 * exactly the five members, a listed listing, a version record that is not
 * yanked and pins exactly these digests, a verdict of the four, and a read
 * time inside this run. Anything else is dropped with a sentence, and never
 * fails the run: a takedown must not wait on this.
 */
export function checkObservations(list, { root, now = new Date() }) {
  const problems = [];
  if (!Array.isArray(list)) return { observations: [], problems: ["the observations are not a list"] };
  if (list.length > MAX_OBSERVATIONS) return { observations: [], problems: [`${list.length} observations is more than ${MAX_OBSERVATIONS}`] };
  const { plugins } = loadSources(root);
  const byId = new Map(plugins.filter((p) => isObj(p.doc)).map((p) => [p.dir, p]));
  const t = now.getTime();
  const ok = [];
  for (const [i, o] of list.entries()) {
    const at = `observation ${i}`;
    if (!isObj(o) || Object.keys(o).sort().join(",") !== "at,id,sha256,verdict,version") { problems.push(`${at} is not {id, version, sha256, verdict, at}`); continue; }
    const listing = byId.get(o.id);
    if (!listing || listing.doc.unlisted === true) { problems.push(`${at} names no listed listing`); continue; }
    const rec = listing.versions.find((v) => v.doc?.version === o.version)?.doc;
    if (!rec || rec.yanked === true) { problems.push(`${at} names no version of ${o.id} that is not yanked`); continue; }
    if (!sameList(versionDigests(rec), o.sha256)) { problems.push(`${at} names other digests than ${o.id}@${o.version} pins`); continue; }
    if (!VERDICTS.includes(o.verdict)) { problems.push(`${at} has no verdict of ${VERDICTS.join(", ")}`); continue; }
    if (!isTime(o.at) || Date.parse(o.at) < t - OBSERVATION_MAX_AGE_MS || Date.parse(o.at) > t + OBSERVATION_MAX_SKEW_MS) {
      problems.push(`${at} was not read in this run`);
      continue;
    }
    ok.push(o);
  }
  return { observations: ok, problems };
}

/** The memory, or an empty one; a file that does not read is said and forgotten. */
export function readState(root) {
  const file = path.join(root, ...STATE_FILE.split("/"));
  if (!fs.existsSync(file)) return { suspects: [], problems: [] };
  try {
    const doc = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!isObj(doc) || doc.schema !== STATE_SCHEMA || !Array.isArray(doc.suspects)) throw new Error(`not ${STATE_SCHEMA}`);
    const suspects = doc.suspects.filter((s) => isObj(s) && typeof s.id === "string" && typeof s.version === "string" &&
      Array.isArray(s.sha256) && isTime(s.first_gone_at));
    return { suspects, problems: suspects.length === doc.suspects.length ? [] : ["dropped a malformed suspect row"] };
  } catch (e) {
    // Forgetting a sighting costs one more read; trusting a broken one could act on a single read.
    return { suspects: [], problems: [`${STATE_FILE} does not read (${e.message}); every sighting starts again`] };
  }
}

/** A list of versions as people write it: one, two, a run `a–b` of consecutive versions, or a list. */
export function versionsPhrase(versions, ordered) {
  const v = [...versions].sort(compareSemver);
  if (v.length === 1) return v[0];
  const idx = v.map((x) => ordered.indexOf(x));
  const run = idx.every((n, i) => n >= 0 && (i === 0 || n === idx[i - 1] + 1));
  if (run && v.length > 2) return `${v[0]}–${v[v.length - 1]}`;
  if (v.length === 2) return `${v[0]} and ${v[1]}`;
  return v.join(", ");
}

/**
 * The author's notice, in the two languages the record carries. Plain and
 * short: what happened, what users get, and that nothing is asked of them.
 */
export function noticeText({ id, versions, staysOn, ordered }) {
  const many = versions.length > 1;
  const phrase = versionsPhrase(versions, ordered);
  const phraseRu = phrase.replace(/ and /, " и ");
  const en = [
    many
      ? `Your releases ${phrase} of ${id} were deleted on GitHub, so Astra can no longer install them.`
      : `Your release ${phrase} of ${id} was deleted on GitHub, so Astra can no longer install it.`,
    staysOn
      ? `Astra users stay on version ${staysOn}.`
      : `No version of ${id} can be installed now, so it is hidden from the Astra catalogue until one can.`,
    "Publishing a new version works as usual, and nothing else is needed from you.",
  ].join(" ");
  const ru = [
    many
      ? `Релизы ${phraseRu} плагина ${id} удалены на GitHub, поэтому Astra больше не может их установить.`
      : `Релиз ${phraseRu} плагина ${id} удалён на GitHub, поэтому Astra больше не может его установить.`,
    staysOn
      ? `Пользователи Astra остаются на версии ${staysOn}.`
      : `Сейчас нельзя установить ни одну версию ${id}, поэтому плагин скрыт из каталога Astra, пока такая версия не появится.`,
    "Новая версия публикуется как обычно, больше ничего делать не нужно.",
  ].join(" ");
  return { en, ru };
}

const writeOrRemove = (root, rel, doc) => {
  const full = path.join(root, ...rel.split("/"));
  const before = fs.existsSync(full) ? fs.readFileSync(full, "utf8") : null;
  const after = doc === null ? null : stableStringify(doc);
  if (before === after) return false;
  if (after === null) fs.rmSync(full);
  else {
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, after);
  }
  return true;
};

/**
 * The `commit` job's half: apply this run's checked observations to the tree.
 * Writes `state/assets-gone.json` and `plugins/<id>/withheld.json` as needed
 * and returns the paths it changed (a removed file included), with what it did.
 */
export function applyObservations({ root, observations, now = new Date() }) {
  const at = iso(now);
  const report = { paths: [], suspected: [], cleared: [], withheld: [], lifted: [], deferred: [], capped: [], expired: [], problems: [] };
  const { plugins } = loadSources(root);
  const listings = new Map(plugins.filter((p) => isObj(p.doc)).map((p) => [p.dir, p]));
  const state = readState(root);
  report.problems.push(...state.problems);
  const suspects = new Map(state.suspects.map((s) => [keyOf(s.id, s.version), s]));
  const docs = new Map();
  const docOf = (id) => {
    if (!docs.has(id)) {
      const held = readWithheld(root, id);
      if (held.error) report.problems.push(`${withheldPath(id)}: ${held.error}; nothing is changed for ${id}`);
      docs.set(id, held.error ? undefined : held.doc);
    }
    return docs.get(id);
  };

  const confirmed = new Map();
  const lifted = new Map();
  for (const o of observations) {
    const doc = docOf(o.id);
    if (doc === undefined) continue;
    const key = keyOf(o.id, o.version);
    if (withheldVersions(doc).has(o.version)) {
      if (o.verdict === "back") (lifted.get(o.id) ?? lifted.set(o.id, []).get(o.id)).push(o.version);
      continue;
    }
    if (o.verdict === "present" || o.verdict === "back") {
      if (suspects.delete(key)) report.cleared.push(key);
      continue;
    }
    if (o.verdict !== "gone") continue;
    const s = suspects.get(key);
    const age = s ? Date.parse(o.at) - Date.parse(s.first_gone_at) : 0;
    if (!s || !sameList(s.sha256, o.sha256) || age < 0 || age > SUSPECT_TTL_MS) {
      if (s && age > SUSPECT_TTL_MS) report.expired.push(key);
      suspects.set(key, { id: o.id, version: o.version, sha256: o.sha256, first_gone_at: o.at });
      report.suspected.push(key);
    } else if (age >= CONFIRM_AFTER_MS) {
      (confirmed.get(o.id) ?? confirmed.set(o.id, []).get(o.id)).push({ version: o.version, sha256: o.sha256, first_gone_at: s.first_gone_at });
    }
  }

  // A sighting no gone read has followed within SUSPECT_TTL_MS expires: only
  // unknown reads (or none) since, and two 404s that far apart are not two
  // consecutive reads. A gone read past it started the sighting again above.
  for (const [key, s] of [...suspects]) {
    if (now.getTime() - Date.parse(s.first_gone_at) > SUSPECT_TTL_MS) {
      suspects.delete(key);
      report.expired.push(key);
    }
  }

  // The version users would stay on, per listing: newest not yanked, not staging, not withheld, not confirmed now.
  const ordered = (id) => (listings.get(id)?.versions ?? []).map((v) => v.doc)
    .filter((d) => isObj(d) && d.yanked !== true && typeof d.version === "string");
  const staysOnOf = (id, without) => {
    const docsOf = ordered(id).filter((d) => d.staging !== true && !without.has(d.version))
      .sort((a, b) => -compareSemver(a.version, b.version));
    return docsOf[0]?.version ?? null;
  };
  // One episode per range: while the version users would fall back to is itself
  // seen gone and not yet confirmed, the listing waits for it, so the author is
  // told once about 0.2.27–0.2.29 rather than three times.
  for (const [id, list] of [...confirmed]) {
    const without = new Set([...withheldVersions(docOf(id)), ...list.map((v) => v.version)]);
    const next = staysOnOf(id, without);
    if (next && suspects.has(keyOf(id, next))) {
      confirmed.delete(id);
      report.deferred.push(`${id}: ${next} is seen gone too and not yet confirmed`);
    }
  }
  if (confirmed.size > MAX_NEW_EPISODES_PER_RUN) {
    // The ones seen gone first go now; the rest stay remembered and confirmed,
    // and the next runs take them, MAX_NEW_EPISODES_PER_RUN at a time.
    const oldest = (list) => Math.min(...list.map((v) => Date.parse(v.first_gone_at)));
    const order = [...confirmed].sort(([a, la], [b, lb]) => oldest(la) - oldest(lb) || (a < b ? -1 : 1));
    for (const [id] of order.slice(MAX_NEW_EPISODES_PER_RUN)) {
      confirmed.delete(id);
      report.capped.push(id);
    }
    report.capped.sort();
  }

  for (const [id, list] of [...confirmed].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const prior = docOf(id);
    const doc = prior ? structuredClone(prior) : {
      $comment: "Versions whose GitHub release and archive mirror copies are gone, withheld from the catalogue by " +
        "the moderation run (bot/lib/asset-gone.mjs). A version leaves this file when its archive is back as the same bytes.",
      schema: WITHHELD_SCHEMA, plugin_id: id, versions: [], episodes: [],
    };
    for (const v of list) {
      doc.versions.push({ version: v.version, sha256: v.sha256, first_gone_at: v.first_gone_at, withheld_at: at });
      suspects.delete(keyOf(id, v.version));
    }
    doc.versions.sort((a, b) => compareSemver(a.version, b.version));
    const versions = list.map((v) => v.version).sort(compareSemver);
    const staysOn = staysOnOf(id, withheldVersions(doc));
    const order = ordered(id).map((d) => d.version).sort(compareSemver);
    doc.episodes.push({ at, versions, stays_on: staysOn, notice: noticeText({ id, versions, staysOn, ordered: order }) });
    docs.set(id, doc);
    report.withheld.push({ id, versions, stays_on: staysOn });
  }

  for (const [id, versions] of [...lifted].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const doc = structuredClone(docOf(id));
    const back = new Set(versions);
    doc.versions = doc.versions.filter((v) => !back.has(v.version));
    doc.episodes = doc.episodes
      .map((e) => ({ ...e, versions: e.versions.filter((v) => !back.has(v)) }))
      .filter((e) => e.versions.length > 0);
    docs.set(id, doc.versions.length ? doc : null);
    report.lifted.push({ id, versions: [...back].sort(compareSemver) });
  }

  // A sighting of a version the tree no longer lists, or now withholds, is forgotten.
  for (const [key, s] of [...suspects]) {
    const listing = listings.get(s.id);
    const rec = listing?.versions.find((v) => v.doc?.version === s.version)?.doc;
    if (!listing || listing.doc.unlisted === true || !rec || rec.yanked === true || withheldVersions(docOf(s.id)).has(s.version)) {
      suspects.delete(key);
    }
  }

  for (const [id, doc] of [...docs].sort(([a], [b]) => (a < b ? -1 : 1))) {
    if (doc === undefined) continue;
    if (writeOrRemove(root, withheldPath(id), doc)) report.paths.push(withheldPath(id));
  }
  const rows = [...suspects.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : compareSemver(a.version, b.version)));
  if (writeOrRemove(root, STATE_FILE, rows.length ? { schema: STATE_SCHEMA, suspects: rows } : null)) report.paths.push(STATE_FILE);
  report.paths.sort();
  return report;
}

/** The observations handed to `commit` in its environment: a list, or nothing with a sentence. */
export function parseObservations(text) {
  if (text === undefined || text === null || String(text).trim() === "") return { list: [], problems: [] };
  try {
    const list = JSON.parse(String(text));
    return Array.isArray(list) ? { list, problems: [] } : { list: [], problems: ["the observations are not a JSON list"] };
  } catch (e) {
    return { list: [], problems: [`the observations are not JSON (${e.message})`] };
  }
}
