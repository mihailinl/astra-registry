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
// **Gone** is all of: every artifact URL of the release answers 404, GitHub's
// API answers 404 for the release's tag, and each artifact's sha256 answers 404
// on both catalogue hosts' mirror. A 5xx, a 403 or 429 (a rate limit), a
// timeout or anything else is `unknown`, which changes nothing. **A version is
// withheld only on two gone reads at least `CONFIRM_AFTER_MS` apart**, with no
// read in between that found it: the first gone read is remembered in
// `state/assets-gone.json`, a read that finds it forgets it.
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
// It acts on at most `MAX_NEW_EPISODES_PER_RUN` listings in one run. A run that
// confirms more acts on none of them, keeps their memory, and says so: many
// releases vanishing at once is GitHub misbehaving far more often than many
// authors deleting releases in the same half hour. It acts only when the run is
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
/** More listings than this confirmed gone in one run is an outage, not authors. */
export const MAX_NEW_EPISODES_PER_RUN = 3;
/** How many versions of one listing a run walks down while each is gone. */
export const MAX_WALK = 10;
export const READ_TIMEOUT_MS = 15_000;
/** The catalogue hosts whose mirror serves `registry/v1/archives/<sha256>` (SERVE-118). */
export const MIRROR_BASES = Object.freeze([
  "https://registry.minice.ai/registry/v1/archives/",
  "https://registry.knice.tech/registry/v1/archives/",
]);
export const GITHUB_API = "https://api.github.com/repos/";
export const VERDICTS = Object.freeze(["gone", "present", "unknown", "back"]);

const SHA256_RE = /^[0-9a-f]{64}$/;
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const iso = (d) => `${new Date(d).toISOString().slice(0, 19)}Z`;
const keyOf = (id, version) => `${id}@${version}`;
const sameList = (a, b) => Array.isArray(a) && Array.isArray(b) && a.join(",") === b.join(",");

// ── reading ─────────────────────────────────────────────────────────────────

/** One status, or null for no answer (a timeout, a refused connection). */
async function statusOf(fetchImpl, url, { method = "HEAD", redirect = "manual", timeoutMs = READ_TIMEOUT_MS, headers = {} } = {}) {
  try {
    const res = await fetchImpl(url, {
      method, redirect, signal: AbortSignal.timeout(timeoutMs),
      headers: { "user-agent": "astra-registry-bot", ...headers },
    });
    try { await res.body?.cancel?.(); } catch { /* nothing to free */ }
    return res.status;
  } catch {
    return null;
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

/** Fold reads: any present wins, then any unknown, and only all-gone is gone. */
const fold = (reads) => (reads.includes("present") ? "present" : reads.includes("unknown") ? "unknown" : "gone");

/**
 * Is this listed release gone? `gone` only when every read is a 404: each
 * artifact's download, the release by its tag on GitHub's API, and each
 * artifact's digest on every mirror. Reads stop at the first that settles it.
 */
export async function probeGone(doc, { fetchImpl = fetch, timeoutMs = READ_TIMEOUT_MS } = {}) {
  const r = artifactsOf(doc);
  if (!r) return "unknown";
  const downloads = [];
  for (const a of r.artifacts) downloads.push(readOf(await statusOf(fetchImpl, a.url, { timeoutMs })));
  if (fold(downloads) !== "gone") return fold(downloads);
  const release = readOf(await statusOf(fetchImpl, `${GITHUB_API}${r.repo}/releases/tags/${encodeURIComponent(r.tag)}`, {
    method: "GET", timeoutMs, headers: { accept: "application/vnd.github+json" },
  }));
  if (release !== "gone") return release;
  const mirrors = [];
  for (const a of r.artifacts) {
    for (const base of MIRROR_BASES) {
      const read = readOf(await statusOf(fetchImpl, `${base}${a.sha256}`, { timeoutMs }));
      if (read === "present") return "present";
      mirrors.push(read);
    }
  }
  return fold(mirrors);
}

/** The sha256 of a body read to at most `limit` bytes, or null past it or on a failed read. */
async function hashBody(fetchImpl, url, { limit, timeoutMs }) {
  let res;
  try {
    res = await fetchImpl(url, { method: "GET", redirect: "follow", signal: AbortSignal.timeout(timeoutMs * 8), headers: { "user-agent": "astra-registry-bot" } });
  } catch {
    return { status: null };
  }
  if (res.status < 200 || res.status >= 300) {
    try { await res.body?.cancel?.(); } catch { /* nothing to free */ }
    return { status: res.status };
  }
  const length = Number(res.headers?.get?.("content-length"));
  if (Number.isFinite(length) && length > limit) {
    try { await res.body?.cancel?.(); } catch { /* nothing to free */ }
    return { status: res.status, sha256: null };
  }
  try {
    const hash = crypto.createHash("sha256");
    let seen = 0;
    for await (const chunk of res.body) {
      seen += chunk.length;
      if (seen > limit) return { status: res.status, sha256: null };
      hash.update(chunk);
    }
    return { status: res.status, sha256: hash.digest("hex") };
  } catch {
    return { status: null };
  }
}

/**
 * Is a withheld release back as the same bytes? `back` when every artifact is
 * on a mirror under its digest, or downloads from GitHub and hashes to it.
 * Different bytes under the old name are not the release that was withheld,
 * and read `gone`: Astra refuses them anyway (it pins the digest).
 */
export async function probeBack(doc, { fetchImpl = fetch, timeoutMs = READ_TIMEOUT_MS, maxBytes = 256 * 1024 * 1024 } = {}) {
  const r = artifactsOf(doc);
  if (!r) return "unknown";
  const per = [];
  for (const a of r.artifacts) {
    let mirrored = "gone";
    for (const base of MIRROR_BASES) {
      const s = await statusOf(fetchImpl, `${base}${a.sha256}`, { timeoutMs });
      if (s === 200) { mirrored = "back"; break; }
      if (readOf(s) === "unknown") mirrored = "unknown";
    }
    if (mirrored === "back") { per.push("back"); continue; }
    const head = readOf(await statusOf(fetchImpl, a.url, { timeoutMs }));
    if (head !== "present") { per.push(head === "gone" && mirrored === "gone" ? "gone" : "unknown"); continue; }
    const body = await hashBody(fetchImpl, a.url, { limit: a.size ?? maxBytes, timeoutMs });
    if (body.status === null) per.push("unknown");
    else if (body.sha256 === a.sha256) per.push("back");
    else if (body.sha256 === undefined) per.push(readOf(body.status) === "gone" ? "gone" : "unknown");
    else per.push("gone");
  }
  if (per.every((v) => v === "back")) return "back";
  return per.includes("unknown") ? "unknown" : "gone";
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
 */
export async function runProbe({ root, fetchImpl = fetch, clock = () => new Date(), timeoutMs = READ_TIMEOUT_MS, concurrency = 8 } = {}) {
  const { plan, problems } = probePlan(root);
  const out = [];
  const seen = (id, doc, verdict) => out.push({ id, version: doc.version, sha256: versionDigests(doc), verdict, at: iso(clock()) });
  const queue = [...plan];
  const worker = async () => {
    for (let item = queue.shift(); item; item = queue.shift()) {
      for (const doc of item.walk) {
        const verdict = await probeGone(doc, { fetchImpl, timeoutMs });
        seen(item.id, doc, verdict);
        if (verdict !== "gone") break;
      }
      for (const doc of item.back) seen(item.id, doc, await probeBack(doc, { fetchImpl, timeoutMs }));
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
  const report = { paths: [], suspected: [], cleared: [], withheld: [], lifted: [], deferred: [], problems: [] };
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
    if (!s || !sameList(s.sha256, o.sha256) || Date.parse(o.at) < Date.parse(s.first_gone_at)) {
      suspects.set(key, { id: o.id, version: o.version, sha256: o.sha256, first_gone_at: o.at });
      report.suspected.push(key);
    } else if (Date.parse(o.at) - Date.parse(s.first_gone_at) >= CONFIRM_AFTER_MS) {
      (confirmed.get(o.id) ?? confirmed.set(o.id, []).get(o.id)).push({ version: o.version, sha256: o.sha256, first_gone_at: s.first_gone_at });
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
    report.deferred.push(`${confirmed.size} listings confirmed gone in one run is more than ${MAX_NEW_EPISODES_PER_RUN}; ` +
      `none is withheld, and each stays remembered: ${[...confirmed.keys()].sort().join(", ")}`);
    confirmed.clear();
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
