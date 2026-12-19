// `plugins/<id>/withheld.json`: the versions of a listing the catalogue
// withholds because their release is gone.
//
// ── what failed, and why this record exists ────────────────────────────────
//
// On 2026-12-17 the signed catalogue (serial 197) listed dwertyfa-prime-ai
// 0.2.29, and its author had deleted the GitHub releases v0.2.27 to v0.2.29
// while signing was stalled for 26 hours. The archive mirror fetches only
// after signing, so it never got a copy. GitHub and both catalogue hosts'
// mirrors answered 404 for the archive, every Astra that updated got a failed
// install, and the plugins service's mirror alarm fired for ever. Nothing in
// the registry could take a version out of the catalogue except a yank, and a
// yank is never undone (contract B.3), so a release the author re-uploads
// could never come back.
//
// This record is the reversible half. `bot/lib/asset-gone.mjs` writes it from
// the moderation run, once a version's release has been seen gone on two reads
// at least half an hour apart, and removes a version from it when the same
// bytes are reachable again. `tools/build-index.mjs` leaves every version it
// names out of the catalogue, so the newest version still installable becomes
// the latest; a listing with no other installable version leaves the catalogue
// exactly as a listing whose every version is yanked does.
//
// ── why under `plugins/`, and why a file of its own ────────────────────────
//
// The catalogue's serial counts the commits that touch `plugins/`
// (`CATALOGUE_PATHSPEC`), and the signer refuses a catalogue whose content
// changed at an unchanged serial (TRUST-28). A record anywhere else would
// change the catalogue without moving its serial, and the signer would carry
// the old one and page. It is NOT a member of the version record: the plugins
// service judges every version record against a pinned copy of
// `schema/version-v1.json`, and a new member there quarantines the listing
// until it re-pins (contract 6.47.1). The service reads the records under
// `plugins/<id>/` by their literal paths and leaves the other files there
// (`icon.svg`, `README.md`) unread, so a file of its own changes nothing it
// reads.
//
// This module is the record's shape and its one reading. It does no network
// and writes nothing: it is loaded by the catalogue generator, which the
// signer's key-holding job runs, and the probe that decides what goes in the
// record stays out of that job (`bot/lib/asset-gone.mjs`).

import fs from "node:fs";
import path from "node:path";

import { compareSemver, parseSemver } from "./semver.mjs";
import { isTime } from "./time.mjs";

export const WITHHELD_BASENAME = "withheld.json";
export const WITHHELD_SCHEMA = "astra.registry.withheld/1";

/** The record's path, repository-relative and `/`-separated. */
export const withheldPath = (dir) => `plugins/${dir}/${WITHHELD_BASENAME}`;

const SHA256_RE = /^[0-9a-f]{64}$/;
const TOP = ["$comment", "schema", "plugin_id", "versions", "episodes"];
const VERSION_MEMBERS = ["version", "sha256", "first_gone_at", "withheld_at"];
const EPISODE_MEMBERS = ["at", "versions", "stays_on", "notice"];
const NOTICE_LANGS = ["en", "ru"];
/** A notice is a few plain sentences; this bounds a record nobody reads at length. */
export const MAX_NOTICE_CHARS = 600;

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const extra = (obj, allowed) => Object.keys(obj).filter((k) => !allowed.includes(k));

/** The sorted, distinct sha256 digests a version record pins, or null when one is missing. */
export function versionDigests(doc) {
  const arts = isObj(doc?.artifacts) ? Object.values(doc.artifacts) : [];
  if (!arts.length) return null;
  const out = new Set();
  for (const a of arts) {
    if (!SHA256_RE.test(String(a?.sha256 ?? ""))) return null;
    out.add(a.sha256);
  }
  return [...out].sort();
}

/**
 * What is wrong with a withheld record for listing directory `dir`, as
 * sentences. Empty means well formed. The cross-check against the version
 * records is `withheldTreeProblems`'s, because it needs the tree.
 */
export function withheldProblems(doc, dir) {
  const p = [];
  if (!isObj(doc)) return ["is not a JSON object"];
  for (const k of extra(doc, TOP)) p.push(`has a member \`${k}\` this record does not carry`);
  if (doc.schema !== WITHHELD_SCHEMA) p.push(`\`schema\` is not ${JSON.stringify(WITHHELD_SCHEMA)}`);
  if (doc.plugin_id !== dir) p.push(`\`plugin_id\` is not the directory's own id ${JSON.stringify(dir)}`);
  if (doc.$comment !== undefined && typeof doc.$comment !== "string") p.push("`$comment` is not a string");
  const names = [];
  if (!Array.isArray(doc.versions) || doc.versions.length === 0) {
    p.push("`versions` is not a non-empty array: a record that withholds nothing is deleted, not kept");
  } else {
    for (const [i, v] of doc.versions.entries()) {
      const at = `versions[${i}]`;
      if (!isObj(v)) { p.push(`${at} is not an object`); continue; }
      for (const k of extra(v, VERSION_MEMBERS)) p.push(`${at} has a member \`${k}\` this record does not carry`);
      if (typeof v.version !== "string" || !parseSemver(v.version)) p.push(`${at}.version is not a version`);
      else names.push(v.version);
      if (!Array.isArray(v.sha256) || v.sha256.length === 0 || v.sha256.some((s) => !SHA256_RE.test(String(s))) ||
          v.sha256.some((s, j) => j > 0 && !(v.sha256[j - 1] < s))) {
        p.push(`${at}.sha256 is not a sorted, distinct, non-empty list of lowercase sha256 digests`);
      }
      if (!isTime(v.first_gone_at)) p.push(`${at}.first_gone_at is not a §0.7 time`);
      if (!isTime(v.withheld_at)) p.push(`${at}.withheld_at is not a §0.7 time`);
    }
    if (names.some((n, j) => j > 0 && compareSemver(names[j - 1], n) >= 0)) {
      p.push("`versions` is not in ascending version order with each version once");
    }
  }
  if (!Array.isArray(doc.episodes) || doc.episodes.length === 0) {
    p.push("`episodes` is not a non-empty array: every withheld version came in with the episode that noticed it");
  } else {
    const covered = new Set();
    for (const [i, e] of doc.episodes.entries()) {
      const at = `episodes[${i}]`;
      if (!isObj(e)) { p.push(`${at} is not an object`); continue; }
      for (const k of extra(e, EPISODE_MEMBERS)) p.push(`${at} has a member \`${k}\` this record does not carry`);
      if (!isTime(e.at)) p.push(`${at}.at is not a §0.7 time`);
      if (!Array.isArray(e.versions) || e.versions.length === 0 || e.versions.some((v) => !names.includes(v))) {
        p.push(`${at}.versions is not a non-empty list of versions this record withholds`);
      } else {
        for (const v of e.versions) covered.add(v);
      }
      if (e.stays_on !== null && (typeof e.stays_on !== "string" || !parseSemver(e.stays_on))) {
        p.push(`${at}.stays_on is neither a version nor null`);
      }
      if (!isObj(e.notice) || extra(e.notice, NOTICE_LANGS).length ||
          NOTICE_LANGS.some((l) => typeof e.notice[l] !== "string" || e.notice[l].length === 0 || e.notice[l].length > MAX_NOTICE_CHARS)) {
        p.push(`${at}.notice is not exactly ${NOTICE_LANGS.join(" and ")}, each a text of 1 to ${MAX_NOTICE_CHARS} characters`);
      }
    }
    for (const n of names) if (!covered.has(n)) p.push(`version ${n} is withheld by no episode`);
  }
  return p;
}

/**
 * The record of listing directory `dir` under `root`: `{doc: null}` when there
 * is none, `{doc}` when it reads and is well formed, `{error}` otherwise.
 */
export function readWithheld(root, dir) {
  const file = path.join(root, "plugins", dir, WITHHELD_BASENAME);
  if (!fs.existsSync(file)) return { doc: null };
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    return { error: `not valid JSON — ${e.message}` };
  }
  const problems = withheldProblems(doc, dir);
  return problems.length ? { error: problems.join("; ") } : { doc };
}

/**
 * The cross-check against the tree: every withheld version has a version
 * record, and the record pins exactly the digests the withheld entry names.
 * A version whose record changed digests is not the release that was seen
 * gone, and withholding it would hide bytes nobody looked at.
 *
 * @param {object} doc a well-formed record
 * @param {{versions: {doc: object}[]}} plugin `loadSources`'s listing
 */
export function withheldTreeProblems(doc, plugin) {
  const p = [];
  const byVersion = new Map(plugin.versions.map((v) => [v.doc?.version, v.doc]));
  for (const w of doc.versions) {
    const rec = byVersion.get(w.version);
    if (!rec) { p.push(`version ${w.version} has no version record`); continue; }
    const pins = versionDigests(rec);
    if (!pins || pins.join(",") !== w.sha256.join(",")) {
      p.push(`version ${w.version}'s record pins other digests than the withheld entry names`);
    }
  }
  return p;
}

/** The set of versions a well-formed record withholds. */
export const withheldVersions = (doc) => new Set((doc?.versions ?? []).map((v) => v.version));
