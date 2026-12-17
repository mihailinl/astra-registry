// Which versions are TAKEN: the ones Astra users could ever see.
//
// Owner, 2026-12-17: a version is reserved only once it has appeared in a
// SIGNED index — any commit on the `signed` branch whose catalogue lists that
// (plugin id, version). Until then the author may re-cut it, and the newest
// accepted submission replaces the never-signed one on `main`.
//
// Why: on 12-16/17 the signer stalled for 26 hours. Versions accepted into
// `main` in that window were never signed and never served, and the old rule —
// "a version on `main` is never rewritten" — refused every re-cut of them
// `E_VERSION_NOT_NEW`. dwertyfa-prime-ai (SpherePrime/PrimeAi) deleted and
// recreated v0.2.27–v0.2.29 and had to bump the version for releases no user
// had ever seen.
//
// What stays: a version that was ever in a signed index keeps its digests for
// ever. A different digest for it is refused, and the same bytes are the
// publication that already happened (BOT-74), never an error.
//
// One reader (`readSignedHistory`) and one judge (`versionStanding`), used by
// the check job (`bot/ingest.mjs`) and by the publish job
// (`bot/publish-apply.mjs`), which asks again against the tree and the
// `signed` branch as they are when it applies — the check ran minutes earlier.
//
// **When the history cannot be read, nothing is replaceable.** No `signed`
// ref, a shallow walk, an unreadable catalogue: every version on `main` then
// counts as taken, which is the rule before this file. A missing branch never
// widens what an author may do.

import { execFileSync } from "node:child_process";
import fs from "node:fs";

import { cleanEnv } from "../../tools/lib/git-env.mjs";
import { compareSemver, parseSemver } from "../../tools/lib/semver.mjs";
import { artifactDigests } from "./policy/release.mjs";

/** The signer's branch, in the order it is looked for: the CI checkout's remote ref first. */
export const SIGNED_REFS = Object.freeze(["refs/remotes/origin/signed", "refs/heads/signed"]);
/** The signed catalogue's path on that branch. */
export const SIGNED_INDEX_PATH = "registry/v1/index.json";

const key = (id, version) => `${id}@${version}`;
/** One release's digests as one comparable string: `artifactDigests`' sorted `<platform>:<sha256>` list. */
export const digestKey = (digests) => JSON.stringify([...(digests ?? [])].sort());

/**
 * A history built from catalogue documents, newest or oldest first — order
 * does not matter, every one counts. Exported so a test builds a history from
 * the same parse the git reader uses, never from a second spelling of it.
 *
 * @param {object[]} docs signed catalogues (`{ signed: { plugins: [...] } }`)
 * @returns {{ok: true, versions: Map<string, Set<string>>, byId: Map<string, string[]>, catalogues: number}}
 */
export function signedHistoryFrom(docs) {
  const versions = new Map();
  const byId = new Map();
  let catalogues = 0;
  for (const doc of docs) {
    const plugins = doc?.signed?.plugins;
    if (!Array.isArray(plugins)) throw new Error("a signed catalogue with no `signed.plugins` list");
    catalogues++;
    for (const p of plugins) {
      if (typeof p?.id !== "string") continue;
      for (const r of Array.isArray(p.releases) ? p.releases : []) {
        if (typeof r?.version !== "string" || !parseSemver(r.version)) continue;
        const k = key(p.id, r.version);
        if (!versions.has(k)) {
          versions.set(k, new Set());
          if (!byId.has(p.id)) byId.set(p.id, []);
          byId.get(p.id).push(r.version);
        }
        versions.get(k).add(digestKey(artifactDigests(r)));
      }
    }
  }
  return { ok: true, versions, byId, catalogues };
}

const cache = new Map();

/**
 * Every (id, version) any commit on `signed` ever listed, with the digests it
 * listed, read out of git.
 *
 * One `git log` names each catalogue blob the branch ever carried, and one
 * `git cat-file --batch` reads them: 198 catalogues on 2026-12-17, each read
 * once whatever number of commits re-signed it unchanged.
 *
 * @param {string} root a checkout holding the `signed` ref
 * @param {{refs?: string[]}} [opts]
 * @returns {{ok: true, ref: string, tip: string, versions: Map<string, Set<string>>, byId: Map<string, string[]>, catalogues: number}
 *   | {ok: false, why: string}}
 */
export function readSignedHistory(root, { refs = SIGNED_REFS } = {}) {
  const git = (args, input) => execFileSync("git", ["-C", root, ...args], {
    ...(input === undefined ? { encoding: "utf8" } : { input }),
    maxBuffer: 1024 * 1024 * 1024,
    stdio: ["pipe", "pipe", "ignore"],
    env: cleanEnv(),
  });
  let ref = null;
  let tip = null;
  for (const r of refs) {
    try {
      tip = git(["rev-parse", "--verify", "--quiet", `${r}^{commit}`]).trim();
      ref = r;
      break;
    } catch {
      /* not this one */
    }
  }
  if (!ref) return { ok: false, why: `no \`signed\` branch in this checkout (looked for ${refs.join(", ")})` };
  const cached = cache.get(`${root}\0${tip}`);
  if (cached) return cached;

  try {
    // A shallow walk reads a partial history as whole: a version signed once,
    // long ago, would read as never signed and become replaceable.
    const shallowFile = git(["rev-parse", "--git-path", "shallow"]).trim();
    const shallowPath = shallowFile.startsWith("/") ? shallowFile : `${root}/${shallowFile}`;
    if (fs.existsSync(shallowPath)) {
      const shallow = new Set(fs.readFileSync(shallowPath, "utf8").split("\n").filter(Boolean));
      const walked = git(["rev-list", tip]).split("\n").filter(Boolean);
      if (walked.some((c) => shallow.has(c))) {
        return { ok: false, why: `${ref} is a shallow history here, so a version signed before its cut would read as never signed` };
      }
    }
    const raw = git(["log", "--format=", "--raw", "--no-abbrev", "--no-renames", "--full-history", tip, "--", SIGNED_INDEX_PATH]);
    const blobs = [...new Set(raw.split("\n")
      .map((line) => /^:\d+ \d+ [0-9a-f]+ ([0-9a-f]+) [AMT]\t/.exec(line)?.[1])
      .filter((b) => b && !/^0+$/.test(b)))];
    if (blobs.length === 0) return { ok: false, why: `${ref} never carried ${SIGNED_INDEX_PATH}` };
    const out = git(["cat-file", "--batch"], `${blobs.join("\n")}\n`);
    const docs = [];
    let at = 0;
    for (const blob of blobs) {
      const nl = out.indexOf(0x0a, at);
      const header = out.subarray(at, nl).toString("utf8").split(" ");
      if (header[0] !== blob || header[1] !== "blob") throw new Error(`git cat-file answered ${header.join(" ")} for ${blob}`);
      const size = Number(header[2]);
      docs.push(JSON.parse(out.subarray(nl + 1, nl + 1 + size).toString("utf8")));
      at = nl + 1 + size + 1;
    }
    const history = { ...signedHistoryFrom(docs), ref, tip };
    cache.set(`${root}\0${tip}`, history);
    return history;
  } catch (e) {
    return { ok: false, why: `${ref}'s catalogues could not be read: ${String(e?.message ?? e).split("\n")[0]}` };
  }
}

/** The highest of a list of semver strings, or null. */
function highestOf(versions) {
  const valid = (versions ?? []).filter((v) => parseSemver(v));
  return valid.length ? [...valid].sort(compareSemver).at(-1) : null;
}

/**
 * Where a submitted (id, version) stands against `main` and the signed history.
 *
 *   new      not on `main`, never signed, and newer than every version `main` lists
 *   same     these exact digests are what `main` already lists for it (BOT-74's no-op)
 *   replace  on `main` and NEVER signed: the submission replaces that record
 *   taken    signed with other digests, signed and gone from `main`, or on `main`
 *            in a state a re-cut must not erase (staging, yanked, reviewed) —
 *            and, when the history cannot be read, every version on `main`
 *   older    not newer than the highest SIGNED version, or — for a version
 *            `main` does not list — than the highest version `main` lists
 *
 * A never-signed version on `main` may be re-cut even below a newer
 * never-signed one (dwertyfa re-cut 0.2.27, 0.2.28 and 0.2.29 in that order),
 * but a version `main` does not list must still be newer than everything on
 * `main`, signed or not: the card (`plugin.json`) follows the newest version,
 * and INV-12 keeps it from walking backwards.
 *
 * @param {{id: string, version: string, digests: string[],
 *   listed: {doc: object}[], signed: object|null}} o
 *   `listed` is the listing's version records on `main` (`loadSources`' shape);
 *   `signed` is `readSignedHistory`'s answer, or null when nobody asked.
 * @returns {{verdict: "new"|"same"|"replace"|"taken"|"older", message: string, onMain: object|null}}
 */
export function versionStanding({ id, version, digests, listed = [], signed = null }) {
  const onMain = listed.map((v) => v?.doc).find((d) => d?.version === version) ?? null;
  const mineKey = digestKey(digests);
  const sameAsMain = onMain !== null && digests.length > 0 && digestKey(artifactDigests(onMain)) === mineKey;
  const mainVersions = listed.map((v) => v?.doc?.version);
  const answer = (verdict, message) => ({ verdict, message, onMain });

  if (!signed?.ok) {
    // The rule before 2026-12-17, word for word in effect.
    const why = signed?.why ? ` (the signed history could not be read: ${signed.why})` : "";
    if (onMain) {
      return sameAsMain
        ? answer("same", `${id} ${version} is already listed with these exact bytes`)
        : answer("taken", `${id} ${version} is already listed. Bump the version rather than republishing one${why}.`);
    }
    const highest = highestOf(mainVersions);
    if (highest && compareSemver(version, highest) <= 0) return answer("older", `${version} is not newer than the listed ${highest}`);
    return answer("new", `${id} ${version} is new`);
  }

  const everSigned = signed.versions.get(key(id, version)) ?? null;
  if (everSigned) {
    if (sameAsMain && everSigned.has(mineKey)) return answer("same", `${id} ${version} is published already with these exact bytes`);
    if (!onMain) {
      return answer("taken", `${id} ${version} was published and is no longer listed; a published version is never brought back by a new release`);
    }
    return answer("taken",
      `${id} ${version} is published with other bytes. A published version can never change; bump the version.`);
  }
  const highestSigned = highestOf(signed.byId.get(id));
  if (highestSigned && compareSemver(version, highestSigned) <= 0) {
    return answer("older", `${version} is not newer than ${highestSigned}, which Astra users already have`);
  }
  if (onMain) {
    if (sameAsMain) return answer("same", `${id} ${version} is already accepted with these exact bytes`);
    if (onMain.staging === true) return answer("taken", `${id} ${version} is a staging entry on main; a staging entry is never replaced by a release`);
    if (onMain.yanked === true) return answer("taken", `${id} ${version} was yanked; a yanked version is never re-cut`);
    if (onMain.review === "reviewed") return answer("taken", `${id} ${version} was reviewed by a moderator; a reviewed version is never re-cut`);
    return answer("replace",
      `${id} ${version} was accepted but never published to Astra users, so this release replaces it`);
  }
  const highest = highestOf(mainVersions);
  if (highest && compareSemver(version, highest) <= 0) {
    return answer("older",
      `${version} is not newer than ${highest}, which is accepted and waiting to be published; re-cut ${highest} itself, or release a newer version`);
  }
  return answer("new", `${id} ${version} is new`);
}
