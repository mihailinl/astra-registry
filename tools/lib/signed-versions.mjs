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
// the check job (`bot/ingest.mjs`), by the publish job (`bot/publish-apply.mjs`),
// which asks again against the tree and the `signed` branch as they are when it
// applies — the check ran minutes earlier — and by the signer's catalogue gate
// (`tools/signer/plan.mjs`), which refuses to sign a catalogue that gives a
// version it ever signed other bytes: the one place a publish that raced a
// signer run in flight is still caught.
//
// **When the history cannot be read, nothing is replaceable.** No `signed`
// ref, a shallow walk, an unreadable catalogue: every version on `main` then
// counts as taken, which is the rule before this file. A missing branch never
// widens what an author may do.

import { execFileSync } from "node:child_process";
import fs from "node:fs";

import { cleanEnv } from "./git-env.mjs";
import { compareSemver, parseSemver } from "./semver.mjs";
import { artifactDigests, digestKey, servedRecordKey, signedDigests } from "./served-restore.mjs";

/** The signer's branch, in the order it is looked for: the CI checkout's remote ref first. */
export const SIGNED_REFS = Object.freeze(["refs/remotes/origin/signed", "refs/heads/signed"]);
/** The signed catalogue's path on that branch. */
export const SIGNED_INDEX_PATH = "registry/v1/index.json";

const key = (id, version) => `${id}@${version}`;
/** One release's digests as one comparable string (tools/lib/served-restore.mjs). */
export { digestKey };

/**
 * A history built from catalogue documents, newest or oldest first — order
 * does not matter, every one counts. Exported so a test builds a history from
 * the same parse the git reader uses, never from a second spelling of it.
 *
 * @param {object[]} docs signed catalogues (`{ signed: { plugins: [...] } }`)
 * @returns {{ok: true, versions: Map<string, Set<string>>, records: Map<string, Set<string>>, byId: Map<string, string[]>, catalogues: number}}
 *   `versions` each signed version's digest keys, in its version record's terms (`signedDigests`; the bot's
 *   re-cut rule, `versionStanding`); `records` its
 *   release records as TRUST-51 compares them (`servedRecordKey`: whole, but for `review`)
 */
export function signedHistoryFrom(docs) {
  const history = emptyHistory();
  for (const doc of docs) foldCatalogue(history, doc);
  return history;
}

function emptyHistory() {
  return { ok: true, versions: new Map(), records: new Map(), byId: new Map(), catalogues: 0 };
}

/**
 * Fold one signed catalogue into a history. **A shape this does not know
 * throws**: a release whose version or digests it cannot read would otherwise
 * be skipped, and a skipped version reads as never signed — replaceable. The
 * caller turns the throw into "unreadable", and that is the old strict rule.
 */
function foldCatalogue(history, doc) {
  const plugins = doc?.signed?.plugins;
  if (!Array.isArray(plugins)) throw new Error("a signed catalogue with no `signed.plugins` list");
  history.catalogues++;
  for (const p of plugins) {
    if (typeof p?.id !== "string" || p.id === "") throw new Error("a signed catalogue entry with no `id`");
    if (!Array.isArray(p.releases)) throw new Error(`${p.id}: a signed catalogue entry with no \`releases\` list`);
    for (const r of p.releases) {
      if (typeof r?.version !== "string" || !parseSemver(r.version)) {
        throw new Error(`${p.id}: a signed release whose version is ${JSON.stringify(r?.version)}`);
      }
      // Every artifact carries a sha256, except a staging release's, which
      // names bytes nobody pinned (schema/version-v1.json) and is listed with
      // its digests empty, as `artifactDigests` spells an absent one.
      const artifacts = r.artifacts;
      if (!artifacts || typeof artifacts !== "object" || Array.isArray(artifacts) ||
        Object.values(artifacts).some((a) => !(r.staging === true && a?.sha256 === undefined) &&
          (typeof a?.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(a.sha256)))) {
        throw new Error(`${p.id} ${r.version}: a signed release whose artifacts carry no readable sha256`);
      }
      const k = key(p.id, r.version);
      if (!history.versions.has(k)) {
        history.versions.set(k, new Set());
        history.records.set(k, new Set());
        if (!history.byId.has(p.id)) history.byId.set(p.id, []);
        history.byId.get(p.id).push(r.version);
      }
      history.versions.get(k).add(digestKey(signedDigests(r)));
      history.records.get(k).add(servedRecordKey(r));
    }
  }
}

/**
 * The ceilings of one read (S3 of the 2026-12-17 review: the first cut held
 * every catalogue's bytes at once and reached 609 MB of RSS on 198 of them, and
 * a V8 out-of-memory kills the publish job instead of failing closed).
 * Catalogues are read in chunks of at most `CHUNK_BYTES` and folded as they
 * arrive, so memory is one chunk plus the maps; a history past these numbers
 * is "unreadable", which is the strict rule, never a crash.
 */
export const LIMITS = Object.freeze({
  /** Distinct catalogue blobs: 198 on 2026-12-17, one per signed commit that changed the catalogue. */
  maxCatalogues: 20_000,
  /** One catalogue: SERVE-49's cap is 2 MiB (1 MiB before contract 6.55.0); anything near this is not a catalogue. */
  maxCatalogueBytes: 16 * 1024 * 1024,
  /** Every catalogue together, read once each. */
  maxTotalBytes: 8 * 1024 * 1024 * 1024,
  /** One `cat-file --batch` call's worth. */
  chunkBytes: 32 * 1024 * 1024,
});

const cache = new Map();

/**
 * Every (id, version) any commit on `signed` ever listed, with the digests it
 * listed, read out of git.
 *
 * One `git log` names each catalogue blob the branch ever carried, and
 * `git cat-file --batch` reads them in chunks of at most `LIMITS.chunkBytes`,
 * each folded into the maps as it arrives: 198 catalogues on 2026-12-17, each
 * read once whatever number of commits re-signed it unchanged. A history past
 * `LIMITS`, or one whose shape `foldCatalogue` does not know, is unreadable.
 *
 * @param {string} root a checkout holding the `signed` ref
 * @param {{refs?: string[], limits?: typeof LIMITS}} [opts]
 * @returns {{ok: true, ref: string, tip: string, versions: Map<string, Set<string>>, byId: Map<string, string[]>, catalogues: number}
 *   | {ok: false, why: string}}
 */
export function readSignedHistory(root, { refs = SIGNED_REFS, limits = LIMITS } = {}) {
  const git = (args, input) => execFileSync("git", ["-C", root, ...args], {
    ...(input === undefined ? { encoding: "utf8" } : { input }),
    maxBuffer: 2 * Math.max(limits.chunkBytes, limits.maxCatalogueBytes) + 1024 * 1024,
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
  const cacheKey = `${root}\0${tip}\0${JSON.stringify(limits)}`;
  const cached = cache.get(cacheKey);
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
    if (blobs.length > limits.maxCatalogues) {
      return { ok: false, why: `${ref} carried ${blobs.length} catalogues, past the ${limits.maxCatalogues} this reads` };
    }
    // Sizes first, from the object headers, so nothing past a ceiling is ever read.
    const sizes = git(["cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"], `${blobs.join("\n")}\n`)
      .toString("utf8").split("\n").filter(Boolean).map((line) => line.split(" "));
    let total = 0;
    for (const [name, type, size] of sizes) {
      if (type !== "blob") throw new Error(`${name} is a ${type}, not a catalogue`);
      if (Number(size) > limits.maxCatalogueBytes) {
        return { ok: false, why: `a catalogue on ${ref} is ${size} bytes, past the ${limits.maxCatalogueBytes} this reads` };
      }
      total += Number(size);
    }
    if (total > limits.maxTotalBytes) {
      return { ok: false, why: `${ref}'s catalogues are ${total} bytes together, past the ${limits.maxTotalBytes} this reads` };
    }
    const history = { ...emptyHistory(), ref, tip };
    for (let i = 0; i < sizes.length;) {
      const chunk = [];
      let bytes = 0;
      while (i < sizes.length && (chunk.length === 0 || bytes + Number(sizes[i][2]) <= limits.chunkBytes)) {
        bytes += Number(sizes[i][2]);
        chunk.push(sizes[i][0]);
        i++;
      }
      const out = git(["cat-file", "--batch"], `${chunk.join("\n")}\n`);
      let at = 0;
      for (const blob of chunk) {
        const nl = out.indexOf(0x0a, at);
        const header = out.subarray(at, nl).toString("utf8").split(" ");
        if (header[0] !== blob || header[1] !== "blob") throw new Error(`git cat-file answered ${header.join(" ")} for ${blob}`);
        const size = Number(header[2]);
        foldCatalogue(history, JSON.parse(out.subarray(nl + 1, nl + 1 + size).toString("utf8")));
        at = nl + 1 + size + 1;
      }
    }
    cache.set(cacheKey, history);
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
    if (highest && compareSemver(version, highest) <= 0) return answer("older", `${version} is not newer than ${highest}, which is already listed`);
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
