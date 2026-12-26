#!/usr/bin/env node
// Generates registry/v1/index.json from plugins/**. Nothing else writes it.
//
//   node tools/build-index.mjs            regenerate in place
//   node tools/build-index.mjs --check    fail if the committed file is not
//                                         exactly what this script produces
//   node tools/build-index.mjs --stdout   print, write nothing
//   node tools/build-index.mjs --serial N override the serial
//   node tools/build-index.mjs --registry-dir DIR  generate another tree's index
//
// TWO PROPERTIES THIS FILE EXISTS TO PROTECT
//
// 1. Determinism. Same sources + same serial -> same bytes. No clock read, no
//    map iteration order, no locale collation: keys are sorted by UTF-16 code
//    unit (tools/lib/canonical.mjs), plugins by id, releases by semver. That is
//    what makes `--check` meaningful and what will let a third party in Phase 3
//    reproduce the signed index from the git tree and diff it against ours.
//
// 2. The flat fields are a projection, not a second source. `version`,
//    `platform_downloads` and `download_url` exist because the daemon shipping
//    today reads exactly those (Astra astra-daemon/src/plugins/registry_client.rs);
//    `releases[]` is the real record. They are computed here, in one pass, from
//    the same release object, so they cannot drift the way two hand-kept fields
//    always eventually do.
//
// THE SERIAL. Commit count of `main`, path-limited to plugins/. Never
// read-and-increment a counter file: two PRs merging within the same minute
// both read N and both write N+1, and the second one silently un-bumps the
// first. A commit count cannot do that — it is a property of the history, not
// of a file, so concurrent merges get distinct values by construction. It is
// path-limited so that a commit touching only docs or this generator does not
// move the catalogue's version number, and so a future bot that regenerates and
// commits the index cannot trigger itself in a loop.
//
// ── 3.2: THE ENVELOPE, AND WHY THE GENERATOR STILL READS NO CLOCK ───────────
//
// The catalogue is now `{ "signed": { … }, "signatures": [ … ] }` and the
// signature covers `SHA-256("astra.registry.index/1" ‖ 0x00 ‖ JCS(signed))`.
// This file produces the `signed` member and an EMPTY `signatures` array;
// `bot/sign-index.mjs` stamps the freshness window and signs. The split is not
// tidiness:
//
//   * `issued_at`/`expires_at` are properties of the PUBLICATION, not of the
//     content. If the generator stamped them, a catalogue nobody has changed in
//     31 days would expire itself and every user would see a stale banner over a
//     perfectly current catalogue — which is the freeze attack's symptom
//     produced by nothing but the passage of time.
//   * A generator that reads a clock is a generator whose output cannot be
//     reproduced, and `--check`, the determinism diff in CI, and any third
//     party rebuilding the index from the git tree all depend on it being
//     reproducible.
//
// So: content here, freshness at signing time, and `--check` compares the
// content projection so a signed file and a fresh generation can still be held
// to being the same catalogue.

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { cleanEnv } from "./lib/git-env.mjs";

import { catalogueStringify, ijsonProblems, stableStringify } from "./lib/canonical.mjs";
import { compareSemver } from "./lib/semver.mjs";
import { loadIdentities, loadPublishers, loadRecords, loadSources, REPO_ROOT } from "./lib/sources.mjs";
import { baselineFor, isVoidingRecord } from "../bot/lib/identity.mjs";
import { canonicalGithubId, firstPartyClaimProblems, isFirstPartyRecord, loadFirstParty } from "./lib/first-party.mjs";
import { INDEX_SCHEMA } from "../bot/lib/sign.mjs";
import { ICON_FORMATS, MAX_README_BYTES, iconDataUri } from "../bot/lib/assets.mjs";
import { FLOOR_READS_README_FILE, applyReadmeRule } from "./lib/index-budget.mjs";
import { iconAsset, readmeAsset } from "./lib/catalogue-assets.mjs";
import { flatDownloads } from "./lib/signed-shape.mjs";
import { offeredArtifacts } from "./lib/platform.mjs";
import { readWithheld, withheldPath, withheldVersions } from "./lib/withheld.mjs";

const BANNER =
  "GENERATED FILE — DO NOT EDIT. Source of truth: plugins/<id>/plugin.json and " +
  "plugins/<id>/versions/<semver>.json. Regenerate with `node tools/build-index.mjs`. " +
  "CI (.github/workflows/build-index.yml) fails when this file differs by one byte from " +
  "what the generator produces, so a hand edit is not a shortcut, it is a red build. " +
  "Only the `signed` member is covered by the signatures below; nothing outside it is " +
  "authenticated and nothing may be read out of it.";

// `flatDownloads`, the flat compatibility projection, lives in
// tools/lib/signed-shape.mjs since registry #552: root's TRUST-51 re-check
// derives an entry's newest-release members with it too, so the generator,
// the restore and root spell it once. A `noarch` artifact goes under
// NOARCH_FLAT_KEYS there, which a suite holds equal to FLAT_PROJECTION_KEYS
// (tools/lib/platform.mjs): the hosts a flat-field daemon runs on, not every
// supported key, so adding a host does not move the catalogue at an unchanged
// serial (TRUST-28). `tools/selftest/validation.mjs` asks the built index which
// keys it wrote.
export { flatDownloads };

/**
 * The pathspec the catalogue's serial is counted over — `git rev-list --count
 * <commit> -- CATALOGUE_PATHSPEC` — and so the commits that can change the
 * catalogue: the pending-commit test in `resolveSerial` below, the signer's
 * `serialsAt` in `tools/signer/plan.mjs`, and the plugins half of detector A7
 * in `bot/detectors.mjs` all ask it.
 *
 * Gap 71. Until 2026-09-22 each of those typed `"plugins"` for itself, as did
 * `serialFor` in `tools/regenerate-signed.mjs` and the "Compute the serial"
 * step of `.github/workflows/build-index.yml`. Nothing compared them, and
 * widening one moves one serial or one clock and leaves the rest — the shape
 * gap 64 closed for the withdrawal list. The last two cannot import this: the
 * carrier's command loads no module of the working tree (it runs a PINNED
 * generator, and this file is that generator), and a workflow step is shell.
 * `tools/selftest/couplings.mjs` asks all six what they counted on one fixture
 * history, so any of them that counts something else goes red by name.
 *
 * The whole directory, deliberately: a listing's README and icon reach the
 * catalogue (`bot/detectors.mjs` says why A7 reads it this way too).
 */
export const CATALOGUE_PATHSPEC = "plugins";

export function resolveSerial({ explicit, root = REPO_ROOT } = {}) {
  if (explicit !== undefined && explicit !== null) return explicit;
  if (process.env.ASTRA_REGISTRY_SERIAL) {
    const n = Number(process.env.ASTRA_REGISTRY_SERIAL);
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new Error(`ASTRA_REGISTRY_SERIAL=${process.env.ASTRA_REGISTRY_SERIAL} is not a non-negative integer`);
    }
    return n;
  }
  try {
    const out = execFileSync("git", ["rev-list", "--count", "HEAD", "--", CATALOGUE_PATHSPEC], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      env: cleanEnv(),
    });
    const committed = Number(out.trim());

    // **Plus the commit that is about to be made.**
    //
    // The count answers "how many commits have touched plugins/", and at the
    // moment `ingest.yml` regenerates the index its own catalogue change is
    // STAGED, not committed — so the honest count for the document being
    // written is one higher than the count of history behind it.
    //
    // Without this, every publish shipped a catalogue carrying the PREVIOUS
    // catalogue's serial, and the follow-up `build-index.yml` run — which
    // counts after the push, so it gets the right number — committed a second
    // time to correct it. Measured on four consecutive publishes: `bb126bd`
    // serial 30 with count 31, corrected by `e4b7c53` to 31; `12b22bb` serial
    // 31 with count 32, corrected by `635d973` to 32.
    //
    // Two different catalogues therefore carried one serial, briefly and while
    // deployed. Nothing reads the serial today — the daemon does not compare
    // it and this repository only asserts `>= 1` — so nothing was exploitable.
    // That is precisely why it was worth fixing: a monotonic counter inside a
    // signed document is the shape of an anti-rollback guarantee, and the first
    // reader to rely on it would have inherited a hole nobody put there on
    // purpose.
    //
    // A dirty `plugins/` means exactly one pending commit, because every writer
    // here commits what it staged. A clean tree adds nothing, so `--check` on a
    // pull request is unchanged.
    const dirty = execFileSync("git", ["status", "--porcelain", "--", CATALOGUE_PATHSPEC], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      env: cleanEnv(),
    });
    return dirty.trim() ? committed + 1 : committed;
  } catch {
    // No git history (a fresh checkout of the files, or the repo before its
    // first commit). 0 is the honest answer and it is deterministic.
    return 0;
  }
}

/**
 * Latest-first, yanked releases removed, and the versions `withheld` names
 * (`plugins/<id>/withheld.json`: a release seen gone from GitHub and from the
 * archive mirror; `tools/lib/withheld.mjs`).
 */
function listedReleases(plugin, withheld = new Set()) {
  return plugin.versions
    .map((v) => v.doc)
    .filter((d) => d && d.yanked !== true && !withheld.has(d.version))
    .sort((a, b) => -compareSemver(a.version, b.version));
}

function releaseRecord(doc) {
  const artifacts = {};
  // `systems` itself is not copied: which keys are present says it, in the one
  // way every client already reads ("no artifact for this host"). A record
  // without the member gives its own artifacts back, so no older record moves
  // a byte of `signed.plugins` (TRUST-28).
  for (const [key, art] of Object.entries(offeredArtifacts(doc))) {
    artifacts[key] = {
      url: art.url,
      filename: art.filename,
      ...(art.sha256 !== undefined ? { sha256: art.sha256 } : {}),
      ...(art.size !== undefined ? { size: art.size } : {}),
    };
  }
  return {
    version: doc.version,
    published_at: doc.published_at,
    ...(doc.protocol !== undefined ? { protocol: doc.protocol } : {}),
    ...(doc.min_astra_version !== undefined ? { min_astra_version: doc.min_astra_version } : {}),
    ...(doc.capabilities !== undefined ? { capabilities: [...doc.capabilities].sort() } : {}),
    // The tools `[tools.danger]` declares Low, wherever the record carries the
    // member, `[]` included: present is "probed" and absent is "never probed",
    // and Astra honours a declared Low tool only where this member lists it.
    // Like `review` below, absent stays absent and is never defaulted, so no
    // record older than the member changes a byte of `signed.plugins`.
    ...(doc.low_tools !== undefined ? { low_tools: [...doc.low_tools] } : {}),
    ...(doc.permissions !== undefined ? { permissions: doc.permissions } : {}),
    ...(doc.changelog_url !== undefined ? { changelog_url: doc.changelog_url } : {}),
    ...(doc.staging === true ? { staging: true } : {}),
    ...(doc.staging === true && doc.staging_reason ? { staging_reason: doc.staging_reason } : {}),
    // The review mark (contract 3.0.0, B.4; DEC-19), byte for byte and only
    // where the version record carries one. Its absence is a statement of its
    // own ("published before 3.0.0"), so it is never defaulted here: a
    // generator that wrote `unreviewed` for a record with no member would put
    // a warning on every listing published before the mark existed, which is
    // the reading decision D4 refused, and a generator that wrote `reviewed`
    // would silence one nobody gave.
    //
    // **This copy lands before anything writes the member** (B.4, "the
    // generator learns the member first"). DEC-9 counts only commits under
    // `plugins/`, so a generator taught the member AFTER records carried it
    // would change `signed.plugins` at an unchanged serial, and TRUST-28 would
    // hold that catalogue, the withdrawal list with it, until an
    // acknowledgement named it. Taught first, it changes nothing until the
    // first record that carries the member, and that record's commit is under
    // `plugins/`, so it moves the serial itself.
    ...(doc.review !== undefined ? { review: doc.review } : {}),
    // Field by field, and each one only when the source carries it. `repo`/`tag`
    // belong to a github_release and `base_url` to a direct one; writing an
    // absent key as `undefined` would drop out of the JSON silently and take
    // with it the only statement of where these bytes are allowed to come from.
    release: {
      kind: doc.release.kind,
      ...(doc.release.repo !== undefined ? { repo: doc.release.repo } : {}),
      ...(doc.release.tag !== undefined ? { tag: doc.release.tag } : {}),
      ...(doc.release.commit !== undefined ? { commit: doc.release.commit } : {}),
      ...(doc.release.base_url !== undefined ? { base_url: doc.release.base_url } : {}),
    },
    artifacts,
  };
}

/**
 * The two presentation files, read off disk and folded into the entry.
 *
 * They are committed as real files next to `plugin.json` — a reviewer sees the
 * picture and the prose in the pull request — and inlined here so that the
 * shipped catalogue carries them inside the signed envelope. A store that
 * fetched them at render time would leak one request per listing to a host the
 * plugin author chose, and would show unauthenticated bytes beside
 * authenticated ones with nothing marking the difference.
 *
 * Reading a file makes this generator's output depend on the working tree,
 * which it already did for every JSON document here; it stays deterministic
 * because the same tree yields the same bytes. No clock, no network.
 */
function presentation(root, plugin) {
  const dir = path.join(root, "plugins", plugin.dir);
  const p = plugin.doc;
  const out = {};
  const files = [];
  const errors = [];
  const bad = (file, message) => errors.push({ file, message });
  // Contract 6.28.0: the same two files, also as content-addressed assets
  // beside the catalogue (tools/lib/catalogue-assets.mjs says why). The inline
  // form above each stays, so an old client reads what it read.
  const asset = (file, make) => {
    try {
      const made = make();
      if (made) files.push(made.file);
      return made?.member ?? null;
    } catch (e) {
      bad(file, e.message);
      return null;
    }
  };

  // BOT-79. `icon_url` was passed through into the signed catalogue whenever no
  // icon file was committed, and that was the one path by which an `https://`
  // URL — a host the plugin author chose — reached a signed document. A store
  // rendering that card announces the user to that host once per listing per
  // refresh, and draws unauthenticated bytes beside authenticated ones with
  // nothing marking which is which.
  //
  // Refused rather than dropped. Dropping it would produce a catalogue that
  // differs from its sources in a way no diff explains, and the author who
  // wrote the field would never learn the picture is not being shown.
  // `schema/index-v1.json`'s pattern says the same thing about the output and
  // `tools/validate.mjs` says it about the input; this is the one of BOT-79's
  // three a `build-index` run reaches first.
  if (p.icon_url !== undefined) {
    bad(
      `plugins/${plugin.dir}/plugin.json`,
      `carries icon_url ${JSON.stringify(p.icon_url)}, and the signed catalogue takes a committed icon or ` +
        "nothing (BOT-79). Commit the picture beside plugin.json — icon.png, .webp, .svg, .jpg, .jpeg or .ico " +
        "— and name it in `icon`: the generator inlines those bytes as a data: URI, inside the signature.",
    );
  }

  if (p.icon) {
    const file = path.join(dir, p.icon);
    if (!fs.existsSync(file)) {
      bad(`plugins/${plugin.dir}/plugin.json`, `names icon ${JSON.stringify(p.icon)}, which is not in the directory`);
    } else {
      const bytes = fs.readFileSync(file);
      out.icon_url = iconDataUri({ name: p.icon, bytes });
      const media = ICON_FORMATS.find((f) => f.name === p.icon)?.media;
      const member = asset(`plugins/${plugin.dir}/${p.icon}`, () => iconAsset({ media, bytes }));
      if (member) out.icon = member;
    }
  } else {
    out.icon_url = "";
  }

  if (p.readme) {
    const file = path.join(dir, p.readme);
    if (!fs.existsSync(file)) {
      bad(`plugins/${plugin.dir}/plugin.json`, `names readme ${JSON.stringify(p.readme)}, which is not in the directory`);
    } else {
      const text = fs.readFileSync(file, "utf8");
      // Bytes: this string is about to be inlined into a signed document whose
      // own ceiling is a byte count. bot/lib/assets.mjs truncates to the same
      // number in the same unit, so anything the bot derived fits here by
      // construction and only a hand-edited file can be over.
      const bytes = Buffer.byteLength(text, "utf8");
      if (bytes > MAX_README_BYTES) {
        bad(`plugins/${plugin.dir}/${p.readme}`, `is ${bytes} bytes, over the ${MAX_README_BYTES} the index allows`);
      } else {
        out.readme = text;
        const member = asset(`plugins/${plugin.dir}/${p.readme}`, () => readmeAsset(text));
        if (member) out.readme_file = member;
      }
    }
  }

  return { out, files, errors };
}

/**
 * A card's two strings, in the index's vocabulary.
 *
 * `plugin.json` says `summary` and the index says `description`, because the
 * flat fields have always used the spelling the daemon deserialises. **One
 * function, called for the flat pair and for every locale block**, so the two
 * cannot come to mean different things.
 *
 * The alternative is a field list written out twice, and it has a specific bad
 * ending: `plugin.json`'s `description` is the 4,000-character body and the
 * index's `description` is the 200-character card line. A second copy of this
 * rename that reached for `description` on both sides would put the body under
 * the card's name, in two files, passing every length check on the way.
 *
 * `details` — plugin.json's `description`, copied into the index under a third
 * name — used to be emitted beside these. It is gone: `RegistryPlugin` has no
 * such field, so serde dropped it in every daemon that ever fetched it, and in
 * all ten listings it was byte-identical to `description`, which the store site
 * then rendered as a second paragraph saying the same sentence twice. Deleting
 * it also takes a 4,000-character field out of the site's search haystack,
 * which is the one place a "translation" could have been used as a ranking
 * lever against a reviewer reading a clean English card.
 */
function cardText(doc) {
  return { name: doc.name, description: doc.summary };
}

/** §0.7's canonical base-10 digit string, as schema/identity-v1.json spells an owner id. */
const OWNER_ID_RE = /^[0-9]{1,20}$/;

/**
 * The publisher record a listing's badge comes from, or `null` for no badge.
 *
 * THE ONE STATEMENT OF THE BADGE JOIN. `buildIndex` below calls it, and so
 * does `tools/selftest/publishers.mjs`'s reach check for the unlisted plugins
 * the generator skips, so the two cannot come to disagree about which record a
 * listing reaches.
 *
 *   - INV-18: no reviewed record for the owner login of `source.repo` (or for a
 *     login a record `covers`), no badge.
 *   - TRUST-25 (registry plan RC-R3-5; contract B.4, 2.5.0): a listing WITH an
 *     identity record takes the record's badge only when the record's
 *     `owner_ids` entry for the login the listing is published under equals
 *     the identity record's `repository_owner_id`. No entry, a second entry for
 *     the same login in another case, or anything that is not the same base-10
 *     string, is no badge. The join used to be by login alone, so a login given
 *     up and registered again — `KNICE-TECH` is one — would have carried the
 *     reviewed badge of the account that gave it up onto the first listing its
 *     new holder bound.
 *   - A listing WITHOUT an identity record keeps the join by login. TRUST-23
 *     and TRUST-24 guard those, and none of them has proved an owner id yet.
 *
 * An identity record is present-or-absent, never "unreadable, so absent": the
 * caller has already refused to build over one that did not parse. A parsed
 * record with no usable `repository_owner_id` matches nothing — fail closed,
 * because the alternative is the login join, which is the thing this refuses.
 *
 * @param {{plugin: {doc: object}, publishers: Map<string, {file: string, doc: object}>,
 *          identity?: object|null}} args `identity` is the parsed identity.json, or
 *          null/undefined when the listing has none
 */
export function publisherFor({ plugin, publishers, identity = null, firstParty = null }) {
  const login = String(plugin?.doc?.source?.repo ?? "").split("/")[0];
  const record = publishers.get(login.toLowerCase());
  if (!record) return null;
  // Contract 6.32.0: `astra_team` is Astra's own, by NUMERIC id and never by
  // login (policy/first-party.json). The record's own account and the login
  // the listing is published under must both be first-party ids; otherwise
  // the record gives no badge at all. `firstParty` absent is the empty set.
  // Review of #512 (H2): `owner_ids` is the record author's typing, so the
  // policy also names each id's login, and every login the record speaks for
  // (owner and `covers`) must be that login. A record of any tier that maps a
  // login to someone else's first-party id gives no badge at all.
  const fp = firstParty?.logins ? firstParty : { ids: new Set(), logins: new Map() };
  if (firstPartyClaimProblems(record.doc, fp).length) return null;
  if (record.doc?.tier === "astra_team" && !isFirstPartyRecord(record.doc, fp, ownerIdOf)) return null;
  if (identity === null || identity === undefined) return record;

  const ownerId = identity?.repository_owner_id;
  if (typeof ownerId !== "string" || !OWNER_ID_RE.test(ownerId)) return null;
  const ids = record.doc?.owner_ids;
  if (ids === null || typeof ids !== "object" || Array.isArray(ids)) return null;
  const keys = Object.keys(ids).filter((k) => k.toLowerCase() === login.toLowerCase());
  if (keys.length !== 1) return null;
  return ids[keys[0]] === ownerId ? record : null;
}

/**
 * `{owner_id}` for a listing's identity record (ID-77), or `{}`.
 *
 * The same kind of id as `signed.publishers[*].github_id` (ID-76), and held to
 * the same shape: canonical base-10 and a safe integer, so that what the
 * client compares is exactly the number GitHub issued. After an
 * `M_IDENTITY_RESET` the identity record is gone, and so is this member.
 *
 * @param {object|null} identity the listing's `identity.json`, or null
 * @param {object|null} baseline its effective baseline record, read only when there is no identity record
 * @returns {{owner_id?: number}}
 */
export function ownerIdEntry(identity, baseline = null) {
  const id = canonicalGithubId(identity ? identity.repository_owner_id : baseline?.repository_owner_id);
  return id !== null && Number.isSafeInteger(Number(id)) ? { owner_id: Number(id) } : {};
}

/**
 * The listing's effective baseline when it has no identity record (contract 6.35.2): the decide job's own
 * `baselineFor` over the decision records on the tree, so the catalogue names the owner id that job
 * compares a release with. MIG-20's `migration` record, else the first `published` record carrying both
 * ids, each ended by a voiding record. A listing with an identity record never reads this: the record wins.
 */
export function baselineOwnerSource(records, pluginId) {
  const { baseline } = baselineFor({ records, pluginId });
  if (!baseline) return null;
  // A moderator may approve a change of hands on a listing with no identity record (R_IDENTITY_CHANGED,
  // held then published unbound), and nothing then rewrites an identity record. The baseline would still
  // name the old owner while the newest version is the new one's, and a client that recorded the old id
  // would install the new owner's update silently. So the baseline names the owner only while every
  // later publication of the id names the same owner; otherwise there is no owner_id and the client asks.
  const voids = (records ?? []).filter((r) => r?.plugin_id === pluginId && isVoidingRecord(r)).map((r) => String(r.decided_at ?? "")).sort();
  const voidedAt = voids.at(-1) ?? null;
  const owners = new Set((records ?? [])
    .filter((r) => r?.plugin_id === pluginId && r?.state === "published" && r?.trigger !== "migration")
    .filter((r) => !voidedAt || String(r.decided_at) > voidedAt)
    .map((r) => r.repository_owner_id)
    .filter((v) => v !== undefined && v !== null && v !== "")
    .map(String));
  return [...owners].every((o) => o === String(baseline.repository_owner_id)) ? baseline : null;
}

/**
 * The record's `owner_ids` entry for `login`, matched case-insensitively and
 * only when exactly one key matches (the same rule TRUST-25's join reads), or
 * null.
 */
export function ownerIdOf(doc, login) {
  const ids = doc?.owner_ids;
  if (ids === null || typeof ids !== "object" || Array.isArray(ids) || typeof login !== "string") return null;
  const keys = Object.keys(ids).filter((k) => k.toLowerCase() === login.toLowerCase());
  return keys.length === 1 ? canonicalGithubId(ids[keys[0]]) : null;
}

/**
 * ID-51: `signed.publishers` stays keyed by login while `astra.registry.index/1`
 * stands (the daemon reads it that way, A:d/plugins/registry_client.rs:543-570).
 *
 * Not a grammar check, and the reason is the case it exists for: a GitHub
 * numeric id is all digits, and all digits match the login grammar, so "every
 * key looks like a login" passes a catalogue keyed on owner ids. The check is
 * that every key, and every listing's `publisher`, is exactly the `owner` of a
 * record in `publishers` — which an owner id never is. `buildIndex` refuses its
 * own output on it, `--check` asks it of the committed file, and
 * tools/validate.mjs's `checkIndex` asks it too.
 *
 * @returns {string[]} empty when the catalogue holds to it
 */
export function publisherKeyProblems(doc, publishers) {
  const signed = doc?.signed ?? doc ?? {};
  const problems = [];
  const isOwner = (key) => typeof key === "string" && publishers.get(key.toLowerCase())?.doc?.owner === key;
  for (const key of Object.keys(signed.publishers ?? {})) {
    if (!isOwner(key)) {
      problems.push(`signed.publishers is keyed ${JSON.stringify(key)}, which is not the \`owner\` of any publishers/ ` +
        "record; ID-51 keeps it keyed by that login while astra.registry.index/1 stands");
    }
  }
  for (const entry of signed.plugins ?? []) {
    if (entry?.publisher === undefined) continue;
    if (!isOwner(entry.publisher) || !Object.hasOwn(signed.publishers ?? {}, entry.publisher)) {
      problems.push(`${entry?.id}: publisher ${JSON.stringify(entry.publisher)} is not the owner login of a ` +
        "publishers/ record shipped in signed.publishers (ID-51; INV-18)");
    }
  }
  return problems;
}

/**
 * `max_index_bytes` for the README rule (b), always from the tree being built
 * and never from the generator's own checkout. Deliberate: the 90% line is an
 * input of the generator (TRUST-4 determinism, and whoever writes the source can
 * already drop READMEs), so the regeneration reads it from the same source
 * commit. SERVE-49's wall is the other number and is read from the signer's own
 * repository (`tools/signer/plan.mjs` `maxIndexBytes`), never from the tree it
 * judges.
 *
 * A tree with no `policy/limits.json` (a fixture; a real source tree always has
 * one, and tools/validate.mjs refuses its absence) has no line: `null`, rule (b)
 * does not fire, and every reader of that tree decides the same.
 */
function maxIndexBytes(root) {
  const file = path.join(root, "policy", "limits.json");
  return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")).max_index_bytes : null;
}

/**
 * Contract 7.3.0, BOT-109 (c): `omit_inline_readmes` in the tree's
 * `policy/limits.json`. When it is `true`, the generator omits every inline
 * README that has a `readme_file`, whatever the size. It is read from the tree
 * being built, like the cap above (TRUST-4: the regeneration decides the same).
 * A tree without the key, every fixture among them, keeps rules (a) and (b) only.
 */
function omitInlineReadmes(root) {
  const file = path.join(root, "policy", "limits.json");
  return fs.existsSync(file) && JSON.parse(fs.readFileSync(file, "utf8")).omit_inline_readmes === true;
}

export function buildIndex(opts = {}) {
  return buildCatalogue(opts).doc;
}

/**
 * The catalogue and the asset files its `icon` and `readme_file` members name
 * (contract 6.28.0), from one read of the sources: `assets` maps each file's
 * path in a `signed` commit, `registry/v1/assets/<sha256>.<ext>`, to its
 * bytes. The signer writes them beside the catalogue (BOT-109) and the
 * regeneration compares them (TRUST-49); every other caller wants `doc` alone
 * and calls `buildIndex`.
 *
 * @returns {{doc: object, assets: Map<string, Buffer>}}
 */
export function buildCatalogue({ root = REPO_ROOT, serial, floorReadsReadmeFile = FLOOR_READS_README_FILE } = {}) {
  const { errors, plugins } = loadSources(root);
  const { errors: pubErrors, publishers } = loadPublishers(root);
  errors.push(...pubErrors);
  // TRUST-25's input. An identity record that does not parse is a load error
  // like any other, so the build stops naming it: read as "no identity
  // record", it would put the listing back on the login join.
  const { errors: idErrors, identities } = loadIdentities(root, plugins.map((p) => p.dir));
  errors.push(...idErrors);
  const identityOf = new Map(identities.map((r) => [r.file.split("/")[1], r.doc]));
  // Contract 6.35.2: a listing with no identity record takes owner_id from its effective baseline.
  // A decision record that does not load stops the build, as an identity record does: skipped, a voiding
  // record would leave the old baseline naming an owner after a reset.
  const loadedRecords = loadRecords(root);
  errors.push(...loadedRecords.errors.filter((e) => String(e.file).startsWith("log/decisions/")));
  const decisionDocs = loadedRecords.decisions.map((r) => r.doc);
  // Contract 6.32.0: the first-party ids `astra_team` is granted from. A file
  // that does not load stops the build, as a publisher record that does not
  // load does: read as "no first party", it would silently drop every badge.
  const firstParty = loadFirstParty(root);
  errors.push(...firstParty.problems.map((message) => ({ file: "policy/first-party.json", message })));
  if (errors.length) {
    const lines = errors.map((e) => `  ${e.file}: ${e.message}`).join("\n");
    throw new Error(`cannot generate the index, the sources do not load:\n${lines}`);
  }

  // Everything a listing can be wrong about is collected and reported together.
  // A bare `throw` out of the middle of the loop stops at the first offender,
  // so a tree with three unrenderable listings takes three runs to diagnose and
  // each run names one file. Collecting them does NOT make the build succeed
  // and must not: a listing silently dropped from a signed catalogue is a
  // plugin that vanishes from every user's store with nothing red anywhere.
  // The build still fails — it just says everything it knows first.
  const entryErrors = [];
  const entries = [];
  const assets = new Map();
  for (const plugin of plugins) {
    if (plugin.doc.unlisted === true) continue;
    // A record that does not read stops the build, as a version record that
    // does not read does: skipped, it would put back a release nobody can
    // download, which is the failure the record exists to end.
    const held = readWithheld(root, plugin.dir);
    if (held.error) {
      entryErrors.push({ file: withheldPath(plugin.dir), message: held.error });
      continue;
    }
    const withheld = withheldVersions(held.doc);
    const releases = listedReleases(plugin, withheld);
    if (releases.length === 0) {
      // Two different states, and only one is an error. A listing with NO
      // version records is a broken tree — nobody withdrew anything, and a
      // listing silently dropped here is a plugin that vanishes from every
      // store with nothing red anywhere — so the build refuses it. A listing
      // whose every version record says `yanked: true` is a withdrawal somebody
      // made and recorded: an `M_YANK` or `A_YANK` of its last listed version
      // is valid (the coordinator's decision, 2026-09-24), and a listing with
      // no installable version has nothing to offer, so the catalogue omits
      // it. Its directory, records and history stay on `main`, and the next
      // version that is not yanked brings it back. Until 2026-09-24 both were
      // one error, and the moderation commit job threw on it — losing every
      // takedown in the batch, on every run. A version whose release is gone
      // (`withheld.json`) has nothing to offer either, and counts the same:
      // the listing leaves the catalogue until a version can be installed.
      const everyYanked = plugin.versions.length > 0 &&
        plugin.versions.every((v) => v.doc?.yanked === true || withheld.has(v.doc?.version));
      if (everyYanked) continue;
      entryErrors.push({
        file: `plugins/${plugin.dir}`,
        message: "has no version records; delete the listing or add a release",
      });
      continue;
    }
    const records = releases.map(releaseRecord);
    const latest = records[0];
    const { download_url, platform_downloads } = flatDownloads(latest);
    const p = plugin.doc;

    const pres = presentation(root, plugin);
    if (pres.errors.length) {
      entryErrors.push(...pres.errors);
      continue;
    }
    for (const f of pres.files) assets.set(f.path, f.bytes);
    const badge = publisherFor({ plugin, publishers, identity: identityOf.get(plugin.dir) ?? null, firstParty });

    entries.push({
      id: p.id,
      version: latest.version,
      ...cardText(p),
      ...(p.i18n !== undefined
        ? { i18n: Object.fromEntries(Object.entries(p.i18n).map(([code, block]) => [code, cardText(block)])) }
        : {}),
      ...(p.author?.name !== undefined ? { author: p.author.name } : {}),
      ...(p.author?.url !== undefined ? { author_url: p.author.url } : {}),
      license: p.license,
      capabilities: latest.capabilities ?? [],
      // From the version RECORD, not from `latest`: the release records below are
      // immutable once signed (TRUST-51), so these two stand on the entry alone
      // and an older release can still get them by the back-fill.
      ...(releases[0].starts_with !== undefined ? { starts_with: releases[0].starts_with } : {}),
      ...(releases[0].languages !== undefined ? { languages: [...releases[0].languages] } : {}),
      ...(p.categories !== undefined ? { categories: [...p.categories].sort() } : {}),
      ...(p.keywords !== undefined ? { keywords: [...p.keywords].sort() } : {}),
      ...(p.homepage !== undefined ? { homepage: p.homepage } : {}),
      repository_url: `https://github.com/${p.source.repo}`,
      ...pres.out,
      source: {
        kind: p.source.kind,
        repo: p.source.repo,
        ...(p.source.subdirectory !== undefined ? { subdirectory: p.source.subdirectory } : {}),
      },
      // The lookup key only, and only when a reviewed record joins
      // (`publisherFor`: INV-18, and TRUST-25's owner-id pin for a listing
      // with an identity record). The display name lives once in
      // `signed.publishers` rather than being copied onto every listing, so a
      // rename is one edit and two entries cannot disagree. A listing with no
      // joined record emits no key at all: the absence is what a client must
      // read as "no badge", and a client that renders on the field merely
      // being present would badge everybody.
      ...(badge ? { publisher: badge.doc.owner } : {}),
      // ID-77 (contract 6.34.0): the repository owner's GitHub numeric id, out
      // of the listing's identity record (ID-40), inside the signature. Astra
      // installs an update without asking only when this equals the id it
      // recorded at install, and it never compares a login, because a freed
      // login can be registered by somebody else. Absent on an unbound
      // listing, and on a record whose id is not a canonical positive safe
      // integer: absence makes the client ask, which is the failure that
      // costs one prompt rather than one silent install.
      ...ownerIdEntry(identityOf.get(plugin.dir) ?? null, baselineOwnerSource(decisionDocs, plugin.doc.id)),
      downloads: 0,
      stars: 0,
      updated_at: latest.published_at,
      added_at: p.added_at,
      ...(latest.staging === true ? { staging: true } : {}),
      download_url,
      platform_downloads,
      releases: records,
    });
  }

  if (entryErrors.length) {
    const lines = entryErrors.map((e) => `  ${e.file}: ${e.message}`).join("\n");
    throw new Error(
      `cannot generate the index, ${entryErrors.length} listing(s) cannot be rendered:\n${lines}`,
    );
  }

  entries.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

  // Sorted, so the same sources produce the same bytes whatever order the
  // filesystem handed them back.
  const usedPublishers = {};
  for (const key of [...new Set(entries.map((e) => e.publisher).filter(Boolean))].sort()) {
    const rec = publishers.get(key.toLowerCase()).doc;
    // Contract 6.32.0: the record's account by number, inside the signature,
    // on every entry, so a client can tell an official publisher by an id
    // that never moves rather than by a login anybody may register next.
    // A record with no `owner_ids` entry for its owner has none to give, and
    // tools/validate.mjs refuses a committed catalogue entry without one.
    const githubId = ownerIdOf(rec, rec.owner);
    usedPublishers[key] = {
      display_name: rec.display_name,
      ...(githubId !== null && Number.isSafeInteger(Number(githubId)) ? { github_id: Number(githubId) } : {}),
      // The line a person reads. Carried beside the tier rather than derived
      // from it, because "official" says what kind of claim this is and the
      // reader wanted to know who the publisher IS.
      ...(rec.description_text !== undefined ? { description: rec.description_text } : {}),
      tier: rec.tier,
      verified_at: rec.verified_at,
      ...(rec.last_confirmed_at !== undefined ? { last_confirmed_at: rec.last_confirmed_at } : {}),
    };
  }

  const doc = {
    $comment: BANNER,
    // Empty, and written out rather than omitted: a reader that finds no
    // `signatures` member at all cannot tell "this catalogue is unsigned" from
    // "somebody stripped the signatures". An empty array says the first one.
    signatures: [],
    signed: {
      schema: INDEX_SCHEMA,
      serial: resolveSerial({ explicit: serial, root }),
      plugins: entries,
      // One record per publisher, and only for publishers something in this
      // catalogue actually points at — a record for an owner with no listing
      // would be a claim nobody can reach, and it would make the document
      // depend on files that do not affect it.
      //
      // It lives INSIDE `signed`, so the signature the daemon already checks
      // covers it. A badge is a claim the registry makes; putting it anywhere
      // a signature does not reach would let whoever serves the bytes invent
      // one.
      ...(Object.keys(usedPublishers).length ? { publishers: usedPublishers } : {}),
    },
  };
  // ID-51, asked of this generator's own output before anything can sign it.
  const keyProblems = publisherKeyProblems(doc, publishers);
  if (keyProblems.length) {
    throw new Error(`cannot generate the index, its publisher keys break ID-51:\n${keyProblems.map((p) => `  ${p}`).join("\n")}`);
  }
  // Contract §0.7 (since 2.16.0), asked of the document itself, as the last
  // thing the generator does: every string in it is valid Unicode. This is the
  // document every client parses WHOLE before it reads an entry, so one lone
  // surrogate anywhere in it — one author's permission reason was the measured
  // way in — is not one bad listing but no catalogue at all, on every client,
  // until a good one replaces it. The records it came from are refused by
  // `tools/validate.mjs` and at ingest; this is the line that holds when a path
  // round those did not, because nothing downstream of it can repair a signed
  // document. `stableStringify` refuses the same strings by throwing, and this
  // says which listing carried one.
  const unholdable = ijsonProblems(doc).map((u) => {
    const m = /^\$\.signed\.plugins\[(\d+)\]/.exec(u.path);
    return `  ${u.path}${m ? ` (${entries[Number(m[1])]?.id})` : ""}: ${u.problem}`;
  });
  if (unholdable.length) {
    throw new Error(
      `cannot generate the index, ${unholdable.length} string(s) in it are not valid Unicode, and a client that ` +
      `meets one refuses the whole catalogue (contract §0.7):\n${unholdable.join("\n")}`,
    );
  }
  // Contract 6.38.0 (BOT-109, TRUST-49): measured on this unsigned build, the
  // same place the cap is first measured; the regeneration runs this same code.
  // After the Unicode check, because catalogueStringify refuses what that names.
  applyReadmeRule(doc, {
    cap: maxIndexBytes(root),
    floorReads: floorReadsReadmeFile || omitInlineReadmes(root),
    stringify: catalogueStringify,
  });
  return { doc, assets };
}

/**
 * The content half of a catalogue: everything the generator is responsible for,
 * with the publication stamp removed.
 *
 * `--check` compares this rather than the whole file so that a signed,
 * timestamped catalogue can still be held to being byte-for-byte the catalogue
 * the sources describe. What is being defended is the highest-value edit
 * anybody with commit access could make — a URL or a digest typed straight into
 * the index — and that edit lands squarely inside this projection.
 */
export function indexContent(doc) {
  const signed = doc?.signed ?? doc ?? {};
  const { issued_at, expires_at, ...content } = signed;
  return content;
}

function parseArgs(argv) {
  const opts = { check: false, stdout: false, serial: undefined, out: null, root: REPO_ROOT };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--check") opts.check = true;
    else if (a === "--stdout") opts.stdout = true;
    else if (a === "--serial") opts.serial = Number(argv[++i]);
    else if (a === "--out") opts.out = argv[++i];
    // Generate SOMEONE ELSE'S catalogue — a self-hosted or staging tree, the
    // same tree tools/validate.mjs judges with its own --registry-dir. Without
    // this the generator could only ever produce this repository's index, and
    // the documented way to run your own catalogue would have been to fork the
    // generator, which is how two generators start disagreeing.
    else if (a === "--registry-dir") opts.root = path.resolve(argv[++i]);
    else if (a === "--help" || a === "-h") opts.help = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return opts;
}

function main(argv) {
  const opts = parseArgs(argv);
  if (opts.help) {
    console.log("usage: node tools/build-index.mjs [--check] [--stdout] [--serial N] [--out FILE] [--registry-dir DIR]");
    return 0;
  }
  const outFile = path.resolve(opts.root, opts.out ?? "registry/v1/index.json");

  if (opts.check) {
    if (!fs.existsSync(outFile)) {
      console.error(`FAIL  ${path.relative(opts.root, outFile)} does not exist. Run: node tools/build-index.mjs`);
      return 1;
    }
    const committed = fs.readFileSync(outFile, "utf8");
    // Regenerate at the serial the committed file claims. The serial moves with
    // every listing commit, so comparing it here would fail on every push and
    // teach everyone to ignore this check. What is being checked is that the
    // CONTENT is generated — that nobody hand-edited a URL or a digest into it.
    let parsed;
    try {
      parsed = JSON.parse(committed);
    } catch (e) {
      console.error(`FAIL  ${path.relative(opts.root, outFile)} is not valid JSON: ${e.message}`);
      return 1;
    }
    if (!parsed.signed) {
      console.error(
        `FAIL  ${path.relative(opts.root, outFile)} has no \`signed\` member. Since 3.2 the ` +
          "catalogue is a signed envelope. Regenerate with: node tools/build-index.mjs",
      );
      return 1;
    }
    // ID-51's Check is `--check`: asked of the COMMITTED file, so a catalogue
    // re-keyed by hand, or by a generator changed and re-run, is refused here
    // even when it would regenerate byte for byte.
    const keyProblems = publisherKeyProblems(parsed, loadPublishers(opts.root).publishers);
    if (keyProblems.length) {
      console.error(`FAIL  ${path.relative(opts.root, outFile)} breaks ID-51:`);
      for (const p of keyProblems) console.error(`      ${p}`);
      return 1;
    }
    const claimed = parsed.signed.serial;
    const fresh = buildIndex({ root: opts.root, serial: claimed });
    const regenerated = catalogueStringify(fresh);

    // Two comparisons, and the second is the one that must always hold. A file
    // that has been through bot/sign-index.mjs carries `issued_at`,
    // `expires_at` and real signatures — none of which a generator reading no
    // clock and holding no key can reproduce. Its CONTENT still has to be
    // exactly what the sources say, and that is where a hand-edited URL or
    // digest would land.
    const stamped = parsed.signed.issued_at !== undefined || (parsed.signatures?.length ?? 0) > 0;
    const committedContent = stableStringify(indexContent(parsed));
    const freshContent = stableStringify(indexContent(fresh));
    if (committedContent === freshContent && (stamped || regenerated === committed)) {
      console.log(
        `ok    ${path.relative(opts.root, outFile)} is ${stamped ? "content-identical" : "byte-identical"} to a ` +
          `fresh generation (serial ${claimed}, ${parsed.signatures?.length ?? 0} signature(s))`,
      );
      return 0;
    }
    console.error(`FAIL  ${path.relative(opts.root, outFile)} is not what the generator produces.`);
    const a = (stamped ? committedContent : committed).split("\n");
    const b = (stamped ? freshContent : regenerated).split("\n");
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      if (a[i] !== b[i]) {
        console.error(`      first difference at line ${i + 1}:`);
        console.error(`      committed:   ${a[i] ?? "<end of file>"}`);
        console.error(`      generated:   ${b[i] ?? "<end of file>"}`);
        break;
      }
    }
    console.error("      Fix by running: node tools/build-index.mjs");
    return 1;
  }

  const text = catalogueStringify(buildIndex({ root: opts.root, serial: opts.serial }));
  if (opts.stdout) {
    process.stdout.write(text);
    return 0;
  }
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  const before = fs.existsSync(outFile) ? fs.readFileSync(outFile, "utf8") : null;
  fs.writeFileSync(outFile, text);
  const rel = path.relative(opts.root, outFile);
  console.log(before === text ? `ok    ${rel} unchanged` : `wrote ${rel}`);
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    process.exit(main(process.argv.slice(2)));
  } catch (e) {
    console.error(`FAIL  ${e.message}`);
    process.exit(1);
  }
}
