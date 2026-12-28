// The bounds and the vocabulary of what the key-holding job signs: the
// catalogue's hard size ceiling and its asset grammar, and the withdrawal
// list's serial, its entry vocabulary and its shape (contract 6.48.0's
// TRUST-31, "The key-holding job runs root code alone").
//
// A TRUST-31 root file: tools/signer/run.mjs loads it. That is the reason it
// exists apart from the modules that used to hold these lines
// (tools/lib/{catalogue-assets,index-budget,revocations,semver}.mjs). The
// checks those modules run — the schema, the index budget, the asset files,
// the advisories' MOD-41 rules — run in the `prepare` job, which holds no key
// (tools/signer/prepare.mjs), and its verdict travels in the artifact. The key
// job keeps only what it needs to sign safely, and what is here is that much:
// the numbers no client goes past and the grammar of every value a client
// parses out of a withdrawal list. Each of those modules imports its constants
// back from here, so every number and every grammar keeps one spelling, and
// an edit to one of them waits for an operator, as an edit to signing does.
//
// It also holds the one answer to "may this release record stand where a
// signed catalogue served one?" (TRUST-51), which the prepare job's restore
// (tools/lib/served-restore.mjs), TRUST-4's regeneration and root's re-check
// (tools/signer/signed.mjs) all ask, and the derivation of an entry's
// newest-release members that the generator (tools/build-index.mjs) and both
// of those use.
//
// A leaf: it imports the id grammars (tools/lib/ids.mjs), the list's schema
// constant (bot/lib/sign.mjs) and the canonical form (tools/lib/canonical.mjs),
// all root already, and nothing else.

import { ADVISORY_ID_PATTERN, ID_PATTERN, unsafeDisplayText } from "./ids.mjs";
import { REVOCATIONS_SCHEMA } from "../../bot/lib/sign.mjs";
import { stableStringify } from "./canonical.mjs";

// ── the catalogue ───────────────────────────────────────────────────────────

/**
 * Root's one hard-coded bound on a signed document: 16 MiB, a memory-safety
 * bound and not a policy. The ceiling on the catalogue is ONE knob,
 * `policy/limits.json`'s `max_index_bytes`, which the signer, root and the
 * plugins service all read (contract 6.56.0); `tools/validate.mjs` holds it to
 * the largest catalogue an installed supported desktop reads (4 MiB, Astra
 * 0.2.8's `CATALOGUE_MAX_BYTES`). Root refuses a signed catalogue over that knob
 * AND over this number whatever the knob says, so a policy file that cannot be
 * read, or one edited to a size no machine should hold, still signs nothing a
 * client or the service would be handed.
 */
export const HARD_MAX_SIGNED_DOCUMENT_BYTES = 16_777_216;

/**
 * Contract 6.55.0 (SERVE-49's legacy line): the largest catalogue Astra 0.2.7 and earlier reads. A catalogue over it
 * is refused there, and that desktop keeps its old copy and so misses new listings and revocations.
 */
export const LEGACY_CLIENT_INDEX_BYTES = 1_048_576;

/**
 * Contract 6.55.0: the generator states that the oldest Astra the registry supports reads a 2 MiB catalogue
 * (0.2.8 or later). Shipped `false`. While it is false the README rule's line is 90% of
 * `LEGACY_CLIENT_INDEX_BYTES` whatever `max_index_bytes` says (tools/lib/index-budget.mjs), the early warning is
 * measured against that same number, and the signer alerts, without refusing, over it. Flipping it is a commit to
 * the generator (TRUST-4's pin moves first, as for `FLOOR_READS_README_FILE`), and it lives here and not in
 * index-budget.mjs because the key-holding job reads it and root code imports no non-root module (6.48.0).
 */
export const FLOOR_READS_2MIB_CATALOGUE = false;

/**
 * The size the catalogue is budgeted against: the cap, or, while the legacy line stands, the smaller of the cap and
 * `LEGACY_CLIENT_INDEX_BYTES`. A cap below the legacy line (a fixture's, or a later policy that lowers it) is its own
 * ceiling.
 *
 * @param {number} cap  `max_index_bytes`
 * @param {boolean} [floorReads]  `FLOOR_READS_2MIB_CATALOGUE`
 */
export function indexCeiling(cap, floorReads = FLOOR_READS_2MIB_CATALOGUE) {
  if (!Number.isSafeInteger(cap) || cap <= 0) throw new Error(`the cap is ${JSON.stringify(cap)}, not a positive integer`);
  return floorReads === true ? cap : Math.min(cap, LEGACY_CLIENT_INDEX_BYTES);
}

/** Percent of the ceiling at which the catalogue is called near it (tools/lib/index-budget.mjs says why 70). */
export const INDEX_WARN_PERCENT = 70;

/**
 * The first byte count the early warning fires at: INDEX_WARN_PERCENT of the
 * cap (of `indexCeiling` where the caller passes that), rounded UP, so a
 * catalogue one byte under three quarters is under the line on any cap.
 *
 * @param {number} cap
 */
export function indexWarnLine(cap) {
  if (!Number.isSafeInteger(cap) || cap <= 0) throw new Error(`the cap is ${JSON.stringify(cap)}, not a positive integer`);
  return Math.ceil((cap * INDEX_WARN_PERCENT) / 100);
}

const thousands = (x) => String(x).replace(/\B(?=(\d{3})+(?!\d))/g, ",");

/**
 * Where a catalogue of `bytes` stands against `cap`, and the sentences that
 * say so: the note every run prints, the warning past the early line, and,
 * while the legacy line stands and the catalogue is over it, the alert.
 * One wording for both readers, the key job over the signed bytes and
 * tools/lib/index-budget.mjs over the unsigned candidate; `largest` is the
 * heaviest listings as index-budget.mjs names them, or null where they were
 * not read.
 *
 * The early line and the percentage are measured against `indexCeiling`, so
 * while Astra 0.2.7 is the floor they are a share of 1 MiB, not of a 2 MiB
 * cap that a desktop on 0.2.7 would refuse the catalogue far short of.
 * `over` is still SERVE-49's wall, over `cap`; `legacyOver` is the 6.55.0
 * line, which alerts and never refuses.
 *
 * @param {{bytes: number, cap: number, what?: string, largest?: string|null, floorReads?: boolean}} o
 */
export function indexBudgetText({ bytes, cap, what = "the catalogue", largest = null, floorReads = FLOOR_READS_2MIB_CATALOGUE }) {
  if (!Number.isSafeInteger(bytes) || bytes < 0) throw new Error(`the catalogue's size is ${JSON.stringify(bytes)}`);
  const ceiling = indexCeiling(cap, floorReads);
  const legacy = ceiling < cap;
  const line = indexWarnLine(ceiling);
  const percent = Math.floor((bytes * 1000) / ceiling) / 10;
  const n = thousands;
  const heaviest = `Largest listings: ` +
    `${largest === null ? "not read for this catalogue (the prepare job names them for each catalogue it builds)" : largest || "none"}. `;
  const fix = `The fix is icons and READMEs out of the catalogue as URL + SHA-256 ` +
    `pairs (ops notes/coordinator/index-budget.md); until then, an author re-exporting an icon at ` +
    `128x128 WebP is what moves this number. `;
  return {
    bytes, cap, ceiling, line, percent, near: bytes >= line, over: bytes > cap, legacyOver: legacy && bytes > ceiling,
    note: legacy
      ? `${what} is ${n(bytes)} bytes (${percent}% of the ${n(ceiling)} Astra 0.2.7 and earlier read; ` +
        `max_index_bytes is ${n(cap)}); the early warning is at ${n(line)} (${INDEX_WARN_PERCENT}% of ${n(ceiling)}) ` +
        `and SERVE-49 refuses over ${n(cap)}`
      : `${what} is ${n(bytes)} of ${n(cap)} bytes (${percent}%); ` +
        `the early warning is at ${n(line)} (${INDEX_WARN_PERCENT}%) and SERVE-49 refuses over ${n(cap)}`,
    warning: legacy
      ? `INDEX BUDGET: ${what} is ${n(bytes)} bytes, ${percent}% of the ${n(ceiling)} that Astra 0.2.7 and earlier ` +
        `read, past the ${INDEX_WARN_PERCENT}% early warning at ${n(line)}. policy/limits.json's max_index_bytes is ` +
        `${n(cap)} (SERVE-49), but until the generator states that the oldest supported Astra reads a 2 MiB ` +
        `catalogue (FLOOR_READS_2MIB_CATALOGUE, tools/lib/signed-shape.mjs) the README rule's line and this one are ` +
        `measured against ${n(ceiling)}. ${heaviest}${fix}Raising max_index_bytes does not move this line.`
      : `INDEX BUDGET: ${what} is ${n(bytes)} bytes, ${percent}% of the ${n(cap)} max_index_bytes in ` +
        `policy/limits.json, past the ${INDEX_WARN_PERCENT}% early warning at ${n(line)}. Over the cap the signer ` +
        `carries the served catalogue and nothing new publishes (SERVE-49). ${heaviest}${fix}` +
        `Raising the cap only buys room, and not past what installed clients read (4 MiB, tools/validate.mjs).`,
    // SERVE-49's legacy line (6.55.0): signed and served, and an alert, because a desktop on 0.2.7 or earlier refuses it.
    alert: legacy && bytes > ceiling
      ? `LEGACY CLIENT LINE: ${what} is ${n(bytes)} bytes, over the ${n(ceiling)} that Astra 0.2.7 and earlier read ` +
        `(SERVE-49, contract 6.55.0). It is signed and served: those desktops refuse it, keep their old copy and miss ` +
        `new listings and revocations until they update to 0.2.8. The alert ends when the generator states that the ` +
        `oldest supported Astra reads 2 MiB (FLOOR_READS_2MIB_CATALOGUE, tools/lib/signed-shape.mjs) or the ` +
        `catalogue is back under ${n(ceiling)}.`
      : null,
  };
}

/** Table 5-A: the largest icon file. Equal to bot/lib/assets.mjs MAX_ICON_BYTES, which no committed icon passes. */
export const ICON_ASSET_MAX_BYTES = 131_072;
/** Table 5-A: the largest README file. Equal to bot/lib/assets.mjs MAX_README_BYTES. */
export const README_ASSET_MAX_BYTES = 16_384;
/** The raster extensions an `icon` may name, and the media type each must state (the service's AssetFormat). */
export const ICON_MEDIA_OF_EXTENSION = Object.freeze({ png: "image/png", webp: "image/webp", jpg: "image/jpeg" });

/** 6.29.0: every distinct file one catalogue names, together. */
export const ASSETS_TOTAL_MAX_BYTES = 33_554_432;
/** Where the files go in a `signed` commit, beside index.json. */
export const ASSETS_DIR = "registry/v1/assets";
/** TRUST-49's grammar for a member's `path`: a file is named by its own SHA-256. */
export const ASSET_PATH_RE = /^assets\/([0-9a-f]{64})\.(png|webp|jpg|md)$/;

// ── a served release (TRUST-51) ─────────────────────────────────────────────

/**
 * The keys a `noarch` artifact is also written under in an entry's flat
 * `platform_downloads`: tools/lib/platform.mjs's FLAT_PROJECTION_KEYS, spelt
 * again here because that module is not root; bot/tests/signer-split.test.mjs
 * holds the two equal.
 */
export const NOARCH_FLAT_KEYS = Object.freeze(["linux-x64", "windows-x64"]);

/**
 * The compatibility projection. Deliberately refuses to emit a download URL for
 * anything it cannot pin by digest: a client that only understands the flat
 * fields has no way to verify what it downloads, so the only safe thing to hand
 * it is nothing at all. A `noarch` artifact is written under every
 * NOARCH_FLAT_KEYS key too, so no flat-field client has to learn the word.
 */
export function flatDownloads(latest) {
  const installable =
    latest.staging !== true &&
    Object.values(latest.artifacts).every((a) => typeof a.sha256 === "string" && typeof a.size === "number");
  if (!installable) return { download_url: "", platform_downloads: {} };

  const platform_downloads = {};
  let download_url = "";
  for (const [key, art] of Object.entries(latest.artifacts)) {
    if (key === "noarch") {
      download_url = art.url;
      platform_downloads.noarch = art.url;
      for (const k of NOARCH_FLAT_KEYS) platform_downloads[k] = art.url;
    } else {
      platform_downloads[key] = art.url;
    }
  }
  return { download_url, platform_downloads };
}

/**
 * The members of a catalogue entry derived from its newest release
 * (`releases[0]`), and nothing else of the entry.
 */
export const NEWEST_RELEASE_MEMBERS = Object.freeze(["version", "download_url", "platform_downloads", "capabilities", "updated_at", "staging"]);

/** Those members as the generator derives them from `latest`; `staging` only when true. */
export function newestReleaseMembers(latest) {
  const { download_url, platform_downloads } = flatDownloads(latest);
  return {
    version: latest.version,
    capabilities: latest.capabilities ?? [],
    updated_at: latest.published_at,
    ...(latest.staging === true ? { staging: true } : {}),
    download_url,
    platform_downloads,
  };
}

/**
 * A release record as TRUST-51 compares it (`mayServeInPlace` below adds the
 * one narrowing it allows): the whole record but its `review`
 * mark, canonical. A moderator's mark moves from `unreviewed` to `reviewed`
 * on a version clients already hold; nothing else of a signed record ever
 * does (203 `signed` commits to 2026-12-18), so the permissions, tools,
 * protocol, URLs and staging of a served version are held as fast as its
 * digests.
 */
export function servedRecordKey(release) {
  if (release === null || typeof release !== "object" || Array.isArray(release)) return stableStringify(release ?? null);
  const { review: _review, ...rest } = release;
  return stableStringify(rest);
}

/**
 * The keys a noarch bundle limited to its author's systems stands under:
 * tools/lib/platform.mjs's SYSTEM_KEYS, spelt again here for the reason
 * NOARCH_FLAT_KEYS is, and held equal by the same suite.
 */
export const SYSTEM_ARTIFACT_KEYS = Object.freeze(["linux-x64", "macos-arm64", "windows-x64"]);

/**
 * The records `release` may have been served as before it was narrowed: the
 * same file under `noarch`, or under more of the systems. Empty for any record
 * that is not one noarch file limited to some of them.
 *
 * Built out of `release` itself, so each differs from it in which systems the
 * one file is offered on and in nothing else: a served record that names
 * another url, digest, size, permission or tool equals none of them.
 */
export function widerRecords(release) {
  const artifacts = release?.artifacts;
  const keys = artifacts && typeof artifacts === "object" ? Object.keys(artifacts) : [];
  if (keys.length === 0 || keys.length >= SYSTEM_ARTIFACT_KEYS.length || !keys.every((k) => SYSTEM_ARTIFACT_KEYS.includes(k))) return [];
  const file = artifacts[keys[0]];
  if (!String(file?.filename ?? "").endsWith("-noarch.astraplugin")) return [];
  if (!keys.every((k) => stableStringify(artifacts[k]) === stableStringify(file))) return [];
  const under = (at) => ({ ...release, artifacts: Object.fromEntries(at.map((k) => [k, file])) });
  // Three systems, so the only wider list that still leaves one out is one longer than a list of one.
  const more = keys.length === 1 ? SYSTEM_ARTIFACT_KEYS.filter((k) => k !== keys[0]).map((k) => under([keys[0], k])) : [];
  return [under(["noarch"]), ...more];
}

/**
 * Whether `candidate` may stand where a signed catalogue served `served`, for
 * one (id, version): the same record but for its `review` mark, or the same
 * record, mark included, with its one noarch file offered on fewer systems.
 *
 * One direction. The bytes a client holds do not change either way, but adding
 * a system in place would offer a release where its author's own line said it
 * does not run, on the word of whoever edited the record; the author's next
 * release does that. Nor does a narrowing carry another change with it.
 */
export function mayServeInPlace(candidate, served) {
  if (servedRecordKey(candidate) === servedRecordKey(served)) return true;
  const whole = stableStringify(served ?? null);
  return widerRecords(candidate).some((w) => stableStringify(w) === whole);
}

/**
 * Why an entry's newest-release members are not the ones its `releases[0]`
 * derives, or null: a release record held to the served one is worth nothing
 * if the flat `download_url` beside it names other bytes.
 */
export function newestMembersProblem(entry) {
  const latest = Array.isArray(entry?.releases) ? entry.releases[0] : null;
  if (!latest || typeof latest !== "object" || !latest.artifacts || typeof latest.artifacts !== "object") {
    return "its newest release cannot be read";
  }
  const want = newestReleaseMembers(latest);
  for (const k of NEWEST_RELEASE_MEMBERS) {
    const has = Object.hasOwn(entry, k);
    if (has !== Object.hasOwn(want, k) || (has && stableStringify(entry[k]) !== stableStringify(want[k]))) {
      return `its \`${k}\` is not what its newest release ${JSON.stringify(String(latest.version)).slice(0, 80)} derives`;
    }
  }
  return null;
}

// ── versions ────────────────────────────────────────────────────────────────

/** semver.org 2.0.0, as tools/lib/semver.mjs spells it. */
const SEMVER_GRAMMAR =
  /(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?/
    .source;

/** The longest version this registry admits (contract §0.7; tools/lib/semver.mjs says why 256). */
export const SEMVER_MAX_LENGTH = 256;

/**
 * semver.org 2.0.0 with the bound in front of it, as one pattern: the pattern
 * tools/lib/semver.mjs compiles for every other reader, spelt twice on purpose
 * and held equal (bot/tests/signer-split.test.mjs). Twice, because Astra
 * vendors semver.mjs's bytes for its update signer
 * (tools/selftest/desk-moved.mjs), so that file cannot import this one, and
 * the key job, which holds every version in a withdrawal list to it, cannot
 * load that one without rooting it.
 */
export const SEMVER_PATTERN = `^(?=.{0,${SEMVER_MAX_LENGTH}}$)${SEMVER_GRAMMAR}$`;
const SEMVER_RE = new RegExp(SEMVER_PATTERN);

// ── the withdrawal list ─────────────────────────────────────────────────────

/** Where advisories are written, one JSON file per advisory (tools/lib/revocations.mjs). */
export const REVOCATIONS_SOURCE_DIR = "tools/revocations";

/**
 * The list's banner: outside `signed`, unauthenticated, and part of the bytes
 * committed, so the key job that builds the list writes it too.
 */
export const REVOCATIONS_BANNER =
  "GENERATED FILE — DO NOT EDIT. Source of truth: tools/revocations/<ADVISORY-ID>.json. " +
  "Regenerate with `node tools/build-revocations.mjs`. Only the `signed` member is covered by " +
  "the signatures below; nothing outside it is authenticated and nothing may be read out of it.";

/** Where the generated, deployable list lands, on `main` unsigned and on `signed` signed. */
export const REVOCATIONS_FILE = "registry/v1/revocations.json";


/**
 * The pathspec D3 counts the withdrawal list's serial over —
 * `git rev-list --count --full-history <commit> -- SERIAL_PATHSPEC`, plus one
 * (`SERIAL_FLAGS` below) — and therefore the clock SERVE-85 measures a serial
 * difference from.
 *
 * Three readers ask this one question: `resolveSerial` below, the signer's
 * `serialsAt` in `tools/signer/plan.mjs`, and `LIST_PATHSPEC` in
 * `tools/served-set/main-vs-signed.mjs`. Until gap 64 the last two each typed
 * the string for themselves, and widening the clock's copy moved the clock and
 * left the serial. They import this now, and `tools/selftest/couplings.mjs`
 * holds all three to one answer by counting a fixture history, so a reader
 * that stops importing it and counts something else goes red by name.
 *
 * **Deliberately the whole directory, and NOT `SOURCE_PATHSPEC`,** although
 * that means a README commit moves the serial while detector A7, which reads
 * `SOURCE_PATHSPEC`, calls the same commit nothing. The narrowing is not open:
 * every serial this registry has published came from a README commit. At
 * `cbbf1e5`, `git rev-list --count` gives 3 commits under this directory, 3
 * touching its README and 0 under `*.json`, and `signed` (`5966ccf`) serves
 * serial 4. Narrowed, the formula gives 1; with one advisory committed it would
 * give 2, and the signer's `listGate` refuses both — SERVE-36, a list that goes
 * backwards — so `decideDocument` carries the old list and the advisory is not
 * published.
 */
export const SERIAL_PATHSPEC = REVOCATIONS_SOURCE_DIR;

/**
 * How the list's serial counts: `--full-history`, and NOT git's default
 * history simplification. Contract DEC-9 from 0.35.0 (ops register entry 117).
 *
 * **The default count can go down at a merge**, and a list serial that goes
 * down is a withdrawal that never publishes. By default git follows only the
 * parent of a merge that is TREESAME to it for the pathspec, and counts only
 * what that parent reaches. Measured on fixtures, counts before the `+ 1`:
 * main adds an advisory and withdraws it after a branch forked, and the
 * branch's own advisory then merges — along main the default count reads 0,
 * 1, 2 and then **1** at the merge, where `--full-history` reads 0, 1, 2, 4.
 * So the signer computes serial 2 at a merge that adds an advisory while
 * `signed` serves 3; SERVE-36 refuses the list, D4 carries the old one under
 * the merge's `Source-Commit`, and from then on SERVE-85, detector A7 and
 * contract row 7 all read that state as nothing owed. The same README fix
 * landing on main and inside a pull request that also adds an advisory gives
 * the merge the default count of the commit before it, which is the same hole
 * one serial higher.
 *
 * `--full-history` counts every commit reachable from the one asked about
 * whose tree under the pathspec differs from at least one of its parents'.
 * That predicate belongs to each commit alone, so the count cannot fall along
 * any ancestry, and it rises at every first-parent commit that changes the
 * list. `tools/selftest/couplings.mjs` holds each of the three readers to that
 * on both shapes, and holds main's own head to it on every run.
 *
 * **It re-means no serial ever issued.** At `3653dc5` the two counts agree at
 * every one of the 337 commits on main's first-parent line: no commit that has
 * touched this directory reached main through a merge the default prunes.
 *
 * The catalogue's serial (`CATALOGUE_PATHSPEC`) has the same hazard class and
 * is NOT moved with this: there the two counts differ at 233 of the same 337
 * commits (57 against 52 at the head), so switching would raise the served
 * catalogue serial in one jump. It is watched instead — the same selftest
 * check goes red on `main` the moment a head commit holds or lowers it across
 * a change under `plugins/`.
 */
export const SERIAL_FLAGS = ["--full-history"];


/**
 * The kinds the daemon understands, and what `value` means for each.
 * `astra-daemon/src/plugins/trust.rs`'s `RevocationKind` is the authority; this
 * table exists so the registry cannot publish a kind the daemon would silently
 * ignore. A kind that does not round-trip is a withdrawal that does not happen.
 */
export const KINDS = Object.freeze({
  // sha256 of a whole .astraplugin. The default, and the one that works
  // whichever route the bytes take — store, ImportPluginFile, or a USB stick.
  digest: { value: "sha256", versions: false },
  // sha256 of a resolved entry.command binary. §5.4's fifth enforcement point:
  // a sideloaded source directory has no archive, so the only thing that can be
  // hashed is the file about to be executed.
  binary: { value: "sha256", versions: false },
  // every version of a plugin id.
  id: { value: "id", versions: false },
  // "<id>@<version>".
  id_version: { value: "id@version", versions: false },
  // an id plus a half-open [introduced, fixed) window.
  version_range: { value: "id", versions: true },
  // "github:owner/repo" or "origin:host" — AuthorIdentity::revocation_key.
  identity: { value: "identity", versions: false },
  // a signing key id, matched against a trust record's signer_key_id.
  publisher_key: { value: "key_id", versions: false },
});

/** What the daemon does about a plugin an entry covers. */
export const ACTIONS = Object.freeze(["block_install", "disable", "warn"]);

/** Advisory only — no daemon behaviour hangs on it. See RevocationSeverity. */
export const SEVERITIES = Object.freeze(["critical", "high", "moderate", "low"]);

/**
 * MOD-13's advisory page base (OPEN-MBE-15, closed at contract 0.12.0), and
 * the ONE place this repository declares it. An `advisory_url` is this plus
 * the advisory's own id, or absent (M-T3.9).
 *
 * The service serves one page per advisory id under this base, and the daemon
 * shows the URL to a user on the screen that says their plugin was disabled —
 * from a SIGNED document the client keeps. So every other value is refused,
 * not only a foreign host: the project's own base with another advisory's id
 * is a signed link to the wrong explanation, and a query or a fragment is a
 * URL nobody compiled. `bot/lib/compile-decision.mjs` compiles exactly this
 * (it imports it through tools/lib/revocations.mjs), the token file publishes
 * it as `page:MOD-13-advisory-base`, and `tools/selftest/revocations.mjs` holds
 * all three to one string.
 */
export const ADVISORY_URL_BASE = "https://astra.minice.ai/plugins/_/advisories/";

/** The grammar of each kind's `value`, by KINDS' `value` name (`id@version` is checked in two halves). */
export const VALUE_GRAMMARS = Object.freeze({
  sha256: /^[0-9a-f]{64}$/,
  id: new RegExp(ID_PATTERN),
  identity: /^(github:[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+|origin:[a-z0-9.-]+)$/,
  key_id: /^[A-Za-z0-9._-]{1,120}$/,
});

const ADVISORY_ID_RE = new RegExp(ADVISORY_ID_PATTERN);
const ENTRY_MEMBERS = Object.freeze(["action", "advisory_url", "id", "kind", "reason", "severity", "value", "versions"]);
const ENTRY_REQUIRED = Object.freeze(["action", "id", "kind", "reason", "severity", "value"]);
/** Bounds on what is read at all. MOD-41's sentence rules for a reason are the prepare job's (bot/lib/moderation.mjs). */
export const REVOCATIONS_MAX_ENTRIES = 10_000;
const REASON_MAX_CODE_POINTS_HARD = 1000;
const COMMENT_MAX_CHARS = 1024;

const isObject = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const shown = (v) => JSON.stringify(v)?.slice(0, 80) ?? String(v);

/** Why one entry is not one the daemon can read as written, or null. */
function entryProblem(e) {
  if (!isObject(e)) return "is not an object";
  const unknown = Object.keys(e).filter((k) => !ENTRY_MEMBERS.includes(k));
  if (unknown.length) return `carries ${unknown.slice(0, 3).map(shown).join(", ")}, which no entry has`;
  const absent = ENTRY_REQUIRED.filter((k) => typeof e[k] !== "string");
  if (absent.length) return `has no string ${absent.join(", ")}`;
  const spec = Object.hasOwn(KINDS, e.kind) ? KINDS[e.kind] : null;
  if (!spec) return `has the kind ${shown(e.kind)}, which the daemon does not read`;
  if (spec.value === "id@version") {
    const cut = e.value.lastIndexOf("@");
    if (cut < 0 || !VALUE_GRAMMARS.id.test(e.value.slice(0, cut)) || !SEMVER_RE.test(e.value.slice(cut + 1))) {
      return `has the value ${shown(e.value)}, which is not "<id>@<semver>"`;
    }
  } else if (!VALUE_GRAMMARS[spec.value].test(e.value)) {
    return `has the value ${shown(e.value)}, which is not a ${spec.value}`;
  }
  if (!ADVISORY_ID_RE.test(e.id)) return `has the advisory id ${shown(e.id)}`;
  if (!SEVERITIES.includes(e.severity)) return `has the severity ${shown(e.severity)}`;
  if (!ACTIONS.includes(e.action)) return `has the action ${shown(e.action)}`;
  const points = [...e.reason].length;
  if (e.reason !== e.reason.trim() || points === 0 || points > REASON_MAX_CODE_POINTS_HARD) {
    return `has a reason that is not 1..${REASON_MAX_CODE_POINTS_HARD} code points, trimmed`;
  }
  const unsafe = unsafeDisplayText(e.reason);
  if (unsafe) return `has a reason that ${unsafe}`;
  if (e.advisory_url !== undefined && e.advisory_url !== `${ADVISORY_URL_BASE}${e.id}`) {
    return `has the advisory_url ${shown(e.advisory_url)}, which is not MOD-13's page for ${e.id}`;
  }
  if (e.versions !== undefined) {
    if (!spec.versions) return `is of kind ${e.kind}, which takes no versions window`;
    if (!isObject(e.versions)) return "has a versions window that is not an object";
    const bounds = Object.keys(e.versions);
    if (bounds.some((k) => k !== "introduced" && k !== "fixed")) return "has a versions window with members other than introduced and fixed";
    for (const k of bounds) {
      if (typeof e.versions[k] !== "string" || !SEMVER_RE.test(e.versions[k])) return `has versions.${k} ${shown(e.versions[k])}, which is not semver`;
    }
    if (e.versions.introduced !== undefined && e.versions.introduced === e.versions.fixed) {
      return "has a versions window whose fixed equals introduced, which covers nothing";
    }
  }
  return null;
}

/**
 * Why an unsigned withdrawal list is not one the key job may sign, or null:
 * the envelope (`signed`, an empty `signatures`, an optional one-line
 * `$comment`), `signed` exactly `{schema, serial, revocations}` with the
 * list's schema and a whole serial, and every entry well formed: a kind the
 * daemon reads, a value in that kind's grammar, an advisory id, a severity,
 * an action, a bounded reason no screen can be fooled by, MOD-13's URL or
 * none, and a versions window of semver only where the kind takes one.
 *
 * The cheap structural check the key job can make with root code alone
 * (contract 6.48.0's TRUST-31). The list's content is the prepare job's:
 * tools/lib/revocations.mjs builds it from the advisories and holds each to
 * the full rules, MOD-41's included. What this keeps out is the worst case: a
 * list the daemon cannot read, or one whose values mean nothing to it.
 *
 * @param {unknown} doc
 * @returns {string|null}
 */
export function revocationsShapeProblem(doc) {
  if (!isObject(doc)) return "the withdrawal list is not a JSON object";
  const top = Object.keys(doc).filter((k) => k !== "$comment").sort().join(",");
  if (top !== "signatures,signed") return `the withdrawal list holds {${Object.keys(doc).slice(0, 6).join(", ")}}, not an unsigned list`;
  if (!Array.isArray(doc.signatures) || doc.signatures.length !== 0) return "the withdrawal list carries signatures";
  if (doc.$comment !== undefined &&
      (typeof doc.$comment !== "string" || doc.$comment.length > COMMENT_MAX_CHARS || /[\u0000-\u001f\u007f]/.test(doc.$comment))) {
    return "the withdrawal list's $comment is not one short line";
  }
  const signed = doc.signed;
  if (!isObject(signed)) return "the withdrawal list's `signed` is not an object";
  const members = Object.keys(signed).sort().join(",");
  if (members !== "revocations,schema,serial") return `the withdrawal list's \`signed\` holds {${Object.keys(signed).slice(0, 6).join(", ")}}, not {schema, serial, revocations}`;
  if (signed.schema !== REVOCATIONS_SCHEMA) return `the withdrawal list's schema is ${shown(signed.schema)}, not ${REVOCATIONS_SCHEMA}`;
  if (!Number.isSafeInteger(signed.serial) || signed.serial < 1) return `the withdrawal list's serial ${shown(signed.serial)} is not a whole number from 1`;
  if (!Array.isArray(signed.revocations)) return "the withdrawal list's `revocations` is not a list";
  if (signed.revocations.length > REVOCATIONS_MAX_ENTRIES) return `the withdrawal list has more than ${REVOCATIONS_MAX_ENTRIES} entries`;
  for (const [i, e] of signed.revocations.entries()) {
    const why = entryProblem(e);
    if (why) return `the withdrawal list's revocations[${i}] ${why}`;
  }
  return null;
}
