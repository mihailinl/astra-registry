// The listing, written from the bundle.
//
// PRODUCTION_PLAN §3.5: the submitter types **two facts** — the repository and
// the release tag — and nothing else. Id, version, name, summary, licence,
// capabilities, permissions, platforms, digests and sizes are read out of the
// attested bundle.
//
// That is not a convenience. Everything derived here is covered by the build
// attestation, which makes it strictly more trustworthy than anything a person
// typed into a form, and it deletes an entire rejection class: there is no
// "your checkbox disagrees with plugin.toml" here, because there is no
// checkbox. The two facts that *are* typed are exactly the two the bundle
// cannot vouch for — which repository the bytes came from, and which release —
// and both are then checked against GitHub rather than believed.
//
// What this module does NOT decide: whether the listing is allowed. It builds
// the documents; `bot/ingest.mjs` runs them past the same `tools/validate.mjs`
// that guards every hand-written listing in this repository, so the bot's
// output is held to the rules its input would have been.

import { unsafeDisplayText } from "../../tools/lib/ids.mjs";
import { reservedPrefixViolation, stagingListingId } from "../../tools/lib/reserved.mjs";
import { README_NAME, checkIcon, pickIcon, rewriteReadme } from "./assets.mjs";
import { startsWith } from "./bundle.mjs";
import { deriveLocaleText, isLanguageExempt } from "./locales.mjs";

/**
 * Trim to a length without cutting a word, leaving a dangling space, or
 * splitting a character in half.
 *
 * COUNTED IN CODE POINTS, and that is the whole point. `String.prototype.slice`
 * and `.length` work in UTF-16 code units, so an emoji or any other astral
 * character is two of them and a cut can land between the two halves of a
 * surrogate pair. The result is a string containing a lone surrogate, which
 * `tools/lib/canonical.mjs` writes with plain `JSON.stringify` as a `\udXXX`
 * escape, which `serde_json` refuses to parse — so one bad summary rejects the
 * WHOLE catalogue in every daemon that fetches it, not one listing.
 *
 * An English description reaches 200 units long after it has run out of prose;
 * a Chinese or Russian one hits the cap in a sentence or two, which is what
 * makes this reachable rather than theoretical.
 *
 * Code points is also the unit `checkMetadata` caps with (`[...value].length`),
 * so the summary this produces and the summary that is measured are now the
 * same quantity. They were not before: 200 units of emoji is 100 code points,
 * and this function would truncate a description that the cap would have let
 * through whole.
 */
export function summarise(text, max) {
  const flat = String(text).replace(/\s+/g, " ").trim();
  const points = [...flat];
  if (points.length <= max) return flat;
  // One code point of the budget belongs to the ellipsis.
  const kept = points.slice(0, max - 1);
  // Indices here are code-point positions in `kept`, so comparing one against
  // `max / 2` compares like with like. `cut.lastIndexOf(" ")` on the string
  // did not.
  const lastSpace = kept.lastIndexOf(" ");
  const head = lastSpace > max / 2 ? kept.slice(0, lastSpace) : kept;
  return `${head.join("").trimEnd()}…`;
}

/**
 * Reject strings that render as something other than what they contain.
 *
 * Zero-width joiners, bidi overrides and control characters are how a card
 * shows one name and a listing holds another; the store renders these fields
 * verbatim, so this is the last place to catch it.
 *
 * @returns {{level: string, code: string, message: string}[]}
 */
export function checkMetadata(fields, limits) {
  const findings = [];
  const caps = {
    name: limits.max_name_length,
    summary: limits.max_summary_length,
    description: limits.max_description_length,
    author: limits.max_name_length,
  };
  for (const [field, value] of Object.entries(fields)) {
    if (typeof value !== "string" || value.length === 0) continue;
    const trick = unsafeDisplayText(value);
    if (trick) {
      findings.push({
        level: "error",
        code: "E_METADATA_UNSAFE_TEXT",
        message: `plugin.${field} ${trick}`,
      });
    }
    const cap = caps[field];
    if (cap !== undefined && [...value].length > cap) {
      findings.push({
        level: "error",
        code: "E_METADATA_TOO_LONG",
        message: `plugin.${field} is ${[...value].length} characters, over the cap of ${cap}`,
      });
    }
  }
  return findings;
}

/**
 * The two files a plugin ships for a person to look at.
 *
 * Both are optional and neither can fail a submission on its own: an author who
 * ships no icon gets the letter avatar, and one whose SVG is refused gets the
 * same. What they must never do is reach the store unchecked — see
 * `bot/lib/assets.mjs` for why this content is treated differently from the
 * rest of the bundle.
 *
 * @param {{name: string, bytes: Buffer}[]} files
 * @param {{repo: string, commit: string|null}} at
 * @returns {{assets: {path: string, bytes: Buffer}[], icon: string|null,
 *            readme: string|null, findings: object[]}}
 */
function derivePresentation(files, { repo, commit, limits }) {
  const findings = [];
  const assets = [];
  let icon = null;
  let readme = null;

  // `max_icon_bytes`, the cap a RELEASE's icon meets (policy/limits.json). Read
  // here and passed, never defaulted: `checkIcon`'s own default is the old
  // 128 KiB ceiling, and a derivation that forgot the cap would go on inlining
  // 110 KB icons into a catalogue that every install fetches whole. A policy
  // with no cap is this repository's bug, so it throws rather than guessing.
  const maxIconBytes = limits?.max_icon_bytes;
  if (!Number.isSafeInteger(maxIconBytes) || maxIconBytes <= 0) {
    throw new Error(`policy/limits.json max_icon_bytes is ${JSON.stringify(maxIconBytes)}, not a positive integer`);
  }

  const found = pickIcon(files);
  if (found) {
    // No grandfathering here, on purpose: a release's icon comes from its
    // bundle, so a listing whose committed icon predates the cap meets it at
    // its next release like every other (policy/limits.json
    // max_icon_bytes_grandfathered, which only tools/validate.mjs reads).
    const problems = checkIcon(found, { maxBytes: maxIconBytes });
    if (problems.length === 0) {
      assets.push({ path: found.name, bytes: found.bytes });
      icon = found.name;
    } else {
      // Downgraded to a warning on purpose. The listing is still correct without
      // an icon, and refusing the whole release over a decorative file would
      // make a picture a gate on shipping software.
      findings.push(...problems.map((p) => ({ ...p, level: "warn", code: "W_ICON_DROPPED" })));
    }
  }

  const source = files.find((f) => f.name === README_NAME);
  if (source) {
    const { markdown, findings: notes } = rewriteReadme(source.bytes.toString("utf8"), { repo, commit });
    findings.push(...notes);
    if (markdown.trim().length > 0) {
      assets.push({ path: README_NAME, bytes: Buffer.from(markdown, "utf8") });
      readme = README_NAME;
    }
  }

  return { assets, icon, readme, findings };
}

/**
 * @param {{facts: object, manifest: object, repo: string, tag: string,
 *          commit: string|null, publishedAt: string, artifacts: object,
 *          files: {name: string, bytes: Buffer}[], existingPlugin: object|null,
 *          systems?: string[]|null, policy: object}} input
 *   `systems` the systems the author's source `plugin.toml` limits a `noarch`
 *   release to (bot/lib/probe.mjs `systemsFromSource`), or null for no limit
 * @returns {{findings: object[], plugin: object|null, version: object|null,
 *            assets: {path: string, bytes: Buffer}[]}}
 */
export function deriveListing(input) {
  const {
    facts, manifest, repo, tag, commit, publishedAt, artifacts, existingPlugin, policy,
    ownershipMethod = null, files = [], systems = null,
  } = input;
  const findings = [];

  findings.push(...checkMetadata(
    {
      name: facts.name,
      description: facts.description,
      author: facts.author,
      summary: summarise(facts.description, policy.limits.max_summary_length),
    },
    policy.limits,
  ));

  if (!facts.description) {
    findings.push({
      level: "error",
      code: "E_METADATA_MISSING",
      message: "plugin.description is empty, so the store card would have no summary on it",
    });
  }

  // Licence. An allowlist, and the expression forms are listed explicitly
  // rather than parsed: an SPDX expression parser is a lot of code to decide a
  // question with ten right answers.
  if (!facts.license) {
    findings.push({ level: "error", code: "E_LICENSE_MISSING", message: "plugin.license is empty" });
  } else if (
    !policy.spdx.allowed.includes(facts.license) &&
    !policy.spdx.allowed_expressions.includes(facts.license)
  ) {
    findings.push({
      level: "error",
      code: "E_LICENSE_NOT_ALLOWED",
      message:
        `plugin.license is ${JSON.stringify(facts.license)}; the allowlist is ` +
        `${policy.spdx.allowed.join(", ")} (and ${policy.spdx.allowed_expressions.join(", ")})`,
    });
  }

  // Reserved ids and prefixes. Both allowlists are matched against the
  // repository the ownership check already proved, not against a claim — and
  // the predicate is `tools/lib/reserved.mjs`, which `tools/validate.mjs`
  // imports too, so a submission this admits cannot be one CI then rejects.
  if (policy.reserved.reserved.includes(facts.id)) {
    findings.push({ level: "error", code: "E_ID_RESERVED", message: `id ${JSON.stringify(facts.id)} is reserved` });
  }
  const prefixHit = reservedPrefixViolation(facts.id, repo, policy.reserved);
  if (prefixHit) {
    findings.push({
      level: "error",
      code: "E_ID_RESERVED_PREFIX",
      message: `id ${JSON.stringify(facts.id)} uses the reserved prefix ${JSON.stringify(prefixHit.prefix)}`,
    });
  }

  // `added_at` is the day the plugin was FIRST listed and never moves; on a
  // re-listing it is copied from the existing document rather than recomputed,
  // or a plugin's provenance would silently become "added today" on every
  // release.
  const addedAt = existingPlugin?.added_at ?? publishedAt.slice(0, 10);

  // `source.repo` is a PLACEHOLDER here (registry plan B-T3.2, BOT-21).
  //
  // This function is handed the repository the submitter named. That is the
  // only name the legacy path has, and the ownership check is what stands
  // behind it — but it is a name a person typed, and from R3 the name a
  // listing records comes from the certificate's `.12` and from nowhere else.
  // `bot/lib/identity.mjs`'s `applyIdentity` overwrites this and every
  // `release.repo` with it before anything is committed. The two are equal on
  // today's path, because the attestation check refuses a certificate naming
  // another repository; writing it down is what stops a later path — a
  // service answer, a lease, an artifact — from supplying the name instead
  // and passing every test while doing it.
  const plugin = {
    $comment: `Derived from ${repo}@${tag} by bot/ingest.mjs. Every field below is read out of the attested bundle except source.repo, which is taken from the build certificate's .12 (BOT-21) and the ownership check proves the submitter controls.`,
    schema: "astra.registry.plugin/1",
    id: facts.id,
    name: facts.name,
    summary: summarise(facts.description, policy.limits.max_summary_length),
    license: facts.license,
    source: { kind: "github", repo },
    added_at: addedAt,
  };
  if (facts.description) plugin.description = facts.description;
  if (facts.author) plugin.author = { name: facts.author };
  if (facts.homepage) plugin.homepage = facts.homepage;

  // The icon and the README are recorded as FILENAMES, not URLs: the bytes are
  // committed next to this document, so a reviewer sees the actual picture in
  // the pull request rather than a base64 blob, and nothing outside the
  // repository is named. `tools/build-index.mjs` inlines them at build time.
  const presentation = derivePresentation(files, { repo, commit, limits: policy.limits });
  findings.push(...presentation.findings);
  if (presentation.icon) plugin.icon = presentation.icon;
  if (presentation.readme) plugin.readme = presentation.readme;

  // The card in every language the bundle carries it in, read out of the same
  // `files` the icon and the README came from — no new download, no new
  // attestation surface, and no fact the submitter types.
  //
  // `summarise` is handed over rather than reimplemented next door: the
  // localized summary and the English one are the same cut, and two
  // implementations of "trim to 200 without splitting a character" is exactly
  // the defect that let one bad summary reject the whole catalogue in
  // serde_json.
  const localized = deriveLocaleText({
    files,
    facts,
    limits: policy.limits,
    summarise,
    languageExempt: isLanguageExempt(repo, policy.listingLanguage),
  });
  findings.push(...localized.findings);
  if (localized.i18n) plugin.i18n = localized.i18n;
  // Categories, keywords and homepage are the fields no bundle carries and no
  // bot can invent. They stay whatever a human put there, and are absent on a
  // first listing rather than guessed.
  //
  // `homepage` joined the other two because leaving it out silently deleted it
  // on every re-listing: a maintainer adds it once, the next release derives a
  // document without it, and the field is gone with nothing in the diff
  // explaining why. It is only carried when the manifest does not declare one —
  // the author's own answer wins over a curator's.
  if (existingPlugin?.categories) plugin.categories = existingPlugin.categories;
  if (existingPlugin?.keywords) plugin.keywords = existingPlugin.keywords;
  if (!facts.homepage && existingPlugin?.homepage) plugin.homepage = existingPlugin.homepage;
  // `i18n` is deliberately NOT in this list, and it is the one field above that
  // somebody will be tempted to add by reflex. It is derived fresh from the
  // bundle on every release, exactly like the icon and the README: a locale a
  // release stopped shipping must disappear from the card, or a translation
  // outlives the file it came from and the store shows text that is in no
  // attested bundle. Nothing here is curator-maintained, so nothing here is
  // lost by re-deriving.

  // `unlisted` is the same shape as `homepage` and a great deal more serious.
  // It is not decoration: `delist` — one of the four moderation actions in
  // `bot/lib/moderation.mjs` — IS `"unlisted": true`, and it is what takes a
  // plugin out of the catalogue when a person decides it has to go.
  //
  // Left out of this list, the next release from the same repository derived a
  // document without it and the plugin returned to the store, in a commit whose
  // diff showed a version bump. A retirement a release can undo is not a
  // retirement, and the author is the one party who should not be able to lift
  // it. Carried unconditionally, therefore, and with no manifest override: no
  // `facts.*` may reach this field, because the bundle is written by exactly
  // the person the delisting is about.
  if (existingPlugin?.unlisted === true) plugin.unlisted = true;

  // MOD-16's staging listing is born unlisted, on its FIRST derivation, when
  // there is no `existingPlugin` for the line above to carry anything from.
  //
  // ── why a derive rule and not a publish-then-delist ─────────────────────
  //
  // The obvious alternative is to let the canary list normally and delist it
  // in the next commit. Both of its outcomes are worse than this line:
  //
  //   * between the two commits `main` carries a LISTED `astra-withdrawal-
  //     canary`. `tools/build-index.mjs` and the signer read whatever is on
  //     `main`, so a signer run in that window puts an id that exists to be
  //     withdrawn into a signed catalogue a daemon fetches — with this
  //     registry's own name on it (TRUST-26: never a listed id);
  //   * or the publish commit is made red on purpose so no signer can run,
  //     which means the FIRST of two commits in the publishing path is a
  //     commit whose selftest fails. A red that is expected is a red nobody
  //     reads, and `bot/publish-apply.mjs` runs that selftest as the last of
  //     five gates before it commits at all.
  //
  // So the id is unlisted from the moment the document exists, and there is no
  // window to get wrong. `tools/validate.mjs` refuses the listing if this line
  // is ever removed or bypassed by a hand-written commit, and
  // `tools/selftest/validation.mjs` watches both halves.
  //
  // **No `facts.*` reaches this field**, exactly as above. The bundle decides
  // nothing here: the only thing read out of it is the id, which is compared
  // against a value in `policy/reserved-ids.json`, and the value written is
  // the constant `true`. There is no spelling of a plugin.toml that turns the
  // staging listing back into a listed one — which matters because the canary
  // is published from a repository the estate controls, and "the estate
  // controls it" is a statement about people rather than about the code.
  if (stagingListingId(policy.reserved) === facts.id) plugin.unlisted = true;

  const version = {
    $comment:
      `Derived from ${repo}@${tag}. Digests are of the bytes the bot downloaded and the ` +
      `attestation covers. Ownership proved by: ${ownershipMethod ?? "unrecorded"}.`,
    schema: "astra.registry.version/1",
    id: facts.id,
    version: facts.version,
    published_at: publishedAt,
    // The review mark (contract 3.0.0: B.4; DEC-19). Every version record
    // added from 3.0.0's landing commit carries it, WHICHEVER path published
    // it — this legacy path keeps its holds and delays until R6 (decision D1),
    // and a release a maintainer approved here is still not one a moderator
    // reviewed. A constant, and nothing from the bundle reaches it: the bundle
    // is written by the author, and the mark is the registry's statement about
    // the author's bytes. This job opens the bundle, so the value is also held
    // where it is committed: `tools/validate.mjs` refuses an added record whose
    // mark is anything else, in the publish job, before the commit exists.
    review: "unreviewed",
    release: { kind: "github_release", repo, tag, ...(commit ? { commit } : {}) },
    artifacts,
  };
  if (Number.isInteger(manifest.protocol)) version.protocol = manifest.protocol;
  if (facts.min_astra_version) version.min_astra_version = facts.min_astra_version;
  if (facts.capabilities.length) version.capabilities = [...facts.capabilities].sort();
  // The tools `[tools.danger]` declares Low, written on EVERY record the probe
  // read, `[]` included: present means "probed" and absent means "never
  // probed" (records older than this member, which are immutable and never
  // re-probed). Astra honours a declared Low tool only when the signed index
  // entry carries this member AND lists the tool, so an absent member grants
  // nothing and an empty one says the probe found none. `compileReview` moves
  // a version carrying a non-empty list only when the decision names exactly
  // that set. `facts.low_tools` is always an array from the probe (an answer
  // without one is E_PROBE_UNAVAILABLE); anything else is left absent rather
  // than written as a claim nothing made.
  if (Array.isArray(facts.low_tools)) {
    version.low_tools = [...new Set(facts.low_tools.map(String))].sort();
  }
  // Where the bundle claims every host and the author's source names fewer
  // (schema/version-v1.json `systems`). Left out when there is no limit: an
  // absent member is what every record before it says, so none moves a byte.
  if (systems && artifacts.noarch) version.systems = [...systems];
  // Two things a person wants to know BEFORE installing: the program the plugin
  // is started with, and the languages its author says it speaks. Absent means
  // "needs none" for the first only together with a record this new, and "the
  // author did not say" for the second, so a client says nothing about either.
  const program = startsWith(facts.entry_command);
  if (program) version.starts_with = program;
  if (facts.languages?.length) version.languages = [...facts.languages];
  // `permissions` is written ALWAYS, and `{}` is a value rather than a reason
  // to omit the key. The line above may test a length; this one may not.
  //
  // The daemon reads three states out of a release record, not two.
  // `permissions: {…}` is "asks for these", `permissions: {}` is "asks for
  // nothing", and the key being ABSENT is "this record cannot answer" — an
  // index older than the field. Only the third is a refusal, and it is a hard
  // one: `RegistryRelease::declared_permissions()` returns `known: false`,
  // `permissions_absence()` says `no_declaration`, and the consent sheet
  // disables Install. Astra will not install a plugin whose permissions it
  // could not read. That is correct and is not what changed here.
  //
  // This tested `Object.keys(...).length`, so a plugin that asked for nothing
  // derived a record with no key and Astra classified it as unreadable. The
  // bundle was never ambiguous: the packer writes `"permissions": {}` into
  // MANIFEST.json unconditionally and backs it with
  // `permissions_hash: sha256:44136fa3…`, which is sha256 of the two bytes
  // `{}` — an affirmative commitment to the empty set. The truthiness test
  // threw that away and turned "I ask for nothing" into "I did not say".
  //
  // What it cost: `sub-models-for-astra 0.14.0` — one release, no permissions,
  // the author's own comment in plugin.toml reads "this plugin asks for
  // nothing at all" — uninstallable for everyone since 2026-08-20. `web-stt
  // 0.4.0` was the same for the 20 h it was the listed version. And the advice
  // the consent sheet gives ("the author has to publish a release that
  // declares them") was advice nobody could take: an author who needed nothing
  // could not publish an installable release at all without claiming a
  // permission they did not want.
  //
  // An absent MANIFEST member is normalised to `{}` rather than passed through,
  // because at the manifest layer absent and empty are the same value and are
  // documented as such — AstraPlugins `docs/en/spec/permissions.md` §2 ("a
  // missing section is not 'unspecified'; it is a complete answer, and the
  // answer is no") and §7 ("`null` and `{}` are the same value and hash the
  // same"). `bot/lib/bundle.mjs` already reads it that way when it hashes.
  // Normalising here keeps this bot's two readings identical and leaves index
  // absence with exactly one meaning: the record predates this rule.
  version.permissions =
    manifest.permissions && typeof manifest.permissions === "object" && !Array.isArray(manifest.permissions)
      ? manifest.permissions
      : {};

  return { findings, plugin, version, assets: presentation.assets };
}
