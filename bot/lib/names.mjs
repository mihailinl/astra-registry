// Is this name already taken, or dressed up as someone else's?
//
// The store shows a card: an icon, a display name, an author string. A user
// deciding whether to install `dice-roIler` has that and nothing else, so the
// registry is the only place the question can be asked at all.
//
// Four rules, in increasing order of how sure the bot is:
//
//   1. EXACT COLLISION AFTER FOLDING -> reject. Two listings that render to the
//      same string cannot both exist; there is no version of the store where
//      both cards are honest.
//   2. TRADEMARK -> reject. Not a legal judgement — a rule about what a card
//      claims. See bot/policy/trademarks.json for exactly how narrow it is.
//   3. DAMERAU-LEVENSHTEIN <= 1 -> hand to a human. `dice-roller` and
//      `dice-rollers` are one edit apart and so are a great many honest names.
//   4. DISPLAY NAME EQUAL BAR CASE/WHITESPACE/LOOKALIKE SCRIPT -> hand to a
//      human. Ids are unique by construction; the names beside them are not.
//      "Equal" INCLUDES byte-identical: an exactly equal name is trivially
//      equal bar case and whitespace, and it is the strongest collision there
//      is, not an exception to the rule.
//   5. A DISPLAY NAME MIXING ALPHABETS -> hand to a human. The id charset is
//      `[a-z0-9-]`, so a Cyrillic id is impossible; the display name is
//      unconstrained prose and it is what the card renders.
//
// The folding itself is `tools/lib/ids.mjs`, imported rather than copied: the
// registry's CI validator applies rule 1 across the whole catalogue on every
// pull request, and a bot that folded differently would accept at ingest what
// CI rejects at merge, or the reverse.
//
// **This is a heuristic and docs/BOT-CHECKS.md says so in those words.** It
// catches accidents and lazy impersonation. Someone willing to read the fold
// table and pick a name outside it gets past all four rules, arrives in the
// store, and is dealt with by reports and revocation — which is a slower answer
// and the only honest one.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  confusableSkeleton,
  editDistance,
  foldId,
  foldLookalikeScripts,
  scriptsUsed,
} from "../../tools/lib/ids.mjs";

const BOT_DIR = path.resolve(fileURLToPath(new URL("..", import.meta.url)));

export function loadTrademarks(dir = BOT_DIR) {
  return JSON.parse(fs.readFileSync(path.join(dir, "policy", "trademarks.json"), "utf8"));
}

/**
 * A display name folded for comparison: NFKC, Cyrillic/Greek lookalikes mapped
 * to the Latin letters they are drawn as, case-folded, every run of whitespace
 * collapsed, ends trimmed.
 *
 * Deliberately NOT `foldId`. An id is one token and DIGIT folding is
 * appropriate there; a display name is prose, and folding `0`→`o` inside it
 * would collide "Mp3 Tools" with "Mpo Tools". The rule the plan states for
 * names is narrow on purpose: **case or whitespace only.**
 *
 * The one thing added to that narrowness is
 * [`foldLookalikeScripts`](../../tools/lib/ids.mjs), and it is not a widening
 * of the same kind. NFKC unifies compatibility variants of the same character;
 * it does not touch two different characters that happen to be drawn
 * identically. `Dіce Roller` — U+0456 CYRILLIC SMALL LETTER
 * BYELORUSSIAN-UKRAINIAN I for the ASCII `i` — used to fold to `dіce roller`,
 * compare unequal to `dice roller`, produce no finding at all, and publish
 * unattended with a card pixel-identical to the plugin it was copying.
 * `unsafeDisplayText` did not catch it either: it rejects invisible characters,
 * and a homoglyph is not invisible, it is the opposite.
 *
 * The map holds only unambiguous shapes, so a name written entirely in Cyrillic
 * or Greek still folds to itself.
 */
export function foldDisplayName(name) {
  return foldLookalikeScripts(String(name))
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * The leading token of a display name, folded the way ids are, so
 * `Spotify Controller`, `spotify-controller` and `SPOTIFY controller` are one
 * answer.
 *
 * **An assumption about Latin word spacing**, and on its own it collapsed this
 * whole rule to exact equality in ja, zh and ko — see [`leadsWithMark`].
 */
function leadingToken(name) {
  const first = foldDisplayName(name).split(" ")[0] ?? "";
  return confusableSkeleton(first);
}

/**
 * Does this display name LEAD with the mark, in a language that writes no
 * spaces between words?
 *
 * ── what was wrong ──────────────────────────────────────────────────────────
 *
 * [`leadingToken`] splits on `" "`. Japanese, Chinese and Korean do not write
 * one. So for three of the ten languages this feature exists to serve, "the
 * first word" was the whole name and the rule degenerated to *equality with a
 * mark*. Driven against the real `bot/policy/trademarks.json`:
 * `Telegram Official` (en) and `Telegram Offiziell` (de) were refused, while
 * `Telegram公式`, `Telegram官方版`, `Spotify公式クライアント`, `Astra公式`,
 * `Astra公式プラグイン` and `Telegram공식` produced **nothing at all** — and a
 * bare `Telegram` in the same files was refused, which is the collapse to
 * equality exactly. `bot/ingest.mjs` runs `checkDisplayName` once per derived
 * locale, so this was live, and `astra` is on the marks list: the project's own
 * name was claimable on a Japanese or Chinese card. This module's own comment
 * says "a rule that held only for the language the reviewer reads is not a
 * rule, it is a reading test." It was a reading test for those three.
 *
 * ── the rule, and why it is not simply "starts with" ─────────────────────────
 *
 * The skeletonised mark must be a prefix of the skeletonised name, AND the
 * character after it must not be a Latin letter or digit. That second clause is
 * what preserves the existing narrowness: `Astral Projection` skeletonises to
 * `astraiprojection`, which begins with the mark `astra` and is an ordinary
 * name — the `i` after the prefix says the mark is not a word here, it is the
 * start of a longer one. `Astra公式` has `公` there, which cannot continue a
 * Latin word, so that name genuinely leads with the mark.
 *
 * It does refuse `Telegram用クライアント` ("client for Telegram"), and that is
 * **consistent rather than a false positive**: the Latin half has always
 * refused `Telegram Client` on identical grounds, which is why
 * `telegram-client` needs an entry in `allow_ids`. A name that leads with
 * somebody else's mark reads as theirs whatever follows it.
 *
 * ── what it still does not catch, said out loud ──────────────────────────────
 *
 * `公式Telegram` and `官方Telegram` — the mark after a CJK modifier. Telling
 * those from an honest `Telegram向けツール` needs to know that 公式 means
 * "official" and 向け means "for", which is a judgement this registry cannot
 * make and a denylist cannot encode. They are not silent, though: with
 * `scriptOf` taught the CJK ranges, a Latin+Han name outside a CJK locale
 * reaches `R_DISPLAY_NAME_MIXED_SCRIPT` and a human. `docs/BOT-CHECKS.md`
 * already says this rule catches lazy impersonation rather than a determined
 * person, and this is one more edge of that.
 */
function leadsWithMark(name, mark) {
  const folded = confusableSkeleton(name);
  if (mark === "" || !folded.startsWith(mark) || folded.length === mark.length) return false;
  return !/[a-z0-9]/.test(folded[mark.length]);
}

/**
 * Trademark rule. Returns a sentence, or null.
 *
 * `scope` exists because the id and the display name are checked at different
 * moments once a card is localized. A listing has one id and up to ten names,
 * and running the whole rule per locale would report the id claim ten times —
 * which is how a finding stops being read.
 *
 * @param {{id: string, name: string, repoOwner: string}} candidate
 * @param {object} trademarks bot/policy/trademarks.json
 * @param {"both"|"id"|"name"} scope which half of the rule to apply
 */
export function trademarkClaim(candidate, trademarks, scope = "both") {
  return trademarkMatch(candidate, trademarks, scope)?.claim ?? null;
}

/**
 * The level a trademark claim is reported at (step R5, contract 7.0.0).
 *
 * A third party's mark leading a name is a WARNING that still publishes: there
 * is no attacker behind it, and a rightsholder's complaint goes through the
 * takedown path like any other (OD-36). A mark this registry's own owners hold
 * — one with an `allow_repo_owners` entry, today `astra` — stays a refusal:
 * a stranger's card named "Astra …" is the display-name half of the reserved
 * `astra-` prefix, the first-party impersonation guard OD-36 keeps.
 */
export function trademarkLevel(mark, trademarks) {
  return (trademarks?.allow_repo_owners?.[mark] ?? []).length > 0 ? "error" : "warn";
}

/** `trademarkClaim`'s answer with the mark it matched, or null. */
function trademarkMatch(candidate, trademarks, scope = "both") {
  const { id, name, repoOwner } = candidate;
  if (Object.hasOwn(trademarks.allow_ids ?? {}, id)) return null;

  const owner = String(repoOwner ?? "").toLowerCase();
  const permitted = (mark) =>
    (trademarks.allow_repo_owners?.[mark] ?? []).some((o) => String(o).toLowerCase() === owner);

  // A **skeleton**, not `foldId`. `foldId`'s table is single-valued — `1`→`l`
  // and nothing maps `1`→`i` — so `Sp0tify Controller` was caught (`0`→`o`) and
  // the neighbouring `Spot1fy Controller` folded to `spotlfy` and matched no
  // mark at all. The table caught one digit substitution and missed the one next
  // to it on the keyboard. A skeleton collapses every spelling of a shape to one
  // symbol, so there is no neighbour left to miss. It is used HERE and not in
  // the collision rule above because the marks list is short and curated, while
  // collision is an outright rejection across the whole catalogue.
  const foldedId = confusableSkeleton(id);
  for (const mark of trademarks.marks) {
    if (permitted(mark)) continue;
    const m = confusableSkeleton(mark);
    // The id IS the mark, or LEADS with it. Anywhere else it is a description
    // and passes: `music-for-spotify` and `notes-sync-notion` say which service
    // they talk to, which is exactly what an honest third-party plugin does.
    // `spotify-controller` is the impersonation, because the leading token is
    // what a store card reads as the publisher.
    const parts = String(id).toLowerCase().split("-").map(confusableSkeleton);
    const idClaims = foldedId === m || parts[0] === m;
    if (idClaims && scope !== "name") {
      return { mark, claim: `the id "${id}" is, or begins with, the mark "${mark}"` };
    }
    // Two tests, because one of them cannot see Japanese, Chinese or Korean.
    // `leadingToken` is the Latin-spacing one and stays as it is; `leadsWithMark`
    // is what makes the rule reach a name written without spaces at all.
    if (scope !== "id" && (leadingToken(name) === m || leadsWithMark(name, m))) {
      return { mark, claim: `the display name "${name}" begins with the mark "${mark}"` };
    }
  }
  return null;
}

/**
 * Compare one candidate against everything already listed.
 *
 * @param {{id: string, name: string, repoOwner: string}} candidate
 * @param {{id: string, name: string}[]} existing every OTHER listing
 * @param {{flagDistance: number, trademarks: object}} opts
 * @returns {{level: "error"|"warn"|"review", code: string, message: string}[]}
 */
export function checkNames(candidate, existing, opts) {
  const out = [];
  const others = existing.filter((e) => e.id !== candidate.id);

  const mine = foldId(candidate.id);
  for (const other of others) {
    if (foldId(other.id) === mine) {
      out.push({
        level: "error",
        code: "E_TYPOSQUAT_COLLISION",
        message:
          `"${candidate.id}" folds to the same string as the listed "${other.id}" ` +
          `(both become "${mine}" after NFKC, case folding, hyphen stripping and confusable folding)`,
      });
    }
  }

  const claim = trademarkMatch(candidate, opts.trademarks);
  if (claim) {
    out.push({
      level: trademarkLevel(claim.mark, opts.trademarks),
      code: "E_TRADEMARK",
      message: `${claim.claim}. Name the plugin for what it does; say which service it talks to in the summary.`,
    });
  }

  // Near-misses, once each, against the closest listing rather than every one:
  // a comment listing eleven names one edit away is a comment nobody reads.
  let nearest = null;
  for (const other of others) {
    const d = editDistance(mine, foldId(other.id));
    if (d > 0 && d <= opts.flagDistance && (nearest === null || d < nearest.d)) {
      nearest = { d, id: other.id };
    }
  }
  if (nearest) {
    out.push({
      level: "review",
      code: "R_TYPOSQUAT_NEAR",
      message: `"${candidate.id}" is ${nearest.d} edit(s) from the listed "${nearest.id}"`,
    });
  }

  out.push(...checkDisplayName(candidate, existing, opts));
  return out;
}

/**
 * Every name a listing renders: the English one, and each localized card name.
 *
 * Exported because `tools/validate.mjs` needs the same answer on the hand-edit
 * path and used to take `p.doc?.name` alone — so a localized homoglyph
 * collision or mixed-script name produced no finding there at all, while the
 * ingest path found both. One function rather than two that agree today.
 *
 * @param {{id: string, name?: string, i18n?: object}} listing
 * @returns {{name: string, locale: string|null}[]}
 */
export function renderedNames(listing) {
  const out = listing.name ? [{ name: listing.name, locale: null }] : [];
  for (const [code, block] of Object.entries(listing.i18n ?? {})) {
    if (block && typeof block.name === "string" && block.name) out.push({ name: block.name, locale: code });
  }
  return out;
}

/**
 * The rules that are about a NAME rather than about an id.
 *
 * Split out of [`checkNames`] so the localized card names go through exactly
 * these, and so it is one predicate rather than two that agree today. **The
 * hole this closes is the whole reason the registry has a name policy at all.**
 * A store card is an icon, a display name and an author string; once the name
 * is per-language, a bundle whose `en.json` says `Media Tools` and whose
 * `ru.json` says `Telegram` puts a card named Telegram in front of every
 * Russian user — on a listing a human approved by reading a clean English card,
 * and with `checkNames` called once, on the English name, at ingest.
 *
 * The id rules are deliberately NOT here. A listing has one id and up to ten
 * names; reporting the id's trademark claim once per locale is how a finding
 * stops being read.
 *
 * @param {{id: string, name: string, repoOwner: string, locale?: string|null}} candidate
 * @param {{id: string, name: string, i18n?: object}[]} existing every OTHER listing
 */
export function checkDisplayName(candidate, existing, opts) {
  const out = [];
  const others = existing.filter((e) => e.id !== candidate.id);
  const locale = candidate.locale ?? null;
  const at = locale ? ` (locales/${locale}.json)` : "";

  // The id half of this rule belongs to `checkNames`, which runs once. Only a
  // localized name reaches the rule from here.
  const claim = locale ? trademarkMatch(candidate, opts.trademarks, "name") : null;
  if (claim) {
    // **The same level in every locale, and that is the point.** A rule that
    // held only for the language the reviewer reads is not a rule, it is a
    // reading test.
    out.push({
      level: trademarkLevel(claim.mark, opts.trademarks),
      code: "E_TRADEMARK",
      where: `locales/${locale}.json`,
      message: `${claim.claim}. Name the plugin for what it does; say which service it talks to in the summary.`,
    });
  }

  // A display name that draws its Latin letters out of two alphabets at once.
  // Checked before the collision rule because it stands on its own: it is a
  // finding even when nothing else is listed under that name yet, since the
  // name it is aimed at may be listed tomorrow.
  const scripts = scriptsUsed(candidate.name);
  if (scripts.length > 1 && !honestlyMixed(scripts, locale)) {
    out.push({
      level: "review",
      code: "R_DISPLAY_NAME_MIXED_SCRIPT",
      where: locale ? `locales/${locale}.json` : undefined,
      message:
        `the display name "${candidate.name}"${at} mixes ${scripts.join(" and ")} letters. ` +
        "A name written in one alphabet is ordinary; one that borrows a single letter from " +
        "another is how a card is made to render as a name it does not contain.",
    });
  }

  const myName = foldDisplayName(candidate.name);
  for (const other of others) {
    for (const { name, locale: theirs } of renderedNames(other)) {
      // **No `other.name !== candidate.name` clause.** It used to be here, and
      // it excluded the byte-identical case — so the STRONGEST collision
      // produced no finding while every weaker variant was held for a human. A
      // plugin could repaint its store card as a popular plugin's, exactly,
      // unattended, and only the clumsy lowercase version was caught. An
      // identical display name on two different ids is at least as much a human
      // decision as a case variant.
      //
      // Every locale of every OTHER listing is compared, because a card is
      // rendered per language and a Russian user comparing two Russian cards is
      // in exactly the position this rule exists for. The candidate's own
      // English name is not among them: `others` is filtered by id, and a
      // plugin whose Russian name matches its own English one is a brand, not a
      // collision.
      if (foldDisplayName(name) !== myName) continue;
      out.push({
        level: "review",
        code: "R_DISPLAY_NAME_COLLISION",
        where: locale ? `locales/${locale}.json` : undefined,
        message:
          `the display name "${candidate.name}"${at} matches "${name}" (listed as "${other.id}"` +
          `${theirs ? `, in ${theirs}` : ""}) once case, whitespace and lookalike letters are ignored`,
      });
    }
  }

  return out;
}

/**
 * The alphabet each locale NOT written in Latin is written in, as `scriptOf`
 * names scripts. `honestlyMixed` below is the reader.
 *
 * **Every code in `LOCALE_CODES` is in exactly one of this table and
 * `LATIN_SCRIPT_LOCALES`**, and `bot/tests/ingest.test.mjs` asserts it. The
 * table is a per-locale fact kept outside `bot/lib/locales.mjs`, so a new code
 * added there and forgotten here is not an error anywhere — it is a Cyrillic
 * or Hangul card that mentions a Latin brand, which is what every honest
 * translation of a third-party client's name does, landing in a review queue
 * as R_DISPLAY_NAME_MIXED_SCRIPT. That is the state `kk` would have arrived in: R12 names the list
 * and both schema enums, and nothing named this.
 */
export const LOCALE_OWN_SCRIPTS = Object.freeze({
  ru: ["Cyrillic"],
  uk: ["Cyrillic"],
  ja: ["Han", "Hiragana", "Katakana"],
  zh: ["Han"],
  ko: ["Hangul", "Han"],
  // Kazakh is written in Cyrillic today. Kazakhstan has decreed a move to a
  // Latin alphabet; a card written in that is Latin alone, one script, which
  // this rule never asks about. The row matters for Cyrillic mixed with Latin,
  // which is what an honest Kazakh name for a Latin brand is (`Chat көпірі`).
  kk: ["Cyrillic"],
});

/**
 * The locales written in the Latin script, which need no entry above: an honest
 * name in one of them is one script, so a mixture there is the homoglyph case
 * this rule exists for. Listed rather than implied, so that "Latin" is a
 * decision somebody made about a code and not the default a forgotten one gets.
 */
export const LATIN_SCRIPT_LOCALES = Object.freeze(["en", "de", "fr", "es", "pt"]);

/**
 * Is this mixture of scripts what an honest name in this language looks like?
 *
 * `Клиент Telegram` is what a Russian name for a third-party client is, and
 * flagging it would put every honest Cyrillic listing in a review queue — which
 * ends with the rule being switched off within a week. The homoglyph case this
 * rule exists for is the opposite one: a name in a LATIN-script locale that
 * borrows a Cyrillic or Greek letter, or a Cyrillic letter inside a name that
 * is otherwise Latin.
 *
 * Suppressed only when the locale's own alphabet is one of the two scripts and
 * Latin is the other. `Тelegram` in `ru.json` — Cyrillic Т, the rest Latin —
 * still mixes exactly those two scripts, so this is a real narrowing of the
 * rule and not a free one; what stops that case is that a Russian card named
 * `Telegram` collides with the English `Telegram` under `foldDisplayName`,
 * which folds the lookalike.
 *
 * ── the CJK languages, which used to be suppressed by accident ───────────────
 *
 * `scriptOf` learned Han, kana and Hangul in the same commit as this. Before
 * it, every Japanese, Chinese and Korean name reported one script or none, so
 * this rule was silent there whatever it said — and `ja`, `zh` and `ko` needed
 * no entry below because the question never reached them. Now it does, and a
 * Japanese name is *ordinarily* Han + hiragana + katakana + Latin all at once:
 * without a rule for it, every honest CJK listing would land in a review queue,
 * which is how a rule gets switched off within a week.
 *
 * So the CJK entries are a SET rather than one script, and the test is that
 * every script present is either the locale's own or Latin. That keeps the two
 * cases this rule exists for: a Cyrillic or Greek letter dropped into a
 * Japanese name is still Cyrillic-among-Han and still reported, and a Latin+Han
 * name in a locale that is not written in Han — an `en` or `de` card reading
 * `公式Telegram` — is still reported, which is the only thing left watching the
 * one trademark shape `leadsWithMark` deliberately cannot judge.
 */
function honestlyMixed(scripts, locale) {
  const own = Object.hasOwn(LOCALE_OWN_SCRIPTS, locale ?? "") ? LOCALE_OWN_SCRIPTS[locale] : undefined;
  if (own === undefined) return false;
  const allowed = new Set([...own, "Latin"]);
  // Not vacuous on a one-script name: `scripts.length > 1` is what got us here.
  return scripts.every((s) => allowed.has(s)) && scripts.some((s) => own.includes(s));
}
