// The catalogue's size budget, and the early word before SERVE-49 refuses.
//
// `policy/limits.json`'s `max_index_bytes` is a wall: over it the signer carries
// `signed`'s head forward and every new listing, release and delist waits
// (SERVE-49, `tools/signer/run.mjs`). A wall is the wrong first signal. The
// catalogue grows one listing at a time, each listing looks small in its own
// verdict, and from contract 3.0.0 a new listing publishes with no moderator in
// the loop — so the first person to notice a 110 KB icon would be the one
// reading the carry alarm, after the catalogue had already stopped moving.
//
// So this is the word before the wall: at WARN_PERCENT of the ceiling it says so,
// loudly, and names the three listings that weigh most and what their icons
// cost, because the icon is what grew the catalogue every time it has grown.
// Measured on serial 55 (649,005 signed bytes, 16 listings): inlined icons were
// 470,540 bytes of it, READMEs 96,028, releases 36,440, translations 1,778.
//
// ONE MODULE, TWO READERS, and both need the same answer:
//
//   * `.github/workflows/build-index.yml` over the unsigned deploy candidate, on
//     every pull request and after every bot commit — an annotation on the run,
//     never a failure below the cap;
//   * `tools/signer/run.mjs` over the SIGNED bytes a client receives — a `note`
//     every run, a `::warning::` every run while over the line, and the verdict
//     code `SIGNER_INDEX_NEAR_CAP` (a page) when a run publishes a catalogue
//     that GREW while over the line. Growth, not presence: a resign of the same
//     listings is the same catalogue, and a page that repeats every hour about a
//     state nobody changed is a page on its way to being muted.
//
// Why 70, and not 75, 80 or 90. It is a point at which the fix still fits before
// the wall: the sanctioned fix (icons and READMEs out of the catalogue as
// URL + SHA-256 pairs; ops `notes/coordinator/index-budget.md`) is a contract
// version, a client release and a registry change, and at the growth measured
// between serials 53 and 55 (69,092 bytes over two serials, 67 KB of it one
// release's icon) the last 25% of 1 MiB was about eight more serials. A later
// line would warn after the only fix had stopped being possible in time. It was
// 75 until contract 6.56.0, which moved it to 70 (owner, 2026-12-20): the ceiling
// is now one knob an operator moves, and an earlier line leaves more time to
// move it, or to do the sanctioned fix, before the wall.
//
// THE CEILING IS NOT ALWAYS THE CAP (contract 6.55.0). `max_index_bytes` is 2 MiB,
// but Astra 0.2.7 and earlier refuse a catalogue over 1 MiB and keep their old
// copy, so until `FLOOR_READS_2MIB_CATALOGUE` says the oldest supported Astra
// reads 2 MiB the warning, the README rule's 90% line and the signer's alert are
// all measured against 1,048,576 (`readmeCeiling`, tools/lib/signed-shape.mjs's
// `indexCeiling`). Raising the cap alone would have moved the README line to
// 1,887,437 and kept every inline README in a catalogue those desktops refuse.
//
// Nothing here reads the network, the clock or the environment: it is a pure
// function of the bytes it is handed, so both readers and the suite get the same
// answer from the same catalogue.

// The early-warning percentage and its line are the key-holding job's too (it
// pages when the catalogue it publishes grew past it), so they live in
// tools/lib/signed-shape.mjs, which that job loads (contract 6.48.0's TRUST-31).
import {
  FLOOR_READS_2MIB_CATALOGUE as SHAPE_FLOOR_READS_2MIB, INDEX_WARN_PERCENT, indexBudgetText, indexCeiling, indexWarnLine,
} from "./signed-shape.mjs";

/** Percent of `max_index_bytes` at which the catalogue is called near its cap. */
export const WARN_PERCENT = INDEX_WARN_PERCENT;

/**
 * Percent of the catalogue's ceiling at which the generator stops inlining
 * READMEs that also have a `readme_file` (contract 6.38.0, BOT-109): of
 * `max_index_bytes`, or of the legacy 1,048,576 while that is the smaller
 * (`readmeCeiling`, contract 6.55.0).
 */
export const OMIT_README_PERCENT = 90;

/**
 * Contract 6.55.0 (SERVE-49's legacy line): the oldest Astra the registry
 * supports reads a 2 MiB catalogue (0.2.8 or later). Shipped `false`: until
 * the floor moves, the README line is 90% of 1,048,576 (943,719 bytes) whatever
 * `max_index_bytes` says, the early warning is a share of the same number, and
 * the signer alerts over it. Stated in tools/lib/signed-shape.mjs, which the
 * key-holding job also reads; re-exported here so the generator reads it by
 * the name the contract uses.
 */
export const FLOOR_READS_2MIB_CATALOGUE = SHAPE_FLOOR_READS_2MIB;

/**
 * The size the README rule and the early warning are measured against: the cap
 * when the floor reads 2 MiB, else the smaller of the cap and the legacy line.
 *
 * @param {number|null} cap  `max_index_bytes`, or `null` for a tree that has none
 * @param {boolean} [floorReads2MiB]
 */
export function readmeCeiling(cap, floorReads2MiB = FLOOR_READS_2MIB_CATALOGUE) {
  return cap === null ? null : indexCeiling(cap, floorReads2MiB);
}

/**
 * Contract 6.38.0 (BOT-109) (a): the oldest Astra the registry supports reads
 * `readme_file` (0.2.8+). Shipped `false`: until the floor moves, READMEs stay
 * inline unless the catalogue nears its wall, rule (b).
 */
export const FLOOR_READS_README_FILE = false;

/**
 * Contract 7.3.0 (BOT-109 (c)): the registry omits every inline README that has
 * a `readme_file` now, whatever the catalogue's size. The coordinator's decision
 * of 2026-12-21: the catalogue was 886,414 bytes against the 1 MiB that 0.2.6
 * and 0.2.7 still read (about 15% of clients), and dropping the duplicate frees
 * about 340 KB. Cost: 0.2.6/0.2.7 show no README text (they do not read
 * `readme_file`); 0.2.8+ reads the file. Rule (b)'s line stays as the fallback.
 */
export const OMIT_READMES_NOW = true;

/** How many listings the warning names. */
export const NAMED_LISTINGS = 3;

const DATA_URI = /^data:([^;,]+);base64,([A-Za-z0-9+/]*={0,2})$/;

/** The first byte count the warning fires at: WARN_PERCENT of the cap, rounded UP (`indexWarnLine`). */
export const warnLine = indexWarnLine;

/**
 * The byte count at which READMEs leave the catalogue: OMIT_README_PERCENT of
 * the number it is handed, rounded UP (943,719 at 1,048,576). Callers hand it
 * `readmeCeiling(cap)`, which is 1,048,576 at the 2 MiB cap until the floor
 * moves.
 *
 * @param {number} cap
 */
export function omitReadmeLine(cap) {
  if (!Number.isSafeInteger(cap) || cap <= 0) throw new Error(`the cap is ${JSON.stringify(cap)}, not a positive integer`);
  return Math.ceil((cap * OMIT_README_PERCENT) / 100);
}

/**
 * Contract 6.38.0 (BOT-109, TRUST-49): drop the inline `readme` of EVERY
 * listing that carries `readme_file` (all or none), when (a) the floor reads
 * `readme_file`, or (b) the catalogue built WITH every inline README is at or
 * over `omitReadmeLine(cap)`. A listing with no `readme_file` keeps its README.
 * Decided only from the generator's own inputs; mutates `doc`.
 *
 * (b)'s line is `omitReadmeLine(readmeCeiling(cap, floorReads2MiB))`: contract
 * 6.55.0 keeps it at 90% of 1,048,576 while `FLOOR_READS_2MIB_CATALOGUE` is false.
 *
 * @param {object} doc  the unsigned catalogue
 * @param {{cap: number|null, floorReads: boolean, floorReads2MiB?: boolean, stringify: (doc: object) => string}} o
 * @returns {{omitted: boolean, inlineBytes: number}}
 */
export function applyReadmeRule(doc, { cap, floorReads, floorReads2MiB = FLOOR_READS_2MIB_CATALOGUE, stringify }) {
  const inlineBytes = Buffer.byteLength(stringify(doc), "utf8");
  const ceiling = readmeCeiling(cap, floorReads2MiB);
  const omitted = floorReads === true || (ceiling !== null && inlineBytes >= omitReadmeLine(ceiling));
  if (omitted) {
    for (const p of doc.signed.plugins) if (p.readme_file !== undefined) delete p.readme;
  }
  return { omitted, inlineBytes };
}

/**
 * What one listing's icon costs: the decoded image, and the string the
 * catalogue carries for it. Zero and `null` for a listing with no inlined icon.
 *
 * @param {unknown} iconUrl
 * @returns {{media: string|null, raw: number, inlined: number}}
 */
export function iconCost(iconUrl) {
  const text = typeof iconUrl === "string" ? iconUrl : "";
  const m = DATA_URI.exec(text);
  if (!m) return { media: null, raw: 0, inlined: Buffer.byteLength(text, "utf8") };
  return { media: m[1], raw: Buffer.from(m[2], "base64").length, inlined: Buffer.byteLength(text, "utf8") };
}

/**
 * The listings that weigh most, heaviest first, ties broken by id so two runs
 * over one catalogue name the same three.
 *
 * `bytes` is the listing as compact JSON. It is not the listing's share of the
 * catalogue file, which has a newline per member (catalogueStringify), but it
 * ranks the same way and needs no second serialisation of the whole document.
 *
 * @param {object} doc  a catalogue: `{signed: {plugins: [...]}}`
 * @param {number} [n]
 */
export function largestListings(doc, n = NAMED_LISTINGS) {
  const plugins = Array.isArray(doc?.signed?.plugins) ? doc.signed.plugins : [];
  return plugins
    .map((p) => {
      const icon = iconCost(p?.icon_url);
      return {
        id: String(p?.id ?? "?"),
        bytes: Buffer.byteLength(JSON.stringify(p), "utf8"),
        icon_bytes: icon.raw,
        icon_inlined: icon.inlined,
        icon_media: icon.media,
        readme_bytes: typeof p?.readme === "string" ? Buffer.byteLength(p.readme, "utf8") : 0,
      };
    })
    .sort((a, b) => b.bytes - a.bytes || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .slice(0, n);
}

/**
 * The budget of one catalogue. The line, the percentage and the two verdicts
 * are `indexBudgetText`'s (tools/lib/signed-shape.mjs), which the key job
 * reads too, so the two readers cannot disagree about where the legacy line
 * (contract 6.55.0) puts them.
 *
 * @param {{bytes: number, cap: number, doc: object, floorReads2MiB?: boolean}} o
 *   `bytes` is the length of the document as it is (or would be) served, and
 *   `doc` the same document parsed, for the listing breakdown.
 */
export function indexBudget({ bytes, cap, doc, floorReads2MiB = FLOOR_READS_2MIB_CATALOGUE }) {
  const t = indexBudgetText({ bytes, cap, floorReads: floorReads2MiB });
  return {
    bytes,
    cap,
    ceiling: t.ceiling,
    line: t.line,
    percent: t.percent,
    near: t.near,
    over: t.over,
    legacyOver: t.legacyOver,
    floorReads2MiB,
    largest: largestListings(doc),
  };
}

const n = (x) => String(x).replace(/\B(?=(\d{3})+(?!\d))/g, ",");

/** One line for every run: where the catalogue stands (the wording is `indexBudgetText`'s). */
export function budgetLine(b, what = "the catalogue") {
  return indexBudgetText({ bytes: b.bytes, cap: b.cap, what, floorReads: b.floorReads2MiB }).note;
}

/**
 * The 6.55.0 legacy-line alert: a sentence when the catalogue is over the number Astra 0.2.7 and earlier read and
 * the floor has not moved, else `null`. The key job raises the same sentence over the signed bytes.
 */
export function budgetAlert(b, what = "the catalogue") {
  return indexBudgetText({ bytes: b.bytes, cap: b.cap, what, floorReads: b.floorReads2MiB }).alert;
}

/** The three heaviest listings and their icons, as the warning names them, heaviest first. */
export function largestLine(b) {
  return b.largest.map((l) => {
    const icon = l.icon_media
      ? `icon ${n(l.icon_bytes)} bytes ${l.icon_media}, ${n(l.icon_inlined)} inlined`
      : "no inlined icon";
    return `${l.id} ${n(l.bytes)} bytes (${icon}; README ${n(l.readme_bytes)})`;
  }).join("; ");
}

/**
 * The warning itself: the size, the three listings and their icons, and what to
 * do — in that order, because the reader who acts on it needs the names first.
 */
export function budgetWarning(b, what = "the catalogue") {
  return indexBudgetText({ bytes: b.bytes, cap: b.cap, what, largest: largestLine(b), floorReads: b.floorReads2MiB }).warning;
}
