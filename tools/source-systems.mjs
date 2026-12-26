#!/usr/bin/env node
// The author's systems, and the program a plugin is started with, for releases
// published before the bot recorded them (contract BOT-116).
//
// Such a release has no `systems`, so a plugin that says `os = ["windows"]` in
// its source and was packed as one `noarch` bundle is still offered everywhere;
// and no `starts_with`, so nobody is told before installing that it needs Node.js.
//
//   node tools/source-systems.mjs [--gh] [--json]           print what would change
//   node tools/source-systems.mjs [--gh] --rows-out <file>  the same answer as rows for --apply
//   node tools/source-systems.mjs --apply <file>            set the members the rows name in their records
//   node tools/source-systems.mjs --level                   does `signed` carry everything under plugins/?
//   node tools/source-systems.mjs --served <file>           would the signer serve those records as written?
//
// `--gh` reads GitHub with the login `gh` holds, for a run by hand; without it
// GITHUB_TOKEN is used, or nothing.
//
// A plugin in tools/systems-asked.json keeps its systems: its author was asked
// whether the short list is meant, and there is no way back from it.
//
// The run is .github/workflows/systems-backfill.yml, in two jobs, and the modes
// are cut where it is:
//
//   * **Reading** (the first two) asks today's rule of the newest listed release
//     of every plugin: bot/lib/github.mjs `sourceManifests` and bot/lib/probe.mjs
//     `systemsFromSource`, the two functions the publishing path calls. It opens
//     files strangers wrote, so its job can write nothing. It takes no plugin,
//     version or list: there is no argument to hand one in.
//   * **Writing** (the last three) sees rows of plugin id, version, system words
//     and one of four program names, and nothing an author wrote. `--apply` runs no probe, asks no
//     network, checks every row again against the tree, and writes all the
//     records or none. It adds those two members and can do nothing else: a record
//     whose text would change by more is refused.
//
// `--apply` prints one line for every record it wrote: `Systems-Named:` where it
// named systems, else `Starts-With:`. The commit carries those lines, or
// detector A11 pages for each record whose systems moved.
// TRUST-51 takes such a record in place of the served one because it offers the
// same file on fewer systems (tools/lib/signed-shape.mjs `mayServeInPlace`), and
// `--served` asks that of the commit, before it is pushed.
//
// Exit 0 with the answer, 1 for a refusal, 2 when it could not be asked. A
// source that could not be read leaves its record as it is and is named; run it
// again.

import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { STARTS_WITH } from "../bot/lib/bundle.mjs";
import { fetchRepositoryIds, sourceManifests } from "../bot/lib/github.mjs";
import { findProbe, systemsFromSource } from "../bot/lib/probe.mjs";
import { compiledRootKeys } from "../bot/lib/roots.mjs";
import { invalidId } from "./lib/ids.mjs";
import { limitingSystems, offeredArtifacts, systemsTrailer } from "./lib/platform.mjs";
import { compareSemver, parseSemver } from "./lib/semver.mjs";
import { REPO_ROOT, loadSources } from "./lib/sources.mjs";
import { readWithheld, withheldVersions } from "./lib/withheld.mjs";
import { gitText } from "./signer/git.mjs";
import { prepareCatalogue } from "./signer/prepare.mjs";
import { CATALOGUE_PATHSPEC, fetchSignedHead, inertLine } from "./signer/signed.mjs";
import { trailersOf } from "./signer/trailers.mjs";

/** An answer of no, as against a question that could not be asked. */
export class Refused extends Error {}

// ── reading ─────────────────────────────────────────────────────────────────

/** The newest record the catalogue offers of each listed plugin, as `loadSources` holds it: not yanked, and not withheld. */
export function newestListed(plugins, root) {
  return plugins
    .filter((p) => p.doc?.id && p.doc.unlisted !== true)
    .map((p) => {
      const withheld = withheldVersions(readWithheld(root, p.dir).doc);
      return p.versions.filter(({ doc }) => doc && doc.yanked !== true && !withheld.has(doc.version))
        .sort((a, b) => compareSemver(a.doc.version, b.doc.version)).at(-1);
    })
    .filter(Boolean);
}

/** The ids of tools/systems-asked.json. Not there: nobody was asked. There and not readable: no answer at all, never "nobody". */
export function askedAuthors(root) {
  const file = path.join(root, "tools", "systems-asked.json");
  if (!fs.existsSync(file)) return new Set();
  let asked;
  try { asked = JSON.parse(fs.readFileSync(file, "utf8")).asked; } catch { asked = null; }
  if (asked === null || typeof asked !== "object" || Array.isArray(asked) || Object.keys(asked).some(invalidId)) {
    throw new Error("tools/systems-asked.json is not a list of plugin ids, so whose answer is awaited cannot be told");
  }
  return new Set(Object.keys(asked));
}

const isOneNoarch = (doc) => Object.keys(doc.artifacts ?? {}).join() === "noarch";

/**
 * One row per newest release: `adds` (with the `systems` and the `starts_with`
 * its record lacks), `none` (nothing to add) or `unread` (with why). `asked`
 * holds the systems left out because the author has not answered yet. Systems are
 * asked of one `noarch` bundle alone: any other says its own.
 */
export async function survey({ root = REPO_ROOT, fetchImpl = fetch } = {}) {
  const rows = [];
  const awaited = askedAuthors(root);
  for (const { doc } of newestListed(loadSources(root).plugins, root)) {
    const row = { id: doc.id, version: doc.version, repo: doc.release?.repo ?? null, commit: doc.release?.commit ?? null };
    const limits = isOneNoarch(doc) && doc.systems === undefined;
    if (!limits && doc.starts_with !== undefined) {
      rows.push({ ...row, verdict: "none" });
      continue;
    }
    const ids = await fetchRepositoryIds(row.repo, { fetchImpl });
    const source = ids.status === "found"
      ? await sourceManifests({ repositoryId: ids.id, commit: row.commit, pluginId: doc.id, fetchImpl })
      : { texts: [], reason: `the repository: ${ids.reason}` };
    const { systems: named, program, why } = await systemsFromSource({ texts: source.texts, pluginId: doc.id });
    const systems = awaited.has(doc.id) ? null : named;
    if (limits && named && !systems) row.asked = named;
    const adds = {
      ...(limits && systems ? { systems } : {}),
      ...(doc.starts_with === undefined && program ? { starts_with: program } : {}),
    };
    // `program` is undefined only where no source was read at all.
    if (Object.keys(adds).length) rows.push({ ...row, verdict: "adds", ...adds });
    else if (why && (limits || program === undefined)) rows.push({ ...row, verdict: "unread", why: source.reason ?? why });
    else rows.push({ ...row, verdict: "none" });
  }
  return rows;
}

/** `fetch`, answered by `gh api`, so a local run needs no token in its environment. */
export function ghFetch(url) {
  return new Promise((resolve, reject) => {
    const accept = String(url).includes("/contents/") ? "application/vnd.github.raw" : "application/vnd.github+json";
    execFile("gh", ["api", "--include", "-H", `Accept: ${accept}`, String(url).replace("https://api.github.com/", "")],
      { encoding: "buffer", maxBuffer: 64 * 1024 * 1024, timeout: 60_000 }, (error, stdout) => {
        const split = stdout.indexOf("\r\n\r\n");
        const status = Number(/^HTTP\/\S+ (\d{3})/.exec(stdout.subarray(0, 64).toString("latin1"))?.[1]);
        if (split < 0 || !status) return reject(error ?? new Error("gh api answered no status line"));
        const headers = stdout.subarray(0, split).toString("latin1").split("\r\n").slice(1)
          .map((l) => [l.slice(0, l.indexOf(":")), l.slice(l.indexOf(":") + 1).trim()])
          .filter(([k]) => /^(location|content-type|x-ratelimit-remaining|retry-after)$/i.test(k));
        resolve(new Response(stdout.subarray(split + 4), { status, headers }));
      });
  });
}

// ── the rows between the two jobs ───────────────────────────────────────────

/** More than any honest run has: one row a plugin, and 49 were listed on 2026-12-26. */
export const ROWS_MAX = 500;
export const ROWS_MAX_BYTES = 64 * 1024;

/** What a row may add to its record, beside its id and version. */
const ADDED = ["starts_with", "systems"];
const addedBy = (row) => Object.fromEntries(ADDED.filter((k) => Object.hasOwn(row, k)).map((k) => [k, row[k]]));

/**
 * The rows of one file: a JSON list of `{id, version}` with `systems`,
 * `starts_with` or both, one a plugin. Whatever is not exactly that refuses the
 * whole file.
 */
export function parseRows(text) {
  if (Buffer.byteLength(text, "utf8") > ROWS_MAX_BYTES) throw new Refused(`the rows are over ${ROWS_MAX_BYTES} bytes`);
  let rows;
  try { rows = JSON.parse(text); } catch { throw new Refused("the rows are not JSON"); }
  if (!Array.isArray(rows)) throw new Refused("the rows are not a list");
  if (rows.length > ROWS_MAX) throw new Refused(`${rows.length} rows, and a run takes at most ${ROWS_MAX}`);
  const seen = new Set();
  for (const [i, row] of rows.entries()) {
    const bad = (why) => { throw new Refused(`row ${i + 1} (${rowName(row)}): ${why}`); };
    if (row === null || typeof row !== "object" || !ADDED.some((k) => Object.hasOwn(row, k)) ||
      Object.keys(row).sort().join() !== ["id", ...Object.keys(addedBy(row)), "version"].join()) {
      bad("its members are not id, version and systems, starts_with or both");
    }
    if (typeof row.id !== "string" || invalidId(row.id)) bad("its id is no plugin id");
    if (!parseSemver(row.version)) bad("its version is no version");
    const systems = limitingSystems(row.systems);
    if (Object.hasOwn(row, "starts_with") && !STARTS_WITH.includes(row.starts_with)) bad(`its starts_with is none of ${STARTS_WITH.join(", ")}`);
    if (Object.hasOwn(row, "systems") && (!systems || systems.join() !== row.systems.join())) bad("its systems are not a sorted list of linux, macos and windows that leaves one out");
    if (seen.has(row.id)) bad("its plugin has a row already");
    seen.add(row.id);
  }
  return rows;
}

/** `<id> <version>` for a message, whatever the row holds. */
const rowName = (row) => inertLine(`${row?.id} ${row?.version}`).slice(0, 200);

const readRows = (file) => {
  // Asked before the read: a file past the cap is never held.
  if (fs.statSync(file).size > ROWS_MAX_BYTES) throw new Refused(`the rows are over ${ROWS_MAX_BYTES} bytes`);
  return parseRows(fs.readFileSync(file, "utf8"));
};

/** A survey's `adds` rows as that file, held to its own reader. */
export function rowsText(surveyed) {
  const text = `${JSON.stringify(surveyed.filter((r) => r.verdict === "adds").map((r) => ({ id: r.id, version: r.version, ...addedBy(r) })), null, 2)}\n`;
  parseRows(text);
  return text;
}

// ── writing ─────────────────────────────────────────────────────────────────

/**
 * One record's text with a row's members added where bot/lib/derive.mjs writes
 * them. Throws rather than return a text that differs from the committed one by
 * anything else, so a record another hand formatted is left for that hand.
 */
export function withAdded(text, row) {
  const doc = JSON.parse(text);
  const spelt = (o) => `${JSON.stringify(o, null, 2)}\n`;
  if (spelt(doc) !== text) throw new Refused("it is not in the form the bot writes, so more than the row's members would change");
  const members = Object.entries(doc);
  const order = ["systems", "starts_with", "languages", "permissions"];
  for (const [name, value] of Object.entries(addedBy(row))) {
    if (doc[name] !== undefined) throw new Refused(name === "systems" ? "it names its systems already" : "it names its program already");
    const after = order.slice(order.indexOf(name) + 1);
    const at = members.findIndex(([k]) => after.includes(k));
    members.splice(at < 0 ? members.length : at, 0, [name, value]);
  }
  return spelt(Object.fromEntries(members));
}

/** One line a record, which the workflow counts records by. */
const lineOf = ({ id, version, systems, starts_with: program }) =>
  (systems ? systemsTrailer(id, version, systems) : `Starts-With: ${id}@${version} ${program}`);

/**
 * Set its members in the record of every row, having asked each row of the tree
 * again, and return the commit's lines. Every text is made before the first is
 * written, so a refusal writes nothing.
 */
export function applyRows(root, rows) {
  const newest = new Map(newestListed(loadSources(root).plugins, root).map((v) => [v.doc.id, v]));
  const awaited = askedAuthors(root);
  const edits = rows.map((row) => {
    const refuse = (why) => { throw new Refused(`${rowName(row)}: ${why}; nothing was written`); };
    const record = newest.get(row.id);
    if (!record) return refuse("it is not a listed plugin");
    if (record.doc.version !== row.version) return refuse(`the newest listed release is ${record.doc.version}`);
    if (row.systems && !isOneNoarch(record.doc)) return refuse("it is not one noarch bundle");
    if (row.systems && awaited.has(row.id)) return refuse("its author was asked about its systems and has not answered (tools/systems-asked.json)");
    const file = path.join(root, record.file);
    try {
      return { file, text: withAdded(fs.readFileSync(file, "utf8"), row), line: lineOf(row) };
    } catch (e) {
      return refuse(e.message);
    }
  });
  for (const e of edits) fs.writeFileSync(e.file, e.text);
  return edits.map((e) => e.line);
}

/** `signed`'s head as the signer's prepare job fetches it, held to the compiled root keys. */
const signedHead = (root) => fetchSignedHead({ root, rootKeys: compiledRootKeys().keys });

const verifiedHead = (head) => {
  if (!head.present || head.verified !== true) throw new Refused(`\`signed\` cannot be compared with: ${inertLine(head.reason ?? head.verify_problems?.join("; "))}`);
  return head;
};

/**
 * The paths under plugins/ that differ between `sourceCommit` and the commit
 * `signed`'s catalogue was generated from. That commit is `Index-Source-Commit`
 * and not `Source-Commit`: a signer run that carried the catalogue writes its
 * own commit in the second, and the catalogue holds none of it.
 *
 * BOT-116 asks for none. A review mark the signer has not served yet and
 * `systems` on top of it would reach the signer as one change of one record,
 * and TRUST-51 takes a narrowing alone (`mayServeInPlace`): it would put the
 * served record back, and the plugin would stay offered everywhere.
 */
export function unsignedPaths({ root, sourceCommit, head = signedHead(root) }) {
  const from = trailersOf(gitText(["log", "-1", "--format=%B", verifiedHead(head).sha], { root }))["Index-Source-Commit"];
  if (!/^[0-9a-f]{40}$/.test(from ?? "")) throw new Refused("`signed`'s head names no Index-Source-Commit, so what it carries cannot be told");
  return gitText(["diff", "--name-only", "--no-renames", from, sourceCommit, "--", CATALOGUE_PATHSPEC], { root }).split("\n").filter(Boolean);
}

/**
 * Refuses unless the catalogue the signer's prepare job would build at
 * `sourceCommit` passes its gates, offers every row on the row's systems and no
 * other, and names the row's program. TRUST-51 puts a served record back where a new one may not stand in
 * its place, without failing, so the answer is read from the catalogue.
 */
export async function heldAsServed({ root, sourceCommit, rows, head = signedHead(root) }) {
  const gate = await prepareCatalogue({ root, sourceCommit, head: verifiedHead(head) });
  if (!gate.ok) throw new Refused(`the signer would not sign this catalogue: ${inertLine(gate.failures.join("; "))}`);
  const entries = new Map(gate.candidate.signed.plugins.map((p) => [p.id, p]));
  for (const row of rows) {
    const entry = entries.get(row.id);
    if (row.starts_with && entry?.starts_with !== row.starts_with) {
      throw new Refused(`${rowName(row)}: the signer would name ${entry?.starts_with ?? "no program"}, not ${row.starts_with}`);
    }
    if (!row.systems) continue;
    const release = entry?.releases.find((r) => r.version === row.version);
    const want = Object.keys(offeredArtifacts({ artifacts: { noarch: {} }, systems: row.systems })).sort().join(", ");
    const got = Object.keys(release?.artifacts ?? {}).sort().join(", ");
    if (got !== want) throw new Refused(`${rowName(row)}: the signer would offer it on ${got || "nothing"}, not on ${want} (TRUST-51)`);
  }
}

// ── the command ─────────────────────────────────────────────────────────────

const USAGE = "usage: node tools/source-systems.mjs [--gh] [--json | --rows-out FILE] | --apply FILE | --level | --served FILE";

/** One mode a run. `--gh` goes with the modes that read GitHub. */
function parseArgs(argv) {
  const args = { mode: "print", file: null, gh: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--gh") { args.gh = true; continue; }
    if (!["--json", "--rows-out", "--apply", "--level", "--served"].includes(flag)) throw new Error(`unknown argument: ${flag}\n${USAGE}`);
    if (args.mode !== "print") throw new Error(`${flag} beside --${args.mode}\n${USAGE}`);
    args.mode = flag.slice(2);
    if (["--rows-out", "--apply", "--served"].includes(flag) && !(args.file = argv[++i])) throw new Error(`${flag} takes a file\n${USAGE}`);
  }
  if (args.gh && !["print", "json", "rows-out"].includes(args.mode)) throw new Error(`--gh beside --${args.mode}, which reads no source\n${USAGE}`);
  return args;
}

async function readSources({ mode, file, gh }) {
  if (!findProbe()) throw new Error("the manifest probe is not built (bot/manifest-probe/README.md), so no source could be read");
  const rows = await survey(gh ? { fetchImpl: ghFetch } : {});
  if (mode === "json") {
    console.log(JSON.stringify(rows, null, 2));
    return;
  }
  const of = (verdict) => rows.filter((r) => r.verdict === verdict);
  console.log(`${rows.length} listed plugin(s): ${of("adds").length} would name more (${of("adds").filter((r) => r.systems).length} systems, ` +
    `${of("adds").filter((r) => r.starts_with).length} a program), ${of("none").length} have nothing to add, ${of("unread").length} could not be read. No record was written.`);
  for (const r of of("adds")) console.log(`  adds    ${r.id} ${r.version}  ${[r.systems?.join(", "), r.starts_with].filter(Boolean).join("; ")}`);
  for (const r of rows.filter((x) => x.asked)) console.log(`  asked   ${r.id} ${r.version}  ${r.asked.join(", ")}: left as it is until its author answers`);
  // `why` can hold a path out of the author's repository.
  for (const r of of("unread")) console.log(`  unread  ${r.id} ${r.version}  ${inertLine(r.why)}`);
  if (mode !== "rows-out") return;
  // Rows are what a green run with nothing to do hands on too, so an outage must not look like one.
  if (of("unread").length && !of("adds").length && !of("none").length) throw new Error("no source could be read");
  fs.writeFileSync(file, rowsText(rows));
}

async function main(argv) {
  const args = parseArgs(argv);
  const root = REPO_ROOT;
  if (args.mode === "apply") {
    for (const line of applyRows(root, readRows(args.file))) console.log(line);
  } else if (args.mode === "level") {
    const paths = unsignedPaths({ root, sourceCommit: gitText(["rev-parse", "HEAD"], { root }) });
    if (paths.length) throw new Refused(`main holds ${paths.length} change(s) under plugins/ that no signed catalogue carries (first: ${inertLine(paths[0])}); run again after the signer`);
    console.log("ok    `signed` carries everything under plugins/");
  } else if (args.mode === "served") {
    const rows = readRows(args.file);
    await heldAsServed({ root, sourceCommit: gitText(["rev-parse", "HEAD"], { root }), rows });
    console.log(`ok    the signer would serve all ${rows.length} record(s) as written`);
  } else {
    await readSources(args);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  main(process.argv.slice(2)).catch((e) => {
    // An annotation under Actions, so a refused run says why on its own page.
    console.error(`${process.env.GITHUB_ACTIONS ? "::error::" : ""}source-systems: ${e.message.replaceAll("\n", process.env.GITHUB_ACTIONS ? " " : "\n")}`);
    process.exit(e instanceof Refused ? 1 : 2);
  });
}
