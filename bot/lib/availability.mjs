// Where moderators say a listing is offered: the service's answer laid over
// `plugins/<id>/availability.json` (contract 7.10.0, B.4 and BOT-115).
//
// The `list` job of the moderation run holds the bot's token, reads
// `GET bot/availability` and hands the marks on; the `commit` job, which
// reaches no network, checks them again against its own tree and writes the
// records. The answer is the full state and not a queue, so nothing is
// acknowledged and a lost run is caught up by the next. The registry's own
// record is what is signed; the service never writes it.

import fs from "node:fs";
import path from "node:path";

import { stableStringify } from "../../tools/lib/canonical.mjs";
import { invalidId } from "../../tools/lib/ids.mjs";
import {
  AVAILABILITY_PLACES, AVAILABILITY_SCHEMA, availabilityPath, availabilityProblems, loadSources, readAvailability,
} from "../../tools/lib/sources.mjs";

/**
 * The places a client obeys. A mark for any other is not written: signed, it
 * would read as a closed plugin and be an open one. A place joins this list
 * with the client that reads it (CLIENT-108).
 */
export const ENFORCED_PLACES = Object.freeze(["steam"]);

/**
 * How far ahead of this run's clock a mark's time may be. The later decision
 * wins, so one dated next year would outlive every real one after it.
 */
export const MAX_AHEAD_MS = 5 * 60 * 1000;

/**
 * The largest handed-on list, in bytes. It travels in one environment
 * variable, and Linux refuses one of 128 KiB: past it the whole job would
 * fail to start, takedowns included.
 */
export const MAX_HANDED_BYTES = 100_000;

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * What is wrong with one mark, or null. Both jobs ask it: `list` so that
 * nothing unchecked is handed on, `commit` because it trusts no input.
 *
 * It never quotes the value it refuses. The sentence goes to the run's log,
 * where a line the service wrote could be a workflow command.
 */
export function markProblem(m, now) {
  if (!isObj(m)) return "is not an object";
  if (typeof m.id !== "string" || invalidId(m.id)) return "names no plugin id";
  if (!AVAILABILITY_PLACES.includes(m.place)) return `for ${m.id} names a place that does not exist`;
  if (!ENFORCED_PLACES.includes(m.place)) return `for ${m.id} names ${m.place}, which no client obeys yet`;
  if (m.decision === undefined) return `for ${m.id} names no decision`;
  const mark = { state: m.state, at: m.at, decision: m.decision };
  const problems = availabilityProblems({ schema: AVAILABILITY_SCHEMA, plugin_id: m.id, places: { [m.place]: mark } }, m.id);
  if (problems.length) return `for ${m.id}: ${problems.join("; ")}`;
  if (Date.parse(m.at) > now.getTime() + MAX_AHEAD_MS) return `for ${m.id} is dated in the future (${m.at})`;
  return null;
}

/** The good marks of the service's answer, `[{id, place, state, at, decision}]`, sorted, and a sentence per bad one. */
export function marksOf(body, { now = new Date() } = {}) {
  if (!Number.isSafeInteger(body?.revision)) return { marks: [], problems: ["`revision` is not a whole number"] };
  if (!isObj(body.plugins)) return { marks: [], problems: ["`plugins` is not an object"] };
  const marks = [];
  const problems = [];
  for (const id of Object.keys(body.plugins).sort()) {
    const places = body.plugins[id];
    for (const place of isObj(places) ? Object.keys(places).sort() : [undefined]) {
      const m = places?.[place];
      const mark = { id, place, state: m?.state, at: m?.at, decision: m?.decision };
      const problem = markProblem(mark, now);
      if (problem) problems.push(`a mark ${problem}`);
      else marks.push(mark);
    }
  }
  return { marks, problems };
}

/** The list as the `commit` job receives it, or nothing with a sentence. */
export function parseMarks(text) {
  if (text === undefined || text === null || String(text).trim() === "") return { list: [], problems: [] };
  try {
    const list = JSON.parse(String(text));
    return Array.isArray(list) ? { list, problems: [] } : { list: [], problems: ["the marks are not a JSON list"] };
  } catch {
    return { list: [], problems: ["the marks are not JSON"] };
  }
}

/**
 * Lay `marks` over the records of the tree at `root`, and write the records
 * that change. Per listing and place the later `at` wins, so a record that
 * was decided after the mark stays. One bad mark is named and left out; it
 * never stops the others, nor the takedowns the same run carries.
 *
 * @returns {{paths: string[], set: {id: string, place: string, state: string}[], problems: string[]}}
 */
export function applyMarks({ root, marks, now = new Date() }) {
  const report = { paths: [], set: [], problems: [] };
  const listed = new Set(loadSources(root).plugins.map((p) => p.dir));
  const docs = new Map();
  for (const m of marks) {
    const problem = markProblem(m, now);
    if (problem) { report.problems.push(`a mark ${problem}`); continue; }
    const at = `${m.id} ${m.place}`;
    if (!listed.has(m.id)) { report.problems.push(`${at}: \`main\` has no such listing`); continue; }
    if (!docs.has(m.id)) docs.set(m.id, readAvailability(root, m.id));
    const held = docs.get(m.id);
    if (held.error) { report.problems.push(`${availabilityPath(m.id)}: ${held.error}; nothing is changed for it`); continue; }
    const mark = { state: m.state, at: m.at, decision: m.decision };
    const next = {
      schema: AVAILABILITY_SCHEMA, plugin_id: m.id, places: { ...(held.doc?.places ?? {}), [m.place]: mark },
    };
    const have = held.doc?.places?.[m.place];
    if (have && stableStringify(have) === stableStringify(mark)) continue;
    if (have && Date.parse(have.at) > Date.parse(m.at)) {
      report.problems.push(`${at}: the record was decided later (${have.at}) than this mark (${m.at}) and stays`);
      continue;
    }
    docs.set(m.id, { doc: next, set: [...(held.set ?? []), { id: m.id, place: m.place, state: m.state }] });
  }
  for (const [id, { doc, set }] of docs) {
    if (!set) continue;
    const rel = availabilityPath(id);
    const file = path.join(root, ...rel.split("/"));
    // Beside the record and then over it, so that a write that fails half way
    // leaves the record it found.
    const fresh = `${file}.new`;
    try {
      fs.writeFileSync(fresh, stableStringify(doc));
      fs.renameSync(fresh, file);
    } catch (e) {
      try { fs.rmSync(fresh, { force: true }); } catch { /* not a file of ours, and no reason to fail the run */ }
      report.problems.push(`${rel} could not be written (${e.code ?? "no code"}); it stays as it is`);
      continue;
    }
    report.set.push(...set);
    report.paths.push(rel);
  }
  report.paths.sort();
  return report;
}
