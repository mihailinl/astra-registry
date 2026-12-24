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
import {
  AVAILABILITY_PLACES, AVAILABILITY_SCHEMA, AVAILABILITY_STATES, availabilityPath, availabilityProblems, loadSources, readAvailability,
} from "../../tools/lib/sources.mjs";

/**
 * The places a client obeys. A mark for any other is not written: signed, it
 * would read as a closed plugin and be an open one. A place joins this list
 * with the client that reads it (CLIENT-108).
 */
export const ENFORCED_PLACES = Object.freeze(["steam"]);

/**
 * The largest handed-on list, in characters. It travels in one environment
 * variable, and Linux refuses one of 128 KiB: past it the whole job would
 * fail to start, takedowns included.
 */
export const MAX_HANDED_CHARS = 100_000;

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** `[{id, place, state, at, decision}]` out of the service's answer, sorted, and what was wrong with it. */
export function marksOf(body) {
  if (!isObj(body?.plugins)) return { marks: [], problems: ["`plugins` is not an object"] };
  const marks = [];
  const problems = [];
  for (const id of Object.keys(body.plugins).sort()) {
    const places = body.plugins[id];
    if (!isObj(places)) { problems.push(`${id} is not an object of places`); continue; }
    for (const place of Object.keys(places).sort()) {
      const m = places[place];
      marks.push({ id, place, state: m?.state, at: m?.at, decision: m?.decision });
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
  } catch (e) {
    return { list: [], problems: [`the marks are not JSON (${e.message})`] };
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
export function applyMarks({ root, marks }) {
  const report = { paths: [], set: [], problems: [] };
  const listed = new Set(loadSources(root).plugins.map((p) => p.dir));
  const docs = new Map();
  for (const m of marks) {
    const at = `${m?.id} ${m?.place}`;
    if (!listed.has(m?.id)) { report.problems.push(`${at}: \`main\` has no such listing`); continue; }
    if (!AVAILABILITY_PLACES.includes(m.place) || !ENFORCED_PLACES.includes(m.place)) {
      report.problems.push(`${at}: no client obeys this place yet`);
      continue;
    }
    if (!AVAILABILITY_STATES.includes(m.state)) { report.problems.push(`${at}: ${JSON.stringify(m.state)} is not a state`); continue; }
    if (!docs.has(m.id)) docs.set(m.id, readAvailability(root, m.id));
    const held = docs.get(m.id);
    if (held.error) { report.problems.push(`${availabilityPath(m.id)}: ${held.error}; nothing is changed for it`); continue; }
    const mark = { state: m.state, at: m.at, decision: m.decision };
    const next = {
      schema: AVAILABILITY_SCHEMA, plugin_id: m.id, places: { ...(held.doc?.places ?? {}), [m.place]: mark },
    };
    const problems = m.decision === undefined ? ["the mark names no decision"] : availabilityProblems(next, m.id);
    if (problems.length) { report.problems.push(`${at}: ${problems.join("; ")}`); continue; }
    const have = held.doc?.places?.[m.place];
    if (have && stableStringify(have) === stableStringify(mark)) continue;
    if (have && Date.parse(have.at) > Date.parse(m.at)) {
      report.problems.push(`${at}: the record was decided later (${have.at}) than this mark (${m.at}) and stays`);
      continue;
    }
    docs.set(m.id, { doc: next, changed: true });
    report.set.push({ id: m.id, place: m.place, state: m.state });
  }
  for (const [id, { doc, changed }] of docs) {
    if (!changed) continue;
    const rel = availabilityPath(id);
    fs.writeFileSync(path.join(root, ...rel.split("/")), stableStringify(doc));
    report.paths.push(rel);
  }
  report.paths.sort();
  return report;
}
