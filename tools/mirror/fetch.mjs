// One complete signed set, read from one catalogue host (contract ROLL-65 (b)).
//
// The host switches its documents one after another, so a reader that takes
// whatever it is given can end up holding the new catalogue beside the old
// withdrawal list. `served.json` (SERVE-109) is what tells the two apart: it
// names the four documents by hash, and a set is complete when all four and
// every asset are the bytes that ONE read of it names. Nothing here decides
// whether the set may be published: the witness is unsigned, and what a client
// may be served is decided from the signatures, in decide.mjs.
//
// Never two hosts in one set. Each host switches on its own, so a catalogue
// from one and a list from the other is a set nobody published.

import crypto from "node:crypto";

import { assetMismatch, namedAssets } from "../lib/catalogue-assets.mjs";
import { HARD_MAX_SIGNED_DOCUMENT_BYTES } from "../lib/signed-shape.mjs";
import {
  CATALOGUE_HOSTS, SERVED_JSON_PATH, fetchFailed, fetchOne, fetchWitness, isArmedGateRefusal, readWitness,
} from "../served-set/host-vs-signed.mjs";
import { SIGNED_FILES, inertLine } from "../signer/signed.mjs";

/** Why a host gave no complete set. Fixed words, so a log and a test name the same thing. */
export const FETCH_CODES = Object.freeze({
  /** Missing, unreadable, too old, or from the future (SERVE-109). */
  witness: "MIRROR_WITNESS_UNUSABLE",
  /** Readable, and it does not name the whole set. */
  partial: "MIRROR_WITNESS_NOT_A_COMPLETE_SET",
  /** A document that is not the bytes or the serial the witness names. */
  document: "MIRROR_DOCUMENT_NOT_THE_WITNESSED_ONE",
  /** An asset that is not the bytes the catalogue names. */
  asset: "MIRROR_ASSET_NOT_THE_NAMED_ONE",
});

const HEX64 = /^[0-9a-f]{64}$/;
const HEX40 = /^[0-9a-f]{40}$/;
/** Assets are small and there can be hundreds; one at a time would outlast the witness. */
const ASSETS_AT_ONCE = 8;

const sha256 = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const incomplete = (host, code, why) => ({ ok: false, host, code, why: `${host}: ${inertLine(why)}` });

/** A 200's body as bytes, given up on as soon as it passes `cap`: the host's word for a size is not a bound. */
const bytesUpTo = (cap) => async (res) => {
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body ?? []) {
    total += chunk.length;
    if (total > cap) throw new Error(`more than ${cap} bytes`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
};

async function fetchBytes({ host, rel, cap, fetchImpl }) {
  const url = new URL(rel, `https://${host}/`).toString();
  try {
    return await fetchOne({ url, fetchImpl, read: bytesUpTo(cap) });
  } catch (e) {
    return fetchFailed(url, e);
  }
}

/**
 * Why a witness does not name the whole set, or null.
 *
 * A service from before contract 7.7.0 writes none of these members, and one
 * that cannot name something it serves writes null for it. Both are honest
 * answers and both mean there is nothing here to mirror, so the reason says
 * that and not that the file is malformed.
 */
export function wholeSetProblem(doc) {
  const absent = ["trust", "revocations", "root", "source_commit", "index_source_commit"].filter((m) => (doc[m] ?? null) === null);
  if (absent.length) {
    return `${SERVED_JSON_PATH} is not a complete set: ${absent.join(", ")} missing or null, and a service since contract ` +
      "7.7.0 names each of them while it serves a whole set (SERVE-109)";
  }
  for (const name of ["trust", "revocations"]) {
    const m = doc[name];
    if (!Number.isSafeInteger(m?.serial) || m.serial < 0 || !HEX64.test(String(m.sha256))) {
      return `${SERVED_JSON_PATH}'s ${name} is not {serial: a whole number, sha256: 64 lowercase hex} (Table 5-N)`;
    }
  }
  if (!HEX64.test(String(doc.root?.sha256))) return `${SERVED_JSON_PATH}'s root is not {sha256: 64 lowercase hex} (Table 5-N)`;
  for (const name of ["source_commit", "index_source_commit"]) {
    if (typeof doc[name] !== "string" || !HEX40.test(doc[name])) return `${SERVED_JSON_PATH}'s ${name} is not 40 lowercase hex (Table 5-N)`;
  }
  return null;
}

/** Every asset file the catalogue names, held to its name and size, or `{problem}`. */
async function fetchAssets({ host, index, fetchImpl }) {
  // Names and sizes come from a catalogue nobody has verified yet. The path
  // grammar keeps every request under registry/v1/assets/ on this host, and
  // `namedAssets` holds each size and their total to what one catalogue may name.
  const { assets, problems } = namedAssets(index);
  if (problems.length) return { problem: problems[0] };
  const files = new Map();
  let problem = null;
  const queue = [...assets];
  const worker = async () => {
    for (let a = queue.shift(); a && !problem; a = queue.shift()) {
      const got = await fetchBytes({ host, rel: a.rel, cap: a.size, fetchImpl });
      const why = got.ok ? assetMismatch(a, got.body) : `${a.rel} could not be read (${got.error})`;
      if (why) problem ??= why;
      else files.set(a.rel, got.body);
    }
  };
  await Promise.all(Array.from({ length: ASSETS_AT_ONCE }, worker));
  return problem ? { problem } : { files };
}

/**
 * The set one host serves now, or why it is not complete.
 *
 * The witness is read first, so a switch that happens while the rest is read
 * shows up as a document that is not the witnessed one, and never as a mixed
 * set that looks whole.
 *
 * @param {{host: string, fetchImpl?: typeof fetch, clock?: () => Date}} o
 * @returns {Promise<{ok: true, host: string, witness: object, documents: Record<string, Buffer>, assets: Map<string, Buffer>}
 *   | {ok: false, host: string, code: string, why: string}>}
 */
export async function completeSet({ host, fetchImpl = fetch, clock = () => new Date() }) {
  const { doc: witness, message } = readWitness(await fetchWitness({ host, fetchImpl, clock }));
  if (!witness) return incomplete(host, FETCH_CODES.witness, `${SERVED_JSON_PATH} ${message}`);
  const partial = wholeSetProblem(witness);
  if (partial) return incomplete(host, FETCH_CODES.partial, partial);

  const documents = {};
  let index = null;
  for (const [name, rel] of Object.entries(SIGNED_FILES)) {
    const got = await fetchBytes({ host, rel, cap: HARD_MAX_SIGNED_DOCUMENT_BYTES, fetchImpl });
    if (!got.ok) {
      const gate = name === "index" && isArmedGateRefusal(got, host)
        ? "; the host asks for a ticket (INV-30), which it must not do while Pages publishes the same bytes (ROLL-65 (f))"
        : "";
      return incomplete(host, FETCH_CODES.document, `${rel} could not be read (${got.error})${gate}`);
    }
    if (sha256(got.body) !== witness[name].sha256) {
      return incomplete(host, FETCH_CODES.document, `${rel} is not the bytes ${SERVED_JSON_PATH} names`);
    }
    if (name !== "root") {
      let doc;
      try {
        doc = JSON.parse(got.body.toString("utf8"));
      } catch (e) {
        return incomplete(host, FETCH_CODES.document, `${rel} is not JSON (${e.message})`);
      }
      if (doc?.signed?.serial !== witness[name].serial) {
        return incomplete(host, FETCH_CODES.document,
          `${rel} states serial ${JSON.stringify(doc?.signed?.serial)}, and ${SERVED_JSON_PATH} names ${witness[name].serial}`);
      }
      if (name === "index") index = doc;
    }
    documents[name] = got.body;
  }

  const { files, problem } = await fetchAssets({ host, index, fetchImpl });
  if (problem) return incomplete(host, FETCH_CODES.asset, problem);
  return { ok: true, host, witness, documents, assets: files };
}

/**
 * The first host's complete set, in DEC-18's order; the next host only when
 * the one before it gave none, and then everything from that host.
 *
 * @param {{hosts?: readonly string[], fetchImpl?: typeof fetch, clock?: () => Date}} o
 * @returns {Promise<{set: object|null, incomplete: {host: string, code: string, why: string}[]}>}
 */
export async function firstCompleteSet({ hosts = CATALOGUE_HOSTS, fetchImpl = fetch, clock } = {}) {
  const without = [];
  for (const host of hosts) {
    const got = await completeSet({ host, fetchImpl, clock });
    if (got.ok) return { set: got, incomplete: without };
    without.push(got);
  }
  return { set: null, incomplete: without };
}
