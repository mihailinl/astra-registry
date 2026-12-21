#!/usr/bin/env node
// The key-holding job's two acts: sign, and commit (contract 6.48.0: the one
// script `sign.yml`'s `publish` job runs, a trust-root file with everything it
// loads).
//
//     node tools/signer/run.mjs --step sign   --source-commit <sha> --workflow-sha <GITHUB_WORKFLOW_SHA> --prepared <dir> --out dist/signed --record record.json [--event <GITHUB_EVENT_NAME>]
//     node tools/signer/run.mjs --step commit --record record.json --tree dist/signed
//
// `--prepared` is the directory the `prepare` job's artifact was downloaded
// into, outside the checkout: the unsigned catalogue and its assets, the
// unsigned withdrawal list, and the verdict of the checks on each, which
// tools/signer/prepare.mjs built and ran in a job that holds no secret. It is
// read as data (`readPrepared`, tools/signer/signed.mjs): a document is signed
// only on its `pass`; the list's content is root's own build from
// tools/revocations/* at the Source-Commit (`rootListAt`), held to its shape,
// and the catalogue is held to `max_index_bytes` and root's 16 MiB bound, with root code alone; and the serials, trust.json and
// root.json come from git at the Source-Commit, trust.json held to the
// compiled root keys. This file loads no check of its own beyond those
// (contract 6.48.0's TRUST-31: the trust root is what this job loads). Pages
// is assembled by tools/signer/prepare.mjs's `--step pages`, in the `pages`
// job, which holds no key either.
//
// `--step sign` also takes `--test-key <[published_id=]test_key_id>`, repeatable,
// which signs with the throwaway keys in tools/testkeys/ instead of the
// environment's. It is how RC-R2-5's ROLL-60 rehearsal fixtures are produced —
// see `testKeySigners` below for the three guards on it.
//
// `tools/signer/{signed,verdict-read,key-window,git}.mjs` decide; this file is
// the only root file under `tools/signer/` that DOES anything — it holds the
// key for the length of one function, writes files, makes a commit and
// pushes it. The split
// is RC-R1-1's and it is kept here for the reason that module header gives: a
// rule inside a workflow step is a rule with no test, and every rule below
// decides what a stranger's daemon is served.
//
// **Why this is not three heredocs in `sign.yml`.** The same argument
// `tools/served-set/` makes for the comparisons, one step further along: the
// steps below run with `contents: write` and the index signing key, against
// `signed`, with no way to take a commit back. `--step sign` is exercised
// against a fixture tree and the committed TEST keys in
// `tools/selftest/signer-run.mjs`, including the refusal that matters most —
// SERVE-95's, below — and none of that is possible over a shell block.
//
// ── SERVE-95, and why it is here rather than in the plan ───────────────────
//
// `refusesDroppedKey` (key-window.mjs) asks whether every document about to be
// committed verifies under the trust.json committed BESIDE it. It is asked
// here, after the documents are assembled and before anything is written,
// because it is the only question in the run whose answer depends on all four
// files at once: a carried catalogue is byte-perfect, its signature is a real
// signature by a key that was trusted when it was made, and it is wrong only
// relative to the file next to it. `planRun` never sees a key and cannot ask
// it; a workflow step could ask it and could also be edited to skip it.
//
// A document that fails it does not get carried, or re-signed, or dropped: the
// run commits NOTHING. D2 puts all four documents in one commit, so there is no
// half of this commit that is safe to make, and SERVE-91 would refuse the whole
// thing at the client anyway — leaving the repair unlanded and the old bytes
// served, which is the failure D10 step 4 exists to prevent.

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { cleanEnv } from "../lib/git-env.mjs";
import { fileURLToPath, pathToFileURL } from "node:url";

import { TRUST_SCHEMA, indexSignersFromEnv, publicKeyFromBase64, verifyEnvelope } from "../../bot/lib/sign.mjs";
import { compiledRootKeys } from "../../bot/lib/roots.mjs";
import { TEST_ROOTS, loadTestRoot } from "../lib/test-keys.mjs";
import { signIndex } from "../../bot/sign-index.mjs";
import { signRevocations } from "../sign-revocations.mjs";
import { catalogueStringify, stableStringify } from "../lib/canonical.mjs";
import {
  ASSETS_DIR, ASSETS_TOTAL_MAX_BYTES, HARD_MAX_SIGNED_DOCUMENT_BYTES, indexBudgetText,
} from "../lib/signed-shape.mjs";
// One spelling of the trailer grammar and of the receipt's name, shared with
// SERVE-90's check (tools/served-set/provenance.mjs) through trailers.mjs.
import { receiptName, trailersOf } from "./trailers.mjs";
import { blobAt, blobRawAt, gitMaybe, gitText } from "./git.mjs";
import {
  DOCUMENT_DOMAINS, keyPlan, readDelegationTimes, refusesDroppedKey, retirementRecordAt, trustAtCommit,
} from "./key-window.mjs";
import {
  SIGNED_BRANCH, SIGNED_FILES, assetNameProblem, carryAlert, copiesAt, fallbackAlert, fallbackFor, fetchSignedHead, headAssetFiles,
  indexSizeVerdict, maxIndexBytes, trustedHead, withHeadVerdict,
  planSigning, inertLine, readPrepared, readTree, recordStringProblems, resignAfterHoursFor,
} from "./signed.mjs";
import { askVerdicts, fetchVerdict, verdictHold } from "./verdict-read.mjs";

/** This checkout, the one the deployment rule approved: where the signer runs from, never the tree it signs. */
const REPO_ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));

/** Root's one hard-coded bound on a signed document (a memory-safety bound, not a policy); spelt in tools/lib/signed-shape.mjs. */
export { HARD_MAX_SIGNED_DOCUMENT_BYTES };

/**
 * D2's trailers, in the order they are written: `Source-Commit`, `Run`, `Signer`, `Index-Source-Commit`, and (contract
 * 6.56.0, SERVE-50) `Built-From`, the same `main` commit as `Index-Source-Commit` under the name the plugins service reads.
 */
export const SIGNER_TRAILER = "sign.yml";

/** The verdict codes this run can report. Fixed, because the channel refuses a sentence. */
export const CODES = {
  carry: { index: "SIGNER_CARRIED_INDEX", revocations: "SIGNER_CARRIED_REVOCATIONS" },
  blocked: "SIGNER_BLOCKED",
  droppedKey: "SIGNER_TRUST_REFUSED_DOCUMENT",
  notIJson: "SIGNER_DOCUMENT_NOT_IJSON",
  noKey: "SIGNER_NO_INDEX_KEY",
  pushRace: "SIGNER_PUSH_RACE",
  siteRender: "SIGNER_SITE_RENDER_FAILED",
  // The catalogue this run published GREW and is past 70% of its ceiling
  // (tools/lib/signed-shape.mjs's line; tools/lib/index-budget.mjs says why). A page, because from contract 3.0.0 no
  // moderator reads a listing before it is signed, and SERVE-49's carry is the
  // next thing anybody would otherwise hear.
  nearCap: "SIGNER_INDEX_NEAR_CAP",
  // BOT-109 and TRUST-49: an asset file this run would commit whose bytes are
  // not the sha256 its name is, or a head whose asset files cannot be read.
  // SERVE-115 would refuse the whole `signed` commit, so nothing commits. (A
  // catalogue naming files over a cap or missing is the prepare job's check,
  // and its catalogue is carried.)
  assets: "SIGNER_ASSET_REFUSED",
};

const rfc3339 = (d) => new Date(d).toISOString().replace(/\.\d{3}Z$/, "Z");

/**
 * Sign one document with the keys its window allows, or say why not.
 *
 * Kept apart from the loop below so the "no key may sign this" branch is one
 * decision rather than two copies of it. It is not a theoretical branch: it is
 * the state of every run in the seven hours after a rotation's delegating
 * commit (SERVE-30), for the catalogue alone.
 */
function signDocument({ name, candidate, signers, now }) {
  const issuedAt = new Date(now);
  return name === "index"
    ? signIndex(candidate, { signers, issuedAt })
    : signRevocations(candidate, { signers, issuedAt });
}

/**
 * Why a trust.json is not one the key job may plan keys from, or null: a
 * compiled root key signed it (TRUST-3), its serial is a whole number not
 * below the head trust.json's (a replayed older delegation), at the head's
 * serial its `signed` is the head's (two delegations under one serial, which
 * clients cannot order; the root ceremony re-signs the same `signed` under a
 * new root key at the same serial, so the signatures may differ), and its
 * `expires_at` is after `now` (an expired delegation every client refuses).
 *
 * @param {object} doc
 * @param {{rootKeys: object[], headTrust: object|null, now: string}} o
 */
export function trustProblem(doc, { rootKeys, headTrust, now }) {
  const anchored = verifyEnvelope(doc, TRUST_SCHEMA, rootKeys);
  if (!anchored.ok) {
    return `it is not signed by a root key (${anchored.reason}; it offers ${anchored.offered.map(inertLine).join(", ") || "no signature"})`;
  }
  const serial = doc.signed?.serial;
  if (!Number.isSafeInteger(serial) || serial < 0) return `its serial ${inertLine(JSON.stringify(serial))} is not a whole number`;
  const headSerial = headTrust?.signed?.serial;
  if (Number.isSafeInteger(headSerial) && serial < headSerial) {
    return `its serial ${serial} is below the ${headSerial} of the trust.json \`signed\` serves`;
  }
  if (Number.isSafeInteger(headSerial) && serial === headSerial && stableStringify(doc.signed) !== stableStringify(headTrust.signed)) {
    return `it states the serial ${serial} of the trust.json \`signed\` serves, with another \`signed\``;
  }
  const expires = Date.parse(doc.signed?.expires_at);
  if (!(expires > Date.parse(now))) return `it expires at ${inertLine(String(doc.signed?.expires_at))}, not after ${now}`;
  return null;
}

/**
 * The whole of `--step sign`, as a value.
 *
 * Takes its signers as an argument rather than reading the environment, so the
 * suite can run every branch of it with the committed TEST keys and no secret
 * anywhere near the process.
 *
 * @param {object} o
 * @param {string} o.root
 * @param {string} o.sourceCommit  main's head at run start
 * @param {object} o.head          from fetchSignedHead
 * @param {string} o.now           RFC 3339
 * @param {{key_id: string}[]} o.available
 * @param {Map<string,string>} [o.delegatedAt]
 * @param {number} [o.resignAfterHours]
 * @param {number} [o.limit]
 * @param {"lines"|"indented"} [o.indexLayout]  the catalogue's bytes: `lines`
 *   (catalogueStringify), or `indented` for the rehearsal cuts that live
 *   canaries serve byte for byte (tools/testkeys/make-rehearsal-r2.mjs)
 * @param {object|null} [o.verdict]  `askVerdicts`' answer (verdict-read.mjs). Null or
 *   `live` signs as before; `hold` signs the withdrawal list alone and keeps
 *   everything else at `signed`'s head; `refuse` is never planned
 * @param {object} o.prepared  the prepare job's catalogue and, as its `list`,
 *   its withdrawal list: `readPrepared`'s answer (signed.mjs), or
 *   prepare.mjs's `prepareDocuments` in a suite. Read as data; never a serial
 *   root does not recount, or a time
 * @param {{key_id: string, publicKey: import("node:crypto").KeyObject}[]} [o.rootKeys]  what the
 *   trust.json must be signed by: the compiled roots (bot/lib/roots.mjs); a `--test-key` run and
 *   the suites pass the TEST roots (`testRootKeys`)
 */
export async function signRun({
  root,
  sourceCommit,
  head,
  now,
  available,
  delegatedAt = new Map(),
  resignAfterHours,
  limit,
  indexLayout = "lines",
  verdict = null,
  prepared,
  rootKeys = compiledRootKeys().keys,
}) {
  if (!prepared || typeof prepared.ok !== "boolean") {
    throw new Error("signRun takes the prepare job's catalogue (readPrepared); root code never builds one");
  }
  // TRUST-31 (contract 6.43.0): with no verdict to read, a changed trust.json
  // is kept at `signed`'s head like the rest, so the keys are planned, and the
  // documents verified, against the trust.json this commit will actually hold.
  let hold = verdictHold(verdict);
  // `signed`'s head, verified once against the root keys (signed.mjs,
  // `withHeadVerdict`): any writer can fast-forward `signed`, so every floor,
  // comparison, trust.json and key history below is read from `trusted`, and
  // a head that does not verify is only ever carried as it is.
  head = withHeadVerdict(head, { rootKeys });
  const trusted = trustedHead(head);
  const unverifiedAlerts = head?.present && !head.verified
    ? [`UNVERIFIED \`signed\` HEAD ${String(head.sha).slice(0, 12)}: ${(head.verify_problems ?? []).map(inertLine).join("; ")}. ` +
      "Nothing at it is a floor, a trust.json or a list root plans from or re-signs; a document that cannot be " +
      "signed this run carries its bytes as they are, and the service refuses them."]
    : [];
  // The key history (`delegatedAt`) is still read from an unverified head:
  // all it decides is SERVE-30's seven hours, and without it no key but the
  // bootstrap one could sign the catalogue again until `signed` is reset, so
  // withdrawals would stop with it.
  const keptTrust = hold !== null && copiesAt({ root, sourceCommit, head: trusted, hold }).trust.decision === "held";
  const headTrust = trusted.present ? trusted.documents.trust : null;
  let candidateTrust = keptTrust ? headTrust : trustAtCommit({ root, sha: sourceCommit });
  if (candidateTrust === null) {
    throw new Error(
      `main@${sourceCommit.slice(0, 12)} has no ${SIGNED_FILES.trust}. Every document in a \`signed\` commit is ` +
      `verified against the trust.json committed beside it (SERVE-95), so there is nothing to sign against.`,
    );
  }
  // The keys below are planned from this trust.json, so it is held to root's
  // checks first (`trustProblem`): a compiled root key signed it, its serial
  // does not go below the head's, and it has not expired. Until these checks
  // a trust.json was only ever verified by clients, so one no root signed
  // could steer which index key signs and be committed beside the documents
  // for every client to refuse (SERVE-91). One that fails is not published:
  // the run plans from `signed`'s own trust.json, which passed when it was
  // committed, and signs the withdrawal list alone, as a run whose TRUST-31
  // verdict cannot be read does, so the list still goes out.
  const problem = trustProblem(candidateTrust, { rootKeys, headTrust: keptTrust ? null : headTrust, now });
  if (problem) {
    const fallbackProblem = headTrust
      ? trustProblem(headTrust, { rootKeys, headTrust: null, now })
      : head?.present ? "`signed`'s head is not verified" : "`signed` has no trust.json";
    if (keptTrust || fallbackProblem) {
      throw new Error(
        `the ${SIGNED_FILES.trust} this commit would hold (${keptTrust ? `\`signed\`'s head, kept` : `main@${sourceCommit.slice(0, 12)}`}) ` +
        `fails root's check: ${problem}${keptTrust ? "" : `, and \`signed\`'s own cannot stand in for it (${fallbackProblem})`}. ` +
        "No key is planned from it and nothing is signed: every client refuses a `signed` commit whose trust.json " +
        "no root signed (SERVE-91).",
      );
    }
    hold = `the ${SIGNED_FILES.trust} at main@${sourceCommit.slice(0, 12)} fails root's check (${problem}); it is not ` +
      `published, the keys are planned from \`signed\`'s trust.json, and only the withdrawal list may be signed` +
      `${hold ? `; and ${hold}` : ""}`;
    candidateTrust = headTrust;
  }

  // D10, decided: a dropped key is a planned retirement only when the
  // Source-Commit's own record names it (key-window.mjs); read at the same
  // commit as the trust.json that drops it, never from a working tree.
  const retirements = retirementRecordAt({ root, sha: sourceCommit });
  const keys = keyPlan({ candidateTrust, headTrust, delegatedAt, now, available, retirements });
  // The cap on the signed catalogue's bytes: policy/limits.json's
  // `max_index_bytes`, the one knob the signer, root and the plugins service
  // all read (contract 6.56.0), and never above HARD_MAX_SIGNED_DOCUMENT_BYTES,
  // the one number spelt here in root code because the policy file is not root
  // (contract 6.48.0's review, F2): a policy edit that raised the knob past what
  // any machine should hold would otherwise sign it. What a client can read is
  // `tools/validate.mjs`'s bound on the knob (4 MiB), the prepare job's check.
  // A policy file that cannot be read carries the catalogue and still signs the
  // list.
  let cap = HARD_MAX_SIGNED_DOCUMENT_BYTES;
  let capProblem = null;
  try {
    cap = Math.min(limit ?? maxIndexBytes(), HARD_MAX_SIGNED_DOCUMENT_BYTES);
  } catch (e) {
    capProblem = `the catalogue's cap cannot be read from policy/limits.json (${inertLine(e?.message ?? e)})`;
  }
  const plan = planSigning({
    root,
    sourceCommit,
    head,
    now,
    catalogue: prepared,
    list: prepared.list,
    resignAfterHours,
    carryCatalogueAllowed: keys.carryCatalogueAllowed,
    hold,
  });

  const alerts = [...unverifiedAlerts, ...plan.alerts];
  const refusals = [...plan.refusals];
  const codes = [];
  const notes = [...plan.notes, ...keys.notes];
  const documents = {};

  for (const name of ["index", "revocations"]) {
    const decided = plan.documents[name];
    const file = SIGNED_FILES[name];

    if (decided.decision === "blocked") {
      // Recorded, not skipped. The first spelling of this left `documents`
      // without the entry, and the run's own summary line then printed
      // `catalogue 2 (undefined)` for the one outcome a reader most needs
      // named — found by running the CLI end to end against a fixture whose
      // catalogue would not build, which is the only way it shows.
      documents[name] = { decision: "blocked", serial: decided.serial, bytes: null, doc: null };
      codes.push(CODES.blocked);
      continue;
    }

    if (decided.decision === "carry" || decided.decision === "unchanged") {
      documents[name] = {
        decision: decided.decision,
        serial: decided.serial,
        bytes: decided.bytes,
        doc: JSON.parse(decided.bytes),
      };
      if (decided.decision === "carry") codes.push(CODES.carry[name]);
      continue;
    }

    // A document this run may not sign, or signed past what a client accepts:
    // the head's exact bytes with an alert, or, with nothing to carry, no
    // commit at all. One decision for both reasons.
    // The decision is signed.mjs's (`fallbackFor`), as for a failed gate: a
    // list whose candidate cannot be signed is the head's content re-signed,
    // once, unless that is what just failed; a catalogue is carried.
    const carryOrBlock = (reason, extra = [], { resignHead = name === "revocations" && !decided.fallback } = {}) => {
      const fb = fallbackFor({
        name, file, head, reasons: [reason], now, serial: decided.serial, resignHead, resignAfterHours,
        carryAllowed: name === "index" ? keys.carryCatalogueAllowed : true,
      });
      if (fb.decision === "resign") {
        try {
          const signed = signDocument({ name, candidate: fb.candidate, signers: keys[name].signers, now });
          documents[name] = { decision: "resign", serial: fb.serial, bytes: stableStringify(signed), doc: signed, signed_by: keys[name].signers.map((s) => s.key_id) };
          codes.push(CODES.carry[name], ...extra);
          alerts.push(fallbackAlert(fb));
          return;
        } catch (e) {
          carryOrBlock(`${reason}; and the head's list could not be re-signed (${inertLine(e?.message ?? e)})`, extra, { resignHead: false });
          return;
        }
      }
      if (fb.decision === "carry") {
        documents[name] = { decision: "carry", serial: fb.serial, bytes: fb.bytes, doc: head.documents[name] };
        codes.push(CODES.carry[name], ...extra);
        alerts.push(fb.fallback ? fallbackAlert(fb) : carryAlert(fb));
      } else {
        documents[name] = { decision: "blocked", serial: decided.serial, bytes: null, doc: null };
        codes.push(CODES.blocked, ...extra);
        refusals.push(
          `BLOCKED ${file}: ${reason}, and there is nothing to carry. A \`signed\` commit holds all four ` +
          `documents (D2), so the run commits nothing.`,
        );
      }
    };

    // Everything below reads the candidate, which for the catalogue the
    // prepare job shaped: any throw in it is that document's refusal, carried
    // or blocked, and never a run that takes the other document down with it
    // (contract 6.48.0's review: the withdrawal list always goes out).
    const signOne = () => {
      // `changed` or `resign`: this run signs it, if a key may. Whether the
      // asset files its members name are there, within their caps, is the
      // prepare job's check (BOT-109), in the verdict `readPrepared` read.
      const signers = keys[name].signers;
      if (signers.length === 0) {
        carryOrBlock(keys[name].refused ?? "no index key may sign this document", [CODES.noKey]);
        return;
      }

      if (name === "index" && capProblem) {
        carryOrBlock(capProblem);
        return;
      }
      // Signing and its canonical bytes can refuse a value (contract 6.48.0's
      // review, F1); that refusal is this document's, carried or blocked like
      // any other, and never a throw that takes the other document with it.
      // The catalogue one member per line, with no indentation (2026-11-22,
      // policy/limits.json max_index_bytes_note): the signature is over jcs of
      // `signed`, so whitespace is never signed, and it was 10 % of a document
      // every client refuses over 1 MiB.
      let signed;
      let bytes;
      try {
        signed = signDocument({ name, candidate: decided.candidate, signers, now });
        bytes = name === "index" && indexLayout !== "indented" ? catalogueStringify(signed) : stableStringify(signed);
      } catch (e) {
        carryOrBlock(`${file} could not be signed as built (${inertLine(e?.message ?? e)})`);
        return;
      }

      // SERVE-49 on the bytes a client receives (ops couplings 155). These are
      // the bytes `writeTree` puts on `signed`, the service holds to the same
      // `max_index_bytes`, and a client refuses over its own: 4 MiB since Astra
      // 0.2.8, 1,048,576 before, which the legacy alert below keeps in view.
      // The plan's gate
      // measured the generator's output, which is short of them by
      // `issued_at`, `expires_at` and every signature (239 bytes with one signer
      // at serial 54), so a catalogue a few hundred bytes under the cap passed
      // it and was served past it. Measured here, after signing, it is exact
      // for any number of signers and any key id.
      if (name === "index") {
        const size = indexSizeVerdict(Buffer.byteLength(bytes, "utf8"), cap, "signed");
        if (!size.ok) {
          carryOrBlock(size.message);
          return;
        }
        // The schema is the prepare job's check, on the catalogue signed with
        // a throwaway key (tools/signer/prepare.mjs): its verdict was `pass`,
        // and `readPrepared` held the envelope, the serial and every value to
        // what root can sign. The size ceiling above is root's own.
      }

      documents[name] = {
        decision: decided.decision,
        serial: decided.serial,
        bytes,
        doc: signed,
        signed_by: signers.map((s) => s.key_id),
      };
      // The head's list re-signed as served (`fallbackFor`): published, and red.
      if (decided.fallback) codes.push(CODES.carry[name]);
    };
    try {
      signOne();
    } catch (e) {
      carryOrBlock(`${file} could not be judged as built (${inertLine(e?.message ?? e)})`);
    }
  }

  // D2: trust.json and root.json are byte copies from the Source-Commit's tree
  // (TRUST-3). Copied, never regenerated and never re-signed here — the root
  // layer is an offline ceremony and this job holds no root key.
  for (const name of ["trust", "root"]) {
    if (plan.copies[name]?.decision === "held") {
      documents[name] = {
        decision: "held", serial: null, bytes: head.bytes[name], doc: null,
        raw: blobRawAt({ root, ref: head.sha, path: SIGNED_FILES[name] }),
      };
      continue;
    }
    const bytes = blobAt({ root, ref: sourceCommit, path: SIGNED_FILES[name] });
    if (bytes === null) {
      documents[name] = { decision: "blocked", serial: null, bytes: null, doc: null };
      codes.push(CODES.blocked);
      refusals.push(
        `BLOCKED ${SIGNED_FILES[name]}: main@${sourceCommit.slice(0, 12)} does not have it, and a \`signed\` ` +
        `commit holds all four documents (D2).`,
      );
      continue;
    }
    documents[name] = {
      decision: "copied", serial: null, bytes, doc: null,
      raw: blobRawAt({ root, ref: sourceCommit, path: SIGNED_FILES[name] }),
    };
  }

  // BOT-109: the asset files of the catalogue this commit carries, whatever
  // its decision, because a `signed` commit is a fresh tree of exactly what is
  // listed here (`buildSignedCommit`) and SERVE-115 refuses a commit whose
  // catalogue names a file it does not hold. A signed candidate's files are
  // the prepare job's (checked there against the members, and here against
  // their names by `readPrepared`); a carried or unchanged catalogue's are the
  // `signed` head's own directory, the files it was published with. Every
  // file is held once more to its name, its sha256, as it is committed.
  let assetFiles = {};
  if (documents.index?.doc) {
    const fromArtifact = documents.index.decision === "changed" || documents.index.decision === "resign";
    try {
      assetFiles = fromArtifact
        ? Object.fromEntries(plan.gates.index.assets ?? [])
        : (head?.present && head.sha ? headAssetFiles({ root, sha: head.sha }) : {});
    } catch (e) {
      assetFiles = null;
      codes.push(CODES.assets);
      refusals.push(`BLOCKED ${ASSETS_DIR}/: ${inertLine(e?.message ?? e)} (BOT-109), so the run commits nothing.`);
    }
    const misnamed = Object.entries(assetFiles ?? {}).filter(([rel, bytes]) => assetNameProblem(rel, bytes)).map(([rel]) => rel);
    if (misnamed.length) {
      codes.push(CODES.assets);
      for (const rel of misnamed.slice(0, 8)) {
        refusals.push(`BLOCKED ${rel}: its bytes are not the sha256 its name is (TRUST-49). SERVE-115 refuses a \`signed\` ` +
          "commit holding such a file, so the run commits nothing.");
      }
      assetFiles = null;
    }
    const held = Object.values(assetFiles ?? {});
    if (held.length) {
      notes.push(
        `${held.length} asset file(s) beside the catalogue, ${held.reduce((n, b) => n + b.length, 0)} of the ` +
          `${ASSETS_TOTAL_MAX_BYTES} bytes one catalogue may name (BOT-109, contract 6.29.0)`,
      );
    }
    assetFiles ??= {};
  }

  // The early word before SERVE-49, over the catalogue this run leaves
  // served, whatever its decision: signed now, carried, or unchanged. A note
  // every run, so the number is in every log; a warning every run while it is
  // past the line; and a page only when the served catalogue GREW against
  // `signed`'s head, in signed bytes. That one comparison is the whole rule: a
  // carry and an `unchanged` re-commit are the head's own bytes and can never
  // page, and a release that shrinks a listing is the fix working — paging for
  // any of them, every hour, would teach the reader that the page means
  // nothing. The line is root's arithmetic (tools/lib/signed-shape.mjs); which
  // listings weigh most is the prepare job's reading, quoted when this run
  // signs the catalogue it prepared.
  const warnings = [];
  for (const h of plan.held) warnings.push(`held, not published: ${h}. ${hold}`);
  const served = documents.index;
  if (typeof served?.bytes === "string" && served.doc) {
    const bytes = Buffer.byteLength(served.bytes, "utf8");
    const fromArtifact = served.decision === "changed" || served.decision === "resign";
    const budget = indexBudgetText({
      bytes, cap, what: "the signed catalogue", largest: fromArtifact ? plan.gates.index.largest ?? null : null,
    });
    notes.push(budget.note);
    // Contract 6.55.0, SERVE-49's legacy line: over what Astra 0.2.7 and earlier
    // read, while the generator has not stated that the floor reads 2 MiB. An
    // alert, so the run is red and the commit message says so, and never a
    // refusal: the catalogue is signed (or carried) either way, and the wall is
    // `cap` above. Every run while it stands, because those desktops are
    // missing revocations for as long as it does.
    if (budget.alert) alerts.push(budget.alert);
    if (budget.near) {
      warnings.push(budget.warning);
      const headBytes = trusted.present && typeof trusted.bytes?.index === "string"
        ? Buffer.byteLength(trusted.bytes.index, "utf8")
        : null;
      if (headBytes === null || bytes > headBytes) {
        codes.push(CODES.nearCap);
      }
    }
  }

  // Contract §0.7 (since 2.16.0), over all four documents exactly as they
  // would be committed: bytes that are UTF-8, text that is JSON, and every
  // member name and string value valid I-JSON (RFC 7493 §2.1) — no unpaired
  // surrogate, no noncharacter. RFC 8785 is defined over I-JSON, and Astra's
  // daemon parses each of these documents WHOLE with serde_json before it
  // reads a single entry (`trust.rs` `parse_json_strict`), so one such string
  // is not one bad listing: it is a catalogue no client can read, or a
  // withdrawal list none can refresh until every install is blocked seven days
  // later. The two documents this run generates cannot carry one — the
  // generators and `stableStringify` refuse it — but trust.json and root.json
  // are byte copies of `main`, and a carry is a byte copy of `signed`, and
  // neither went near a generator. Refused the way SERVE-95 is, below: the run
  // commits NOTHING, because a `signed` commit holds all four (D2) and the
  // previous bytes, still served, are bytes every client can read.
  for (const name of ["index", "revocations", "trust", "root"]) {
    const d = documents[name];
    if (typeof d?.bytes !== "string") continue;
    const problems = recordStringProblems(d.raw ?? Buffer.from(d.bytes, "utf8"));
    if (!problems.length) continue;
    codes.push(CODES.notIJson);
    for (const p of problems.slice(0, 8)) {
      refusals.push(
        `BLOCKED ${SIGNED_FILES[name]}: ${p.path} carries ${p.problem} (contract §0.7). Every client parses this ` +
        "document whole, so committing it would make it unreadable to all of them; the run commits nothing.",
      );
    }
  }

  // SERVE-95, over everything about to be committed and not only over what
  // this run signed. The carried catalogue is the case: real signature, real
  // key, wrong relative to the trust.json beside it.
  const verifiable = ["index", "revocations"].filter((n) => documents[n]?.doc);
  const dropped = refusesDroppedKey({
    trust: candidateTrust,
    documents: verifiable.map((n) => ({ name: SIGNED_FILES[n], domain: DOCUMENT_DOMAINS[n], doc: documents[n].doc })),
  });
  if (dropped.length) {
    codes.push(CODES.droppedKey);
    for (const problem of dropped) {
      refusals.push(
        `BLOCKED: ${problem} (SERVE-95). SERVE-91 refuses a commit whose documents do not verify against its own ` +
        `trust.json, so committing this would withhold all four and leave the previous bytes served.`,
      );
    }
  }

  // TRUST-43a (contract 3.5.0, and bullet 4 since 2.21.1): the plugins service
  // holds a `signed` commit whose Index-Source-Commit neither equals nor
  // descends from the served one's, and a changed or re-signed catalogue names
  // this run's Source-Commit. So a Source-Commit that does not equal or descend
  // from `signed`'s Index-Source-Commit is refused here, not left to the
  // caller: sign.yml passes main's head, which always does, and a shell, a
  // rehearsal generator or a later edit of the workflow might not. A head with
  // no such trailer has nothing to descend from, and neither has the first run;
  // nor has a head that does not verify, whose trailer anyone could write.
  if (trusted.present && trusted.sha) {
    const message = gitMaybe(["log", "-1", "--format=%B", head.sha], { root });
    const served = message.ok ? trailersOf(message.out)["Index-Source-Commit"] : null;
    if (/^[0-9a-f]{40}$/.test(String(served ?? "")) &&
        !gitMaybe(["merge-base", "--is-ancestor", served, sourceCommit], { root }).ok) {
      codes.push(CODES.blocked);
      refusals.push(
        `BLOCKED: the Source-Commit ${sourceCommit.slice(0, 12)} does not descend from \`signed\`'s ` +
        `Index-Source-Commit ${served.slice(0, 12)}, and the plugins service holds a \`signed\` commit whose ` +
        "Index-Source-Commit does not equal or descend from the served one's (TRUST-43a). The run commits nothing; " +
        "sign it at main's head.",
      );
    }
  }

  // Something to publish: a document this run signed, or a trust.json or
  // root.json the Source-Commit changed (plan.mjs, `decideCopy`). The second
  // is asked of the plan and not of `documents`, because a byte copy's
  // decision there is `copied` whether or not it moved. Every refusal above
  // has already been made over the four documents as they would be committed,
  // a copy-only commit included.
  const commit =
    refusals.length === 0 &&
    ["index", "revocations"].every((n) => typeof documents[n]?.bytes === "string") &&
    ["trust", "root"].every((n) => typeof documents[n]?.bytes === "string") &&
    (Object.values(documents).some((d) => d.decision === "changed" || d.decision === "resign") ||
      Object.values(plan.copies).some((c) => c.decision === "changed"));

  // D4: a carried catalogue keeps the `Index-Source-Commit` it was published
  // with, because the tree it was generated from is that one and not this run's.
  let indexSourceCommit = sourceCommit;
  if (documents.index?.decision === "carry" || documents.index?.decision === "unchanged") {
    if (head?.present && head.sha) {
      const message = gitMaybe(["log", "-1", "--format=%B", head.sha], { root });
      const carried = message.ok ? trailersOf(message.out)["Index-Source-Commit"] : null;
      if (/^[0-9a-f]{40}$/.test(String(carried ?? ""))) indexSourceCommit = carried;
    }
  }

  const files = {};
  for (const [name, rel] of Object.entries(SIGNED_FILES)) {
    if (typeof documents[name]?.bytes === "string") files[rel] = documents[name].bytes;
  }
  Object.assign(files, assetFiles);

  return {
    schema: "astra.registry.signer-run/1",
    step: "sign",
    now,
    source_commit: sourceCommit,
    index_source_commit: indexSourceCommit,
    parent: head?.present ? head.sha : null,
    branch: SIGNED_BRANCH,
    serials: plan.serials,
    key_mode: keys.mode,
    dropped_keys: keys.dropped,
    documents: Object.fromEntries(
      Object.entries(documents).map(([n, d]) => [n, { decision: d.decision, serial: d.serial, signed_by: d.signed_by ?? null }]),
    ),
    files,
    alerts,
    refusals,
    notes,
    warnings,
    codes: [...new Set(codes)],
    hexes: [sourceCommit],
    status: alerts.length || refusals.length || codes.includes(CODES.nearCap) ? "red" : "green",
    commit,
  };
}

/** The commit subject and body D2 asks for, with its trailers last (`Built-From` since 6.56.0). */
export function commitMessage(record, runUrl, { builtFrom = true } = {}) {
  const decisions = ["index", "revocations"]
    .map((n) => `${SIGNED_FILES[n]}: ${record.documents[n]?.decision ?? "absent"} at serial ${record.documents[n]?.serial ?? "?"}`)
    .join("\n");
  const subject =
    `signed: catalogue ${record.serials.index}, withdrawal list ${record.serials.revocations}` +
    ` at ${record.source_commit.slice(0, 12)}`;
  // One inert line per alert, so no alert can add a line, a trailer among them, to the message (review F4).
  const carries = record.alerts.length ? `\n\n${record.alerts.map(inertLine).join("\n")}` : "";
  return (
    `${subject}\n\n${decisions}${carries}\n\n` +
    `Source-Commit: ${record.source_commit}\n` +
    `Run: ${runUrl}\n` +
    `Signer: ${SIGNER_TRAILER}\n` +
    `Index-Source-Commit: ${record.index_source_commit}\n` +
    // Contract 6.56.0 (SERVE-50): the full `main` sha the catalogue in this commit was built from. It is the run's
    // own Source-Commit when the catalogue was signed now, and the head's when the catalogue was carried (D4).
    // `builtFrom: false` (`--no-built-from`) reproduces the rehearsal cuts made before it, whose commit shas are
    // pinned (tools/testkeys/make-rehearsal-r2.mjs); nothing else passes it.
    (builtFrom ? `Built-From: ${record.index_source_commit}\n` : "")
  );
}

/**
 * Write the four documents into a directory, exactly as they will be committed.
 *
 * The bytes go out through `fs.writeFileSync` with no transformation at all —
 * no re-stringify, no trailing-newline fix-up. A carry is byte-for-byte or it
 * is a new document whose signature was made over other bytes (git.mjs's
 * header says the same thing about reading them back).
 */
export function writeTree({ out, files }) {
  fs.rmSync(out, { recursive: true, force: true });
  for (const [rel, bytes] of Object.entries(files)) {
    const file = path.join(out, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, bytes);
  }
  return Object.keys(files).sort();
}

/**
 * Make the `signed` commit with plumbing, in an index of the signer's own.
 *
 * `commit-tree` over a temporary `GIT_INDEX_FILE` and never `git checkout
 * signed`: the working tree here is `main` at the Source-Commit, and a job that
 * switches branches to make a commit is a job whose failure leaves a checkout
 * of `signed` behind for whatever runs next. It also gives the first run — the
 * one that CREATES the branch — the same code path as every run after it, with
 * the orphan falling out of "there is no parent" rather than out of a flag.
 *
 * @param {{root: string, files: Record<string,string>, parent: string|null, message: string,
 *          identity?: {name: string, email: string}}} o
 * @returns {string} the new commit's sha
 */
export function buildSignedCommit({ root, files, parent, message, identity }) {
  const indexFile = path.join(root, ".git", "astra-signer-index");
  fs.rmSync(indexFile, { force: true });
  // The index is this function's own file; everything else in the environment
  // is `cleanEnv()`, so an inherited GIT_DIR cannot take the commit elsewhere
  // (tools/lib/git-env.mjs). `who` is the commit's identity, when one is made.
  const git = (args, { input, who } = {}) =>
    execFileSync("git", ["-C", root, ...args], {
      encoding: "utf8",
      input,
      env: {
        ...cleanEnv(),
        GIT_INDEX_FILE: indexFile,
        ...(who ? {
          GIT_AUTHOR_NAME: who.name, GIT_AUTHOR_EMAIL: who.email,
          GIT_COMMITTER_NAME: who.name, GIT_COMMITTER_EMAIL: who.email,
        } : {}),
      },
      stdio: ["pipe", "pipe", "pipe"],
    });

  try {
    for (const [rel, bytes] of Object.entries(files)) {
      const blob = git(["hash-object", "-w", "--stdin"], { input: bytes }).trim();
      git(["update-index", "--add", "--cacheinfo", `100644,${blob},${rel}`]);
    }
    const tree = git(["write-tree"]).trim();
    const who = identity ?? { name: "astra-registry signer", email: "signer@users.noreply.github.com" };
    const args = ["commit-tree", tree, ...(parent ? ["-p", parent] : [])];
    return git(args, { input: message, who }).trim();
  } finally {
    fs.rmSync(indexFile, { force: true });
  }
}

/**
 * Push it, fast-forward only, and retry ONLY while the plan still holds.
 *
 * "Still holds" is one question: is `signed`'s head the commit this run planned
 * against? If it is, the rejection was transient and pushing again is right. If
 * it is not, another publisher exists or a run overtook this one, and the
 * documents in hand were generated against a head that is gone — re-pushing
 * them would either lose that commit or stack a document on a parent it was
 * never compared with. The next run re-plans from the new head, an hour away at
 * worst and immediately on the next commit to `main`.
 *
 * @returns {{pushed: boolean, attempts: number, reason: string|null, head: string|null}}
 */
export function pushSigned({ root, sha, parent, remote = "origin", branch = SIGNED_BRANCH, attempts = 3, sleep }) {
  let reason = null;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const pushed = gitMaybe(["push", remote, `${sha}:refs/heads/${branch}`], { root });
    if (pushed.ok) return { pushed: true, attempts: attempt, reason: null, head: sha };
    reason = pushed.error;
    if (attempt === attempts) break;
    const fetched = gitMaybe(["fetch", "--quiet", "--no-tags", remote, `+refs/heads/${branch}:refs/astra-signer/${branch}`], { root });
    const head = fetched.ok
      ? (gitMaybe(["rev-parse", "--verify", `refs/astra-signer/${branch}^{commit}`], { root }).out ?? "").trim()
      : null;
    const stillHolds = (parent === null && !fetched.ok) || (parent !== null && head === parent);
    if (!stillHolds) {
      return {
        pushed: false,
        attempts: attempt,
        head: head || null,
        reason:
          `the push was rejected and \`${branch}\` is now ${head ? head.slice(0, 12) : "absent"}, not the ` +
          `${parent ? parent.slice(0, 12) : "empty branch"} this run planned against. The plan no longer holds, so ` +
          `nothing is retried: these documents were generated and signed against a head that is gone, and the next ` +
          `run re-plans from the new one. (${reason})`,
      };
    }
    if (sleep) sleep(attempt);
  }
  return { pushed: false, attempts, head: parent, reason };
}

// ── the three steps, as a command line ──────────────────────────────────────

function parseArgs(argv) {
  const args = {
    step: "sign", root: REPO_ROOT, out: null, record: null, tree: null, prepared: null,
    sourceCommit: null, workflowSha: null, now: null, testKeys: [], event: null, indexLayout: "lines", builtFrom: true,
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--step") args.step = argv[++i];
    else if (flag === "--root") args.root = argv[++i];
    else if (flag === "--out") args.out = argv[++i];
    else if (flag === "--record") args.record = argv[++i];
    else if (flag === "--tree") args.tree = argv[++i];
    else if (flag === "--prepared") args.prepared = argv[++i];
    else if (flag === "--source-commit") args.sourceCommit = argv[++i];
    else if (flag === "--workflow-sha") args.workflowSha = argv[++i] ?? "";
    else if (flag === "--now") args.now = argv[++i];
    else if (flag === "--event") args.event = argv[++i] ?? "";
    else if (flag === "--test-key") args.testKeys.push(argv[++i]);
    else if (flag === "--index-layout") args.indexLayout = argv[++i];
    else if (flag === "--no-built-from") args.builtFrom = false;
    else throw new Error(`unknown argument: ${flag}`);
  }
  return args;
}

/**
 * `--test-key`, repeatable, for the one job no other tool in this repository can do.
 *
 * `bot/sign-index.mjs` and `tools/sign-revocations.mjs` each take a single
 * `--test-key` and sign one document with one key. **Neither can produce
 * SERVE-30's dual-signed withdrawal list**, and neither can produce D10's
 * compromise commit, because the rotation and the compromise are not properties
 * of a document — they are decisions this file's `signRun` makes about four
 * documents at once, from `signed`'s own history. A fixture for them assembled
 * out of two single-key invocations would prove something about the fixture and
 * nothing about the signer, which is the whole reason RC-R2-5 exists.
 *
 * So the same affordance those two already have arrives here, with the same
 * guards and one more. The spelling is `--test-key <test_key_id>` or
 * `--test-key <published_key_id>=<test_key_id>`: the second form publishes a
 * `key_id` the trust.json delegates while signing with a throwaway key's bytes,
 * which `tools/selftest/signer-run.mjs`'s BOOTSTRAP does for the one run that
 * cannot otherwise exist — the first, whose catalogue may only be signed
 * because `WINDOW_EXEMPT_KEY_IDS` names `astra-index-2026a` by id.
 *
 * Three guards, and the third is the one worth stating:
 *
 *   1. every key is one of `tools/testkeys/`'s, whose private halves are
 *      committed on purpose and which `tools/sign-trust.mjs` refuses to
 *      delegate in production;
 *   2. the output may not land inside `registry/` — a test signature there is a
 *      document that looks signed and is not;
 *   3. **it refuses to run at all when `ASTRA_INDEX_SIGNING_KEY` is in the
 *      environment.** The failure that guard is for is not a fixture author's;
 *      it is `--test-key` reaching `sign.yml`, where the run would hold the
 *      real key, ignore it, and publish a `signed` commit every daemon refuses
 *      — green, with a WARNING in a log nobody reads. Fail closed instead.
 */
function testKeySigners(specs, { out, env = process.env } = {}) {
  if (env.ASTRA_INDEX_SIGNING_KEY || env.ASTRA_INDEX_SIGNING_KEY_NEXT) {
    throw new Error(
      "--test-key was passed to a run that also holds ASTRA_INDEX_SIGNING_KEY. One of the two is a mistake and " +
      "this job cannot tell which, so it makes neither: a test-key run in the publishing job would commit a " +
      "`signed` commit every daemon refuses.",
    );
  }
  const signers = [];
  const seen = new Map();
  for (const spec of specs) {
    const [left, right] = String(spec).split("=");
    const keyId = right === undefined ? left : left;
    const testKeyId = right === undefined ? left : right;
    const key = loadTestRoot(testKeyId);
    if (seen.has(key.publicKeyB64)) {
      throw new Error(
        `--test-key ${spec} signs with the same Ed25519 key as ${seen.get(key.publicKeyB64)}. Two signatures by ` +
        "one key are not a rotation (bot/lib/sign.mjs says the same about ASTRA_INDEX_SIGNING_KEY_NEXT).",
      );
    }
    seen.set(key.publicKeyB64, spec);
    signers.push({ key_id: keyId, privateKey: key.privateKey, public_key: key.publicKeyB64 });
  }
  const target = path.resolve(out ?? "dist/signed");
  if (target === path.join(REPO_ROOT, "registry") || target.startsWith(`${path.join(REPO_ROOT, "registry")}${path.sep}`)) {
    throw new Error(`refusing to write TEST-key signatures into ${path.relative(REPO_ROOT, target)}`);
  }
  console.error(
    `WARNING: signing with ${signers.map((s) => s.key_id).join(", ")}, TEST keys whose private halves are ` +
    "committed to this repository. Nothing a user installs may be signed with them.",
  );
  return signers;
}

/**
 * The TEST roots, as a verifier wants them: what a `--test-key` run holds its
 * trust.json to instead of the compiled roots. A test-key run signs nothing a
 * user installs (`testKeySigners`' three guards), and its fixtures' trust.json
 * is signed by these.
 */
export function testRootKeys() {
  return TEST_ROOTS.map((r) => ({ key_id: r.key_id, publicKey: publicKeyFromBase64(loadTestRoot(r.key_id).publicKeyB64) }));
}

/** A step output, when there is a `$GITHUB_OUTPUT` to write to. */
function output(pairs) {
  const file = process.env.GITHUB_OUTPUT;
  if (!file) return;
  fs.appendFileSync(file, `${Object.entries(pairs).map(([k, v]) => `${k}=${v}`).join("\n")}\n`);
}

/**
 * TRUST-31's question, asked before a real key signs (contract 6.43.0).
 *
 * Asked for every run that holds the index key. A `--test-key` run signs
 * nothing a user installs (testKeySigners' guards), runs inside a suite or a
 * rehearsal with no service to ask, and is not asked; it is the only run that
 * is not.
 */
async function verdictFor(args, { real }) {
  if (!real) return null;
  const sha = /^[0-9a-f]{40}$/;
  if (!sha.test(String(args.sourceCommit)) || !sha.test(String(args.workflowSha))) {
    throw new Error(
      "a run with the index key asks TRUST-31's verdict read about the Source-Commit and the workflow's commit, " +
      `and needs both as 40 lowercase hex: --source-commit ${JSON.stringify(args.sourceCommit)}, ` +
      `--workflow-sha ${JSON.stringify(args.workflowSha)} (sign.yml passes $GITHUB_WORKFLOW_SHA)`,
    );
  }
  return askVerdicts({
    shas: [args.sourceCommit, args.workflowSha],
    ask: (url) => fetchVerdict(url),
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  });
}

const writeRecord = (file, record) => {
  if (file) fs.writeFileSync(file, `${JSON.stringify(record, null, 2)}\n`);
};

async function stepSign(args) {
  const root = args.root;
  const sourceCommit = args.sourceCommit ?? gitText(["rev-parse", "HEAD"], { root });
  const now = args.now ?? rfc3339(Date.now());
  // Who refreshes an unchanged document is decided by what started the run
  // (plan.mjs, RESIGN_HOURS_BY_EVENT): the schedule and a hand dispatch at
  // 20 h, a push or a workflow_run only at the 34 h backstop. `sign.yml` says
  // which with `--event`. It is a flag and not a read of GITHUB_EVENT_NAME
  // because every other caller of this file — the rehearsal generator, the
  // suite — runs INSIDE some other workflow's job, whose event would leak in
  // and change what a fixture decides. No flag is a run from a shell: 20 h.
  const event = args.event;
  let resignAfterHours;
  let available;
  try {
    if (event === "") throw new Error("--event was given an empty value; sign.yml passes the run's GITHUB_EVENT_NAME, which Actions always sets");
    resignAfterHours = resignAfterHoursFor(event);
    // `indented` is the catalogue's layout before 2026-11-22, kept so that
    // `make-rehearsal-r2 --check` and `rehearsal-push --export-source` reproduce
    // the fixture SHAs of the four cuts made then. canary-4's hourly re-sign
    // does not need it: rehearsal-resign compares content, and lineage is git
    // parentage. Test keys only, so a production run cannot be asked for a
    // second layout.
    if (!["lines", "indented"].includes(args.indexLayout)) {
      throw new Error(`--index-layout is lines or indented, not ${JSON.stringify(args.indexLayout)}`);
    }
    if (args.indexLayout !== "lines" && !args.testKeys.length) {
      throw new Error("--index-layout indented reproduces the rehearsal cuts made before 2026-11-22 and is for --test-key runs only");
    }
  } catch (e) {
    console.error(`FAIL  ${e.message}`);
    return 2;
  }
  const head = fetchSignedHead({ root, rootKeys: args.testKeys.length ? testRootKeys() : compiledRootKeys().keys });
  const delegatedAt = head.present ? readDelegationTimes({ root, ref: head.ref }) : new Map();
  try {
    available = args.testKeys.length
      ? testKeySigners(args.testKeys, { out: args.out })
      : indexSignersFromEnv();
  } catch (e) {
    // A named refusal, not a stack. A guard that reports itself as an uncaught
    // throw is a guard a reader scrolls past — `tools/selftest.mjs`'s own
    // header records the same finding about its module loader.
    console.error(`FAIL  ${e.message}`);
    return 2;
  }
  if (available.length === 0) {
    console.error(
      "FAIL  no ASTRA_INDEX_SIGNING_KEY in this job. The signer is the one publisher of the catalogue and the " +
      "withdrawal list (D1); a run with no key would publish nothing and report success.",
    );
    return 1;
  }

  if (!args.prepared) {
    console.error(
      "FAIL  --prepared names the directory the prepare job's artifact was downloaded into. The catalogue is built " +
      "there, in a job that holds no key (tools/signer/prepare.mjs), and this job reads it as data; it never builds one.",
    );
    return 2;
  }

  // TRUST-31: the signer asks before it signs. `refuse` signs nothing and the
  // step is red, so the commit step never runs and `signed` keeps its head.
  let verdict;
  try {
    verdict = await verdictFor({ ...args, sourceCommit }, { real: args.testKeys.length === 0 });
  } catch (e) {
    console.error(`FAIL  ${e.message}`);
    return 2;
  }
  if (verdict) {
    for (const a of verdict.answers) console.log(`note  TRUST-31 verdict for ${a.sha}: ${a.kind} (${a.detail})`);
    if (verdict.outcome === "refuse") {
      console.error(`::error::${verdict.message}`);
      return 1;
    }
    if (verdict.outcome === "hold") {
      console.log(`::warning::${verdict.message}; only the withdrawal list may be signed this run`);
    }
  }

  // The prepare job's catalogue, read as data, after the key is known to be
  // here and before anything is planned. A broken or missing artifact is a
  // catalogue carried at `signed`'s head, never a run that stops the list.
  const prepared = readPrepared(args.prepared, { sourceCommit, headSha: head.present ? head.sha : null });
  if (!prepared.ok) console.log(`::warning::${prepared.failures.join("; ")}`);

  const record = await signRun({
    root, sourceCommit, head, now, available, delegatedAt, resignAfterHours, indexLayout: args.indexLayout, verdict,
    prepared, rootKeys: args.testKeys.length ? testRootKeys() : compiledRootKeys().keys,
  });
  writeTree({ out: args.out ?? "dist/signed", files: record.files });
  // The bytes are on disk; the record is what every step after this one reads,
  // and it never carries them — a document in a JSON field is a document
  // somebody will re-serialise.
  writeRecord(args.record, { ...record, files: Object.keys(record.files).sort() });

  for (const note of record.notes) console.log(`note  ${note}`);
  for (const alert of record.alerts) console.log(`::warning::${alert}`);
  for (const warning of record.warnings) console.log(`::warning::${warning}`);
  for (const refusal of record.refusals) console.error(`::error::${refusal}`);
  // A trust.json or root.json that moved is named here, because it is the one
  // reason to commit that the two decisions in this line cannot show: until
  // 2026-10-12 a Source-Commit that changed only trust.json read `catalogue 57
  // (unchanged), list 16 (unchanged); commit=false`, and nothing said what had
  // been left unpublished (plan.mjs's header). The answer is `planRun`'s own
  // function over the same three inputs.
  const copied = Object.values(copiesAt({ root, sourceCommit, head, hold: verdictHold(verdict) }))
    .filter((c) => c.decision === "changed")
    .map((c) => `; ${c.reason}`)
    .join("");
  console.log(
    `ok    ${record.key_mode} mode, catalogue ${record.serials.index} (${record.documents.index?.decision}), ` +
    `list ${record.serials.revocations} (${record.documents.revocations?.decision})${copied}; commit=${record.commit}; ` +
    `an unchanged document is re-signed at ${resignAfterHours} h on a ${event ?? "local"} run`,
  );
  output({
    status: record.status,
    codes: record.codes.join(" "),
    hexes: record.hexes.join(" "),
    commit: String(record.commit),
    source_commit: record.source_commit,
  });
  // A refusal is red. A carry is not: the run still publishes, and the alert
  // job is what says so — failing here would skip the commit that carried it.
  return record.refusals.length ? 1 : 0;
}

/**
 * What the commit step commits: the four documents the signing step wrote,
 * and the asset files beside them held once more to the catalogue — exactly
 * its named set, each as its member says (BOT-109) — because SERVE-115
 * refuses the whole commit for one that is not, and the tree sat on disk
 * between two steps.
 *
 * @returns {{files: Record<string, string|Buffer>, problems: string[]}}
 */
export function readSignedTree(tree) {
  const files = {};
  const problems = [];
  for (const rel of Object.values(SIGNED_FILES)) {
    const file = path.join(tree, rel);
    if (!fs.existsSync(file)) {
      problems.push(`${file} is not in the signed tree; the signing step writes all four documents (D2)`);
      continue;
    }
    files[rel] = fs.readFileSync(file, "utf8");
  }
  if (problems.length) return { files: {}, problems };
  // The asset files the signing step wrote, each held once more to its name
  // (TRUST-49), with root code alone: which files the catalogue names is the
  // prepare job's check, and the signing step wrote exactly the set it chose.
  const written = readTree(path.join(tree, ASSETS_DIR));
  const assets = {};
  for (const [n, bytes] of Object.entries(written)) {
    const rel = `${ASSETS_DIR}/${n}`;
    const why = assetNameProblem(rel, bytes);
    if (why) problems.push(`${why} (BOT-109)`);
    else assets[rel] = bytes;
  }
  return problems.length ? { files: {}, problems } : { files: { ...files, ...assets }, problems };
}

function stepCommit(args) {
  const root = args.root;
  const record = JSON.parse(fs.readFileSync(args.record, "utf8"));
  if (!record.commit) {
    console.log(
      "ok    nothing changed at this Source-Commit — not the catalogue, the list, trust.json or root.json — " +
      "so there is nothing to commit (D4)",
    );
    output({ committed: "false", signed_sha: "", receipt: "" });
    return 0;
  }
  const read = readSignedTree(args.tree ?? "dist/signed");
  if (read.problems.length) {
    for (const p of read.problems) console.error(`::error::${p}`);
    return 1;
  }
  const files = read.files;

  const runUrl = `${process.env.GITHUB_SERVER_URL ?? "https://github.com"}/${process.env.GITHUB_REPOSITORY}` +
    `/actions/runs/${process.env.GITHUB_RUN_ID}`;
  const sha = buildSignedCommit({ root, files, parent: record.parent, message: commitMessage(record, runUrl, { builtFrom: args.builtFrom }) });
  const pushed = pushSigned({ root, sha, parent: record.parent });
  if (!pushed.pushed) {
    console.error(`::error::${CODES.pushRace}: ${pushed.reason}`);
    output({ committed: "false", signed_sha: "", receipt: "", codes: CODES.pushRace, status: "red" });
    return 1;
  }
  console.log(`ok    ${SIGNED_BRANCH} ${sha} pushed in ${pushed.attempts} attempt(s)`);
  output({ committed: "true", signed_sha: sha, receipt: receiptName(sha) });
  return 0;
}

async function main(argv) {
  const args = parseArgs(argv);
  if (args.step === "sign") return stepSign(args);
  if (args.step === "commit") return stepCommit(args);
  throw new Error(`unknown --step ${JSON.stringify(args.step)}; it is one of sign, commit (the pages step is tools/signer/prepare.mjs's)`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exit(await main(process.argv.slice(2)));
}
