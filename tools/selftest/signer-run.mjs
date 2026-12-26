// The signer's ACTS: what it writes, what it commits, what it pushes, and the
// one refusal that stops all three.
//
// `signer.mjs` next door tests the decisions — D3's serials, D4's gates and
// cadence, SERVE-30's windows, D5's latch. This module tests
// `tools/signer/run.mjs`, which is the only file under `tools/signer/` that
// does anything: it holds the index key for the length of one function, writes
// the four documents, makes the `signed` commit and pushes it.
//
// **Why any of this is a test rather than a first run.** Every rule here runs,
// for real, in a job with `contents: write` and the production index key,
// against a branch every Astra installation reads, with no way to take a
// commit back. So each one is exercised against a throwaway git tree and the
// committed TEST keys, and each is watched failing by removing the guard it
// names.
//
// ── SERVE-95's caller, which is what this module was written for ───────────
//
// `refusesDroppedKey` has been in `tools/signer/key-window.mjs` since RC-R1-1
// with **no caller**: a correct invariant, tested in isolation, wired to
// nothing. `dev/couplings.md` gap 20 says the `publish` job is where it goes,
// and the first test below is what says it is there. The case it catches is
// the one nothing else in the run can see — a document the signer is about to
// re-commit BYTE FOR BYTE, correctly signed by a key that was trusted when the
// signature was made, beside a trust.json that does not delegate that key. The
// carry is perfect. The plan is satisfied. SERVE-91 refuses the whole commit at
// every client, withholding the three documents that were fine along with the
// one that was not.

import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fixtureEnv } from "../lib/git-env.mjs";

import { buildCatalogue, buildIndex } from "../build-index.mjs";
import {
  ASSETS_DIR, ASSETS_TOTAL_MAX_BYTES, ICON_ASSET_MAX_BYTES, README_ASSET_MAX_BYTES, assetFilesFor, namedAssets,
} from "../lib/catalogue-assets.mjs";
import { sha256Hex } from "../../bot/lib/assets.mjs";
import { catalogueStringify, stableStringify } from "../lib/canonical.mjs";
import { REPO_ROOT } from "../lib/sources.mjs";
import { loadTestRoot } from "../testkeys/regenerate.mjs";
import { signIndex } from "../../bot/sign-index.mjs";
import { signRevocations } from "../sign-revocations.mjs";
import { buildRevocations } from "../lib/revocations.mjs";
import { REVOCATIONS_SCHEMA, TRUST_SCHEMA, signEnvelope } from "../../bot/lib/sign.mjs";
import { RETIREMENTS_PATH, RETIREMENTS_SCHEMA, WINDOW_EXEMPT_KEY_IDS } from "../signer/key-window.mjs";
import {
  RESIGN_AFTER_HOURS, RESIGN_HOURS_BY_EVENT, SIGNED_FILES, catalogueGate, contentOf, fetchSignedHead, indexSchemaProblem, planRun, serialsAt, readmeLossNote, withholdGainedMembers, withholdReadmeLoss, withheldNote,
} from "../signer/plan.mjs";
import { trailersOf } from "../served-set/provenance.mjs";
import { headAssetFiles } from "../signer/pages.mjs";
import { buildSignedCommit, commitMessage, pushSigned, readSignedTree, signRun as signRoot, testRootKeys, writeTree } from "../signer/run.mjs";
// The catalogue is built by the prepare job and signed by root code (contract 6.48.0); the suite runs both in one process.
import { prepareAndSign, prepareDocuments, prepareList, writePrepared } from "../signer/prepare.mjs";
import { readPrepared, withHeadVerdict } from "../signer/signed.mjs";
import { applyRows, heldAsServed, unsignedPaths } from "../source-systems.mjs";
import { test, assert, assertEqual, assertCatalogueLayout, tmp } from "./harness.mjs";

const KEY_A = "TEST-ONLY-DO-NOT-TRUST-index-2026a";
const KEY_B = "TEST-ONLY-DO-NOT-TRUST-index-2026b";
/**
 * The bootstrap key's ID over a TEST key's bytes.
 *
 * `WINDOW_EXEMPT_KEY_IDS` is the literal string `astra-index-2026a`, so the
 * one run that cannot be reproduced with a test key id is the one that matters
 * most — **the first**, which creates `signed`. Written out: with no `signed`
 * branch, no commit has delegated anything, so every key's window reads as
 * having started this instant, so the catalogue may not be signed, so there is
 * nothing to carry, so the run is BLOCKED and the branch is never created.
 * Only the exemption breaks that, and it is keyed on the id. So the first-run
 * test below borrows the production ID and signs with a test key's bytes, the
 * way `signer.mjs` does for the same reason.
 */
const BOOTSTRAP = "astra-index-2026a";
const testKeys = { [KEY_A]: loadTestRoot(KEY_A), [KEY_B]: loadTestRoot(KEY_B), [BOOTSTRAP]: loadTestRoot(KEY_A) };

const signerFor = (keyId) => ({
  key_id: keyId,
  privateKey: testKeys[keyId].privateKey,
  public_key: testKeys[keyId].publicKeyB64,
});

/** The TEST root that signs every fixture trust.json, as the ceremony's root signs the real one. */
const TEST_ROOT = "TEST-ONLY-DO-NOT-TRUST-root-a";
const trustDelegating = (keyIds, serial = 1) => signEnvelope({
  domain: TRUST_SCHEMA,
  signed: {
    schema: TRUST_SCHEMA,
    serial,
    issued_at: "2026-09-01T00:00:00Z",
    expires_at: "2027-09-01T00:00:00Z",
    index_keys: keyIds.map((keyId) => ({ key_id: keyId, public_key: testKeys[keyId].publicKeyB64 })),
  },
  signers: [{ key_id: TEST_ROOT, privateKey: loadTestRoot(TEST_ROOT).privateKey }],
});
// The signer holds trust.json to the root keys before it plans one (run.mjs);
// these fixtures are signed by the TEST roots, so the suite passes those.
const TEST_ROOT_KEYS = testRootKeys();
const signRun = (o) => prepareAndSign({ rootKeys: TEST_ROOT_KEYS, ...o });
const signPrepared = (o) => signRoot({ rootKeys: TEST_ROOT_KEYS, ...o });

const ROOT_DOC = { schema: "astra.registry.root/1", roots: [] };

const listing = (id) => ({
  schema: "astra.registry.plugin/1",
  id,
  name: id.replace(/-/g, " "),
  summary: "A listing that exists so the catalogue is not empty.",
  license: "MIT",
  source: { kind: "github", repo: `someone/${id}` },
  added_at: "2026-08-10",
});

const release = (id) => ({
  schema: "astra.registry.version/1",
  id,
  version: "1.0.0",
  published_at: "2026-08-10T00:00:00Z",
  release: { kind: "github_release", repo: `someone/${id}`, tag: "v1.0.0" },
  protocol: 1,
  capabilities: ["tools"],
  artifacts: {
    "linux-x64": {
      url: `https://github.com/someone/${id}/releases/download/v1.0.0/${id}-1.0.0-linux-x64.astraplugin`,
      filename: `${id}-1.0.0-linux-x64.astraplugin`,
      sha256: "a".repeat(64),
      size: 1234,
    },
  },
});

const advisory = (id = "ASTRA-2026-0001", pluginId = "dice-roller") => ({
  id,
  published: "2026-09-10",
  severity: "high",
  action: "block_install",
  reason: "A fixture advisory, long enough to be a sentence a user can act on.",
  entries: [{ kind: "id", value: pluginId }],
});

/**
 * A throwaway registry with real git history, holding what the signer reads at
 * the Source-Commit: `plugins/**`, `tools/revocations/**`, and the trust.json
 * and root.json that D2 copies byte for byte.
 */
function makeTree(name, { trustKeys = [KEY_A] } = {}) {
  const dir = path.join(tmp, name);
  fs.mkdirSync(dir, { recursive: true });
  const git = (...a) =>
    execFileSync("git", ["-C", dir, ...a], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(dir) }).trimEnd();
  git("init", "-q", "-b", "main");
  git("config", "user.email", "signer-run-fixture@example.invalid");
  git("config", "user.name", "signer run fixture");
  git("config", "commit.gpgsign", "false");
  const write = (rel, value) => {
    const file = path.join(dir, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, typeof value === "string" ? value : stableStringify(value));
  };
  const commit = (message) => {
    git("add", "-A");
    git("commit", "-qm", message);
    return git("rev-parse", "HEAD");
  };
  const addListing = (id) => {
    write(`plugins/${id}/plugin.json`, listing(id));
    write(`plugins/${id}/versions/1.0.0.json`, release(id));
  };
  write(SIGNED_FILES.trust, trustDelegating(trustKeys));
  write(SIGNED_FILES.root, ROOT_DOC);
  // The generator reads the README rule's cap from the tree it builds (contract 6.38.0).
  // Without contract 7.3.0's `omit_inline_readmes`: these fixtures model the README rule's (a) and (b).
  {
    const { omit_inline_readmes: _o, omit_inline_readmes_note: _on, ...limits } =
      JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "policy", "limits.json"), "utf8"));
    write("policy/limits.json", JSON.stringify(limits, null, 2) + "\n");
  }
  return { dir, git, write, commit, addListing, head: () => git("rev-parse", "HEAD") };
}

/**
 * A `signed` head as `fetchSignedHead({rootKeys})` returns one: bytes and
 * parsed copies agreeing, and its verdict computed against the TEST roots.
 */
function headFrom({ index, revocations, trust, sha = "0".repeat(40) }) {
  const bytes = {};
  const documents = {};
  for (const [name, doc] of Object.entries({ index, revocations, trust, root: ROOT_DOC })) {
    // In the layout the signer writes each document in (run.mjs).
    bytes[name] = name === "index" ? catalogueStringify(doc) : stableStringify(doc);
    documents[name] = JSON.parse(bytes[name]);
  }
  return withHeadVerdict({ present: true, reason: null, sha, ref: "refs/astra-signer/signed", bytes, documents, parseErrors: [] }, { rootKeys: TEST_ROOT_KEYS });
}

export async function run() {
  console.log("\nthe signer's acts");

  await test("BOT-116: the back-fill's two questions of `signed`, each answered both ways", async () => {
    const t = makeTree("systems-backfill");
    const file = "plugins/dice-roller/versions/1.0.0.json";
    const { "linux-x64": native } = release("dice-roller").artifacts;
    const noarch = JSON.parse(JSON.stringify(native).replaceAll("linux-x64", "noarch"));
    const record = (over = {}) => `${JSON.stringify({ ...release("dice-roller"), review: "unreviewed", artifacts: { noarch }, ...over }, null, 2)}\n`;
    t.addListing("dice-roller");
    t.write(file, record());
    const first = t.commit("a listing offered on every system");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const signedFrom = (index, source) => ({
      ...headFrom({
        index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
        revocations: signRevocations({ signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signer: signerFor(KEY_A), issuedAt }),
        trust: trustDelegating([KEY_A]),
      }),
      sha: t.git("commit-tree", `${first}^{tree}`, "-m", `signed\n\nSource-Commit: ${source}${index ? `\nIndex-Source-Commit: ${index}` : ""}`),
    });
    const head = signedFrom(first, first);
    const refusal = async (ask) => { try { await ask(); } catch (e) { return `${e.constructor.name}: ${e.message}`; } return "none"; };
    const rows = [{ id: "dice-roller", version: "1.0.0", systems: ["windows"] }];

    // Does `signed` carry everything under plugins/?
    t.write("docs/x.md", "x\n");
    const elsewhere = t.commit("a change outside plugins/");
    assertEqual(unsignedPaths({ root: t.dir, sourceCommit: elsewhere, head }).join(), "", "a commit outside plugins/ stopped the run");
    t.write(file, record({ review: "reviewed" }));
    const marked = t.commit("a review mark the signer has not served");
    assertEqual(unsignedPaths({ root: t.dir, sourceCommit: marked, head }).join(), file);
    // A run that carried the catalogue names the new commit as its Source-Commit alone.
    assertEqual(unsignedPaths({ root: t.dir, sourceCommit: marked, head: signedFrom(first, marked) }).join(), file, "a carried catalogue read as level");
    assert((await refusal(() => unsignedPaths({ root: t.dir, sourceCommit: first, head: signedFrom(null, first) }))).startsWith("Refused: "), "a head that names no commit was compared");
    for (const bad of [{ present: false, reason: "no branch" }, { ...head, verified: false, verify_problems: ["forged"] }]) {
      assert((await refusal(() => unsignedPaths({ root: t.dir, sourceCommit: first, head: bad }))).startsWith("Refused: `signed` cannot be compared with"), "level against an unverified head");
      assert((await refusal(() => heldAsServed({ root: t.dir, sourceCommit: first, rows, head: bad }))).startsWith("Refused: `signed` cannot be compared with"), "served against an unverified head");
    }

    // Would the signer serve the record as written? Not the mark and the systems at once: TRUST-51 puts the served one back.
    applyRows(t.dir, rows);
    const both = t.commit("systems on top of the unserved mark");
    assertEqual(await refusal(() => heldAsServed({ root: t.dir, sourceCommit: both, rows, head })),
      "Refused: dice-roller 1.0.0: the signer would offer it on noarch, not on windows-x64 (TRUST-51)");
    t.write(file, record());
    applyRows(t.dir, rows);
    const alone = t.commit("systems alone");
    assertEqual(await refusal(() => heldAsServed({ root: t.dir, sourceCommit: alone, rows, head })), "none");
    // A catalogue the signer would carry is refused with its reason.
    t.write(file, record({ systems: ["windows"], artifacts: { noarch: { ...noarch, size: -1 } } }));
    const broken = t.commit("a record the validator refuses");
    assert((await refusal(() => heldAsServed({ root: t.dir, sourceCommit: broken, rows, head }))).startsWith("Refused: the signer would not sign this catalogue: "));
  });

  await test("a document that does not verify against the trust.json beside it stops the whole commit", async () => {
    // SERVE-95, and the closure of `dev/couplings.md` gap 20.
    //
    // The shape, and every part of it is ordinary:
    //
    //   * `signed`'s head carries a withdrawal list signed by a key its own
    //     trust.json does not delegate. However that happened — a hand push, a
    //     rotation applied in the wrong order, a bug in a run nobody watched —
    //     it is a fact about the branch now;
    //   * the list has not changed and is not yet 20 hours old, so D4's answer
    //     is `unchanged`: re-commit the head's exact bytes;
    //   * the catalogue HAS changed, so the run commits.
    //
    // Nothing in the plan objects. The carry is byte-perfect, the signature is
    // a real signature, and the commit is well formed. It is only wrong
    // relative to the file beside it, and SERVE-91 refuses all four documents
    // at every client on that basis — withholding the catalogue this run was
    // published for.
    const t = makeTree("serve95");
    t.addListing("dice-roller");
    const first = t.commit("a listing, the trust document and the root document");

    const headList = signRevocations(
      { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } },
      // KEY_B, which the trust.json below does NOT delegate.
      { signer: signerFor(KEY_B), issuedAt: new Date("2026-09-19T00:00:00Z") },
    );
    const headIndex = signIndex(buildIndex({ root: t.dir, serial: 1 }), {
      signer: signerFor(KEY_A), issuedAt: new Date("2026-09-19T00:00:00Z"),
    });
    const fetched = headFrom({ index: headIndex, revocations: headList, trust: trustDelegating([KEY_A]), sha: first });
    // Since #552's delta review (N1) such a head is not verified, and root
    // reads nothing of it: the run signs its own list beside the catalogue.
    assertEqual(fetched.verified, false, "a head whose list its own trust.json cannot verify was verified");
    const repaired = await signRun({
      root: t.dir, sourceCommit: first, head: fetched, now: "2026-09-19T01:00:00Z",
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]),
    });
    assertEqual(repaired.commit, true, `an unverified head stopped the run: ${repaired.refusals.join(" | ")}`);
    assertEqual(repaired.documents.revocations.signed_by?.join(","), KEY_A, "the list was not signed afresh by the delegated key");
    // SERVE-95 stays the last line for a head root believed verified, which
    // is what the rest of this test hands it.
    const head = { ...fetched, verified: true, verify_problems: [] };

    t.addListing("second-plugin");
    const sourceCommit = t.commit("a second listing");
    const now = "2026-09-19T01:00:00Z";

    // The fixture has to be able to produce the bad commit, or the refusal
    // below is asserting something that cannot happen. This is the run as the
    // PLAN sees it, with no key and no verification: it commits.
    const plan = await planRun({ root: t.dir, sourceCommit, head, now });
    assertEqual(plan.documents.revocations.decision, "unchanged", "the fixture's list is not the carried-forward one");
    assertEqual(plan.documents.index.decision, "changed", "the fixture's catalogue did not change");
    assertEqual(plan.refusals.join("; "), "", "the plan already refused, so the refusal below proves nothing");
    assertEqual(plan.commit, true, "the plan would not have committed, so there is nothing for SERVE-95 to stop");

    // And the run, which asks.
    const record = await signRun({
      root: t.dir, sourceCommit, head, now,
      available: [signerFor(KEY_A)],
      delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]),
    });
    assertEqual(record.key_mode, "normal",
      "compromise mode would refuse this carry for a different reason, and the test would pass without a caller");
    assertEqual(record.commit, false, "the run committed a document the trust.json beside it cannot verify");
    assertEqual(record.codes.includes("SIGNER_TRUST_REFUSED_DOCUMENT"), true,
      `the refusal is not reported as SERVE-95's: ${record.codes.join(" ")}`);
    assertEqual(record.refusals.length, 1, `one refusal, one document: ${record.refusals.join(" | ")}`);
    assert(record.refusals[0].includes(SIGNED_FILES.revocations) && record.refusals[0].includes("SERVE-95"),
      `the refusal has to name the document and the rule: ${record.refusals[0]}`);
    assertEqual(record.status, "red", "a run that publishes nothing reported green");
  });

  await test("a trust.json no root key signed plans no key and signs nothing", async () => {
    // TRUST-3: the keys are planned from the Source-Commit's trust.json, so it
    // is held to the root keys first. Three trust.json a writer could commit:
    // unsigned, signed by a well-formed key that is no root, and one whose
    // `signed` was edited after the root signed it. Each stops the run before
    // a key is planned; the same trust.json signed by the TEST root signs.
    const signedBy = (keyId, signed) => signEnvelope({ domain: TRUST_SCHEMA, signed, signers: [{ key_id: keyId, privateKey: loadTestRoot(keyId).privateKey }] });
    const good = trustDelegating([BOOTSTRAP]);
    const cases = [
      ["unsigned", { ...good, signatures: [] }],
      ["signed by a key that is no root", signedBy("TEST-ONLY-DO-NOT-TRUST-stranger", good.signed)],
      ["edited after the root signed it", { ...good, signed: { ...good.signed, serial: 9 } }],
    ];
    const opts = (t, sourceCommit) => ({
      root: t.dir, sourceCommit, head: { present: false }, now: "2026-09-19T00:00:00Z", available: [signerFor(BOOTSTRAP)],
    });
    for (const [what, trust] of cases) {
      const t = makeTree(`unanchored-${what.split(" ")[0]}`, { trustKeys: [BOOTSTRAP] });
      t.addListing("dice-roller");
      t.write(SIGNED_FILES.trust, trust);
      const sourceCommit = t.commit(`a trust.json ${what}`);
      let refused = null;
      try { await signRun(opts(t, sourceCommit)); } catch (e) { refused = e.message; }
      assert(refused !== null && refused.includes("is not signed by a root key"), `a trust.json ${what} was planned from: ${refused}`);
    }
    // The compiled roots are the default, and a TEST root is not one of them.
    const t = makeTree("anchored", { trustKeys: [BOOTSTRAP] });
    t.addListing("dice-roller");
    const sourceCommit = t.commit("a trust.json the TEST root signed");
    const record = await signRun(opts(t, sourceCommit));
    assertEqual(record.commit, true, `the TEST-root-signed trust.json did not sign: ${record.refusals.join(" | ")}`);
    let compiled = null;
    try { await prepareAndSign(opts(t, sourceCommit)); } catch (e) { compiled = e.message; }
    assert(compiled !== null && compiled.includes("is not signed by a root key"), "the default root keys accepted a TEST root");
  });

  await test("a trust.json that fails root's check is not published, and the withdrawal list still goes out against the head's", async () => {
    // Root's trust.json check: a root key signed it, its serial is not below
    // the head's, and it has not expired. One that fails is held at the head,
    // the keys are planned from the head's, and the list is signed alone.
    const signedBy = (keyId, signed) => signEnvelope({ domain: TRUST_SCHEMA, signed, signers: [{ key_id: keyId, privateKey: loadTestRoot(keyId).privateKey }] });
    const atHead = trustDelegating([KEY_A], 5);
    const cases = [
      ["a serial below the head's", signedBy(TEST_ROOT, { ...atHead.signed, serial: 4 }), "below the 5"],
      ["expired", signedBy(TEST_ROOT, { ...atHead.signed, serial: 6, expires_at: "2026-09-18T00:00:00Z" }), "expires at 2026-09-18"],
      ["unsigned", { ...atHead, signed: { ...atHead.signed, serial: 6 }, signatures: [] }, "not signed by a root key"],
      ["another trust.json at the head's serial", signedBy(TEST_ROOT, { ...atHead.signed, reusable_workflow_shas: ["f".repeat(40)] }), "with another `signed`"],
    ];
    for (const [what, trust, says] of cases) {
      const t = makeTree(`trust-held-${what.split(" ")[0]}`);
      t.write(SIGNED_FILES.trust, atHead);
      t.addListing("dice-roller");
      const first = t.commit("a listing");
      const issuedAt = new Date("2026-09-19T00:00:00Z");
      const head = headFrom({
        index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
        revocations: signRevocations({ signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signer: signerFor(KEY_A), issuedAt }),
        trust: atHead, sha: first,
      });
      t.write(SIGNED_FILES.trust, trust);
      t.addListing("second-plugin");
      t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
      const sourceCommit = t.commit(`a trust.json ${what}, a listing and an advisory`);
      let r = null;
      try {
        r = await signRun({ root: t.dir, sourceCommit, head, now: "2026-09-19T02:00:00Z",
          available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) });
      } catch (e) { assert(false, `${what}: the run threw instead of signing the list (${e.message})`); }
      assertEqual(`${r.documents.index.decision} ${r.documents.revocations.decision} ${r.commit}`, "carry changed true",
        `${what}: not the catalogue held and the list signed`);
      assertEqual(r.files[SIGNED_FILES.trust], head.bytes.trust, `${what}: the trust.json root refused was published`);
      assert(r.warnings.some((w) => w.includes(says)), `${what}: no warning names the reason: ${r.warnings.join(" | ")}`);
    }
    // The root ceremony's re-sign: the head's own `signed`, at its serial, under the other root key, publishes.
    const t = makeTree("trust-resigned-root-b");
    t.write(SIGNED_FILES.trust, atHead);
    t.addListing("dice-roller");
    const first = t.commit("a listing");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const head = headFrom({
      index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
      revocations: signRevocations({ signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signer: signerFor(KEY_A), issuedAt }),
      trust: atHead, sha: first,
    });
    const rotated = signedBy("TEST-ONLY-DO-NOT-TRUST-root-b", atHead.signed);
    t.write(SIGNED_FILES.trust, rotated);
    const sourceCommit = t.commit("trust.json re-signed by the next root, same serial");
    const r = await signRun({ root: t.dir, sourceCommit, head, now: "2026-09-19T02:00:00Z",
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) });
    assertEqual(`${r.documents.trust.decision} ${r.commit}`, "copied true", `the root's re-sign at the head's serial was not published: ${r.warnings.join(" | ")}`);
    assertEqual(JSON.parse(r.files[SIGNED_FILES.trust]).signatures[0].key_id, "TEST-ONLY-DO-NOT-TRUST-root-b", "the re-signed trust.json is not the one committed");
  });

  await test("a commit holds all four documents, and trust.json and root.json are the Source-Commit's bytes", async () => {
    // D2 and TRUST-3. The two documents the signer does NOT produce are copied
    // out of the tree it signed over, never regenerated and never re-signed:
    // this job holds no root key, and a trust.json assembled here would be a
    // trust.json the root ceremony did not make.
    //
    // This is also the FIRST run — no head, no branch — and it is run with the
    // bootstrap key id for the reason given at BOOTSTRAP above: without the
    // exemption the run that creates `signed` is the one run that cannot
    // succeed.
    const t = makeTree("four-documents", { trustKeys: [BOOTSTRAP] });
    t.addListing("dice-roller");
    const sourceCommit = t.commit("a listing");
    assertEqual(WINDOW_EXEMPT_KEY_IDS.join(","), BOOTSTRAP,
      "the exempt set is not the bootstrap key alone, so the first run below is testing something else");
    const record = await signRun({
      root: t.dir, sourceCommit, head: { present: false }, now: "2026-09-19T00:00:00Z",
      available: [signerFor(BOOTSTRAP)],
    });
    assertEqual(record.refusals.join("; "), "", "the first run refused");
    assertEqual(record.commit, true, "the first run, which creates `signed`, decided to commit nothing");
    assertEqual(Object.keys(record.files).sort().join(" "), Object.values(SIGNED_FILES).sort().join(" "),
      "a `signed` commit holds exactly four files");

    for (const name of ["trust", "root"]) {
      const onMain = fs.readFileSync(path.join(t.dir, SIGNED_FILES[name]), "utf8");
      assertEqual(record.files[SIGNED_FILES[name]], onMain, `${SIGNED_FILES[name]} is not main's bytes`);
    }
    assertEqual(record.index_source_commit, sourceCommit, "a freshly generated catalogue's Index-Source-Commit");
    // The served catalogue is the layout the committed one has (2026-11-22),
    // and the list keeps the indented layout every other document has.
    assertCatalogueLayout(record.files[SIGNED_FILES.index], "the signed catalogue");
    assertEqual(record.files[SIGNED_FILES.revocations], stableStringify(JSON.parse(record.files[SIGNED_FILES.revocations])),
      "the signed withdrawal list is not in the indented layout");

    // And `writeTree` puts them on disk untouched. A carry is byte-for-byte or
    // it is a new document whose signature was made over other bytes, so a
    // helpful re-serialise here would break exactly the path that only runs
    // when something has already gone wrong.
    const out = path.join(tmp, "four-documents-out");
    writeTree({ out, files: record.files });
    for (const [rel, bytes] of Object.entries(record.files)) {
      const back = fs.readFileSync(path.join(out, rel), "utf8");
      assertEqual(back.length, bytes.length, `${rel} changed length on the way to disk`);
      assertEqual(back, bytes, `${rel} did not round-trip`);
      assert(back.endsWith("}\n"), `${rel} lost its trailing newline`);
    }
  });

  // Contract §0.7 (since 2.16.0) at the last line: nothing the signer commits
  // carries a string no client can parse. The catalogue and the list are
  // generated, and their generators and `stableStringify` refuse such a
  // string; trust.json and root.json are BYTE COPIES of `main` (D2), and
  // until this check nothing between `main` and `signed` read their strings at
  // all. Every client parses each document whole with serde_json, so one lone
  // surrogate in root.json is four documents nobody can read. Two shapes, one
  // run each: the `\\ud800` escape JSON.parse admits, and the literal three
  // bytes that the signer's own git reader decodes to U+FFFD and forgets.
  await test("a trust.json or root.json that is not valid I-JSON is refused, escape or literal, and the run commits nothing", async () => {
    const cases = [
      ["root", "an escaped lone surrogate", (t) => t.write(SIGNED_FILES.root,
        '{\n  "roots": [],\n  "schema": "astra.registry.root/1",\n  "note": "\\ud800"\n}\n'), "unpaired surrogate U+D800"],
      ["trust", "a literal lone surrogate", (t) => {
        const text = stableStringify({ ...trustDelegating([BOOTSTRAP]), $comment: "LONE" });
        const [before, after] = text.split("LONE");
        fs.writeFileSync(path.join(t.dir, SIGNED_FILES.trust),
          Buffer.concat([Buffer.from(before), Buffer.from([0xed, 0xa0, 0x80]), Buffer.from(after)]));
      }, "not valid UTF-8"],
    ];
    for (const [name, what, spoil, says] of cases) {
      const t = makeTree(`not-ijson-${name}`, { trustKeys: [BOOTSTRAP] });
      t.addListing("dice-roller");
      spoil(t);
      const sourceCommit = t.commit(`a listing, and a ${SIGNED_FILES[name]} carrying ${what}`);
      const record = await signRun({
        root: t.dir, sourceCommit, head: { present: false }, now: "2026-09-19T00:00:00Z",
        available: [signerFor(BOOTSTRAP)],
      });
      assertEqual(record.commit, false, `the run committed a ${SIGNED_FILES[name]} carrying ${what}`);
      assert(record.codes.includes("SIGNER_DOCUMENT_NOT_IJSON"),
        `${what} in ${SIGNED_FILES[name]} is not reported by the signer's own check: ${record.codes.join(" ")}`);
      // The catalogue gate refuses too — `tools/validate.mjs` walks the same file
      // at the Source-Commit — and that refusal names the catalogue. This one is
      // the signer's own, over the document it would have copied.
      const mine = record.refusals.filter((r) => r.startsWith(`BLOCKED ${SIGNED_FILES[name]}: `) && r.includes(says));
      assertEqual(mine.length, 1, `the refusal has to name the document and what it carries: ${record.refusals.join(" | ")}`);
      assert(!/\p{Cs}/u.test(record.refusals.join(" ")), "a refusal carries the lone surrogate it refuses");
      assertEqual(record.status, "red", "a run that publishes nothing reported green");
    }
  });

  await test("a catalogue no key may sign yet is carried, and the withdrawal list still publishes", async () => {
    // SERVE-30's seven hours, inside a real run. The incoming key may sign the
    // LIST from the delegating commit — that is what carries it into
    // circulation — and may not sign the catalogue until clients have had time
    // to fetch the trust.json that delegates it. With no other key in the
    // environment the catalogue therefore cannot be signed at all this run, and
    // the answer is a carry with an alert, never a silent drop and never a
    // blocked run that holds the withdrawal back too.
    const t = makeTree("window-carry", { trustKeys: [KEY_B] });
    t.addListing("dice-roller");
    const first = t.commit("a listing");

    const headIndex = signIndex(buildIndex({ root: t.dir, serial: 1 }), {
      signer: signerFor(KEY_B), issuedAt: new Date("2026-09-19T00:00:00Z"),
    });
    const headList = signRevocations(
      { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } },
      { signer: signerFor(KEY_B), issuedAt: new Date("2026-09-19T00:00:00Z") },
    );
    const head = headFrom({ index: headIndex, revocations: headList, trust: trustDelegating([KEY_B]), sha: first });

    t.addListing("second-plugin");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const sourceCommit = t.commit("a second listing and an advisory");

    const record = await signRun({
      root: t.dir, sourceCommit, head, now: "2026-09-19T02:00:00Z",
      available: [signerFor(KEY_B)],
      // Delegated two hours ago: inside the seven.
      delegatedAt: new Map([[KEY_B, "2026-09-19T00:00:00Z"]]),
    });
    assertEqual(record.documents.index.decision, "carry", "the catalogue was signed inside the key's window");
    assertEqual(record.files[SIGNED_FILES.index], head.bytes.index, "the carry is not byte-for-byte the head's");
    assertEqual(record.documents.revocations.decision, "changed", "the withdrawal list waited for the catalogue");
    assertEqual(record.commit, true, "the run refused to publish the withdrawal");
    assertEqual(record.codes.includes("SIGNER_CARRIED_INDEX"), true, `${record.codes.join(" ")}`);
    assertEqual(record.codes.includes("SIGNER_NO_INDEX_KEY"), true, `${record.codes.join(" ")}`);
    assertEqual(record.alerts.length, 1, `every carry alerts: ${record.alerts.join(" | ")}`);
    assert(record.alerts[0].includes("after 7 h"), `the alert has to say when the refusal lifts: ${record.alerts[0]}`);
    assertEqual(record.status, "red", "a carry reported green");

    // D4: the carried catalogue keeps the Index-Source-Commit it was published
    // with. Here there is no head trailer to read, so it stays this run's — the
    // case that matters is the one below, in the commit message.
    assertEqual(typeof record.index_source_commit, "string", "no Index-Source-Commit at all");
  });

  await test("R9b's retirement on a red day carries the catalogue and publishes the list, and only the committed record makes it one", async () => {
    // D10, decided 2026-09-23 (contract 0.38.0): SERVE-30's overlap is for a
    // planned retirement, and a compromise drops the key and re-signs at once.
    // The day that turns on it is R9b's: the trust.json that ends the overlap
    // drops the outgoing key, and the catalogue's gates happen to fail. Read as
    // a compromise, the catalogue may not be carried, the run is blocked, and
    // a blocked run commits NOTHING — the withdrawal list included (D2). Read
    // as the retirement it is, the dual-signed catalogue is carried, it
    // verifies under the new trust.json (SERVE-95 asks, in this run), and the
    // list publishes.
    //
    // Three runs over one tree, each through `signRun`, which is the only
    // reader of the record: with no record; with the record in the WORKING
    // TREE only, which a run must not read; and with it committed.
    const t = makeTree("retirement-red-day", { trustKeys: [KEY_A, KEY_B] });
    t.addListing("dice-roller");
    const first = t.commit("a listing, both keys delegated");
    const issuedAt = new Date("2026-09-18T00:00:00Z");
    const both = [signerFor(KEY_A), signerFor(KEY_B)];
    const catalogue = buildIndex({ root: t.dir, serial: 1 });
    const headIndex = signIndex(catalogue, { signers: both, issuedAt });
    const headList = signRevocations(
      { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signers: both, issuedAt },
    );
    const head = headFrom({ index: headIndex, revocations: headList, trust: trustDelegating([KEY_A, KEY_B]), sha: first });

    // The root ceremony that ends the overlap, a listing that makes the
    // catalogue's gate fail, and an advisory so the list has changed.
    t.write(SIGNED_FILES.trust, trustDelegating([KEY_B], 2));
    t.write("plugins/broken/plugin.json", "{ this is not JSON");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const unrecorded = t.commit("R9b: the outgoing key retired, on a day a listing is broken");
    const run = (sourceCommit) => signRun({
      root: t.dir, sourceCommit, head, now: "2026-09-19T00:00:00Z",
      available: [signerFor(KEY_B)],
      delegatedAt: new Map([[KEY_A, "2026-01-01T00:00:00Z"], [KEY_B, "2026-06-01T00:00:00Z"]]),
    });

    const record = { schema: RETIREMENTS_SCHEMA, retirements: [{ key_id: KEY_A, retired_from: "2026-09-18T12:00:00Z" }] };
    t.write(RETIREMENTS_PATH, record);
    const dirty = await run(unrecorded);
    assertEqual(dirty.key_mode, "compromise",
      "the record was read from the working tree; the run reads its inputs at the Source-Commit and nowhere else");
    assertEqual(dirty.documents.index.decision, "blocked", "a compromise carried a catalogue");
    assertEqual(dirty.commit, false, "the fixture's red catalogue did not block the compromise run");

    const retired = await run(t.commit("the retirement, recorded"));
    assertEqual(retired.key_mode, "retirement", "a recorded retirement read as a compromise");
    assertEqual(retired.documents.index.decision, "carry", "the red catalogue was not carried on the retirement day");
    assertEqual(retired.files[SIGNED_FILES.index], head.bytes.index, "the carry is not byte-for-byte the head's");
    assertEqual(retired.documents.revocations.decision, "changed", "the withdrawal list did not publish");
    assertEqual(retired.refusals.join(" | "), "",
      "the carried catalogue did not verify beside the trust.json that drops the outgoing key");
    assertEqual(retired.commit, true, "the retirement day committed nothing");

    // And the record cannot make an unsafe carry: a head catalogue signed by
    // the retired key ALONE is refused beside the new trust.json, record or not.
    const soloIndex = signIndex(catalogue, { signer: signerFor(KEY_A), issuedAt });
    const soloHead = headFrom({ index: soloIndex, revocations: headList, trust: trustDelegating([KEY_A, KEY_B]), sha: first });
    const solo = await signRun({
      root: t.dir, sourceCommit: t.head(), head: soloHead, now: "2026-09-19T00:00:00Z",
      available: [signerFor(KEY_B)],
      delegatedAt: new Map([[KEY_A, "2026-01-01T00:00:00Z"], [KEY_B, "2026-06-01T00:00:00Z"]]),
    });
    assertEqual(solo.key_mode, "retirement", "the solo-signed head changed the mode");
    assertEqual(solo.commit, false, "a record carried a catalogue the new trust.json cannot verify");
    assertEqual(solo.codes.includes("SIGNER_TRUST_REFUSED_DOCUMENT"), true,
      `the refusal is not SERVE-95's: ${solo.codes.join(" ")}`);
  });

  await test("the commit message carries D2's trailers, Built-From among them, and a carry keeps its Index-Source-Commit", async () => {
    // The trailers are not decoration: `tools/served-set/provenance.mjs` reads
    // `Run:` and `Source-Commit:` to decide whether a `signed` commit was made
    // by a signer run at all (SERVE-90), and `Index-Source-Commit` is what says
    // which tree a CARRIED catalogue was generated from. Parsed back with the
    // same reader that check uses, so a message this test accepts is a message
    // that check accepts.
    const source = "c".repeat(40);
    const carriedFrom = "d".repeat(40);
    const run = "https://github.com/mihailinl/astra-registry/actions/runs/123456";
    const record = {
      source_commit: source,
      index_source_commit: carriedFrom,
      serials: { index: 46, revocations: 3 },
      documents: { index: { decision: "carry", serial: 45 }, revocations: { decision: "changed", serial: 3 } },
      alerts: ["CARRY registry/v1/index.json: a listing does not validate."],
    };
    const trailers = trailersOf(commitMessage(record, run));
    assertEqual(trailers["Source-Commit"], source, "Source-Commit");
    assertEqual(trailers.Run, run, "Run");
    assertEqual(trailers.Signer, "sign.yml", "Signer");
    assertEqual(trailers["Index-Source-Commit"], carriedFrom,
      "a carried catalogue must keep the Source-Commit of the tree it was generated from, not take this run's");

    const fresh = { ...record, index_source_commit: source, documents: { index: { decision: "changed", serial: 46 }, revocations: { decision: "unchanged", serial: 3 } }, alerts: [] };
    assertEqual(trailersOf(commitMessage(fresh, run))["Index-Source-Commit"], source,
      "a freshly generated catalogue's Index-Source-Commit is this run's Source-Commit");
    assert(commitMessage(record, run).includes("CARRY registry/v1/index.json"),
      "the carry is not in the commit message, so `git log signed` cannot say why a document stopped moving");

    // Contract 6.56.0 (SERVE-50): `Built-From`, the full `main` sha the catalogue was built from, one line in the
    // trailer block, under the subject that has always been `... at <sha12>`.
    const FULL = /^[0-9a-f]{40}$/;
    for (const [what, r, want] of [["carried", record, carriedFrom], ["fresh", fresh, source]]) {
      const message = commitMessage(r, run);
      assertEqual(trailersOf(message)["Built-From"], want, `${what}: Built-From is not the main commit the catalogue was built from`);
      assert(FULL.test(trailersOf(message)["Built-From"]), `${what}: Built-From is not 40 lowercase hex`);
      assertEqual(message.match(/^Built-From:/gm).length, 1, `${what}: Built-From is not exactly one line`);
      assert(message.trimEnd().split("\n").at(-1).startsWith("Built-From: "), `${what}: Built-From is not in the trailer block, at its end`);
      assertEqual(message.split("\n")[0], `signed: catalogue ${r.serials.index}, withdrawal list 3 at ${source.slice(0, 12)}`,
        `${what}: the subject changed`);
    }
    // `--no-built-from` (`{ builtFrom: false }`) is the message the rehearsal cuts made before 6.56.0 have, byte for
    // byte: their commit shas are pinned, so it is the same text with that one line gone and nothing else moved.
    const legacy = commitMessage(fresh, run, { builtFrom: false });
    assertEqual(legacy, commitMessage(fresh, run).replace(/^Built-From: .*\n/m, ""), "the legacy message differs by more than Built-From");
    assert(!/Built-From/.test(legacy), "the legacy message still carries Built-From");
    assert(legacy.endsWith(`Index-Source-Commit: ${source}\n`), "the legacy message does not end where it used to");
  });

  await test("contract 6.56.0: a signed commit a real run writes carries `Built-From`, the full sha of the main commit the catalogue was built from", async () => {
    const t = makeTree("built-from");
    t.addListing("dice-roller");
    const m0 = t.commit("a listing");
    const available = [signerFor(KEY_A)];
    const delegatedAt = new Map([[KEY_A, "2026-09-01T00:00:00Z"]]);
    const RUN_URL = "https://github.com/mihailinl/astra-registry/actions/runs/44";
    const run = (sourceCommit, head, now) => signRun({ root: t.dir, sourceCommit, head, now, available, delegatedAt });
    const written = (record, parent) => {
      const sha = buildSignedCommit({ root: t.dir, files: record.files, parent, message: commitMessage(record, RUN_URL) });
      return { sha, message: t.git("log", "-1", "--format=%B", sha),
        head: headFrom({
          index: JSON.parse(record.files[SIGNED_FILES.index]), revocations: JSON.parse(record.files[SIGNED_FILES.revocations]),
          trust: JSON.parse(record.files[SIGNED_FILES.trust]), sha,
        }) };
    };
    // Opening commit: no head, the catalogue is built from this run's Source-Commit.
    const first = written(await run(m0, { present: false }, "2026-09-19T00:00:00Z"), null);
    assertEqual(trailersOf(first.message)["Built-From"], m0, "the opening commit's Built-From is not its Source-Commit");
    assert(/^[0-9a-f]{40}$/.test(trailersOf(first.message)["Built-From"]), "Built-From is not 40 lowercase hex in the commit git stored");
    assertEqual(first.message.split("\n")[0], `signed: catalogue 1, withdrawal list 1 at ${m0.slice(0, 12)}`, "the subject changed");
    // A later main commit that changes nothing under plugins/: a re-sign names it, and Built-From follows.
    t.write("docs/notes.md", "a note\n");
    const m1 = t.commit("a note, outside plugins/");
    const second = written(await run(m1, first.head, "2026-09-20T00:00:00Z"), first.sha);
    assertEqual(trailersOf(second.message)["Built-From"], m1, "a re-sign's Built-From is not the new Source-Commit");
    assertEqual(trailersOf(second.message)["Source-Commit"], m1, "the fixture's Source-Commit is not the main commit it names");
    assertEqual(trailersOf(second.message)["Built-From"], trailersOf(second.message)["Index-Source-Commit"],
      "Built-From and Index-Source-Commit are one value under two names");
  });

  // ── the lineage guard (TRUST-43a, contract 3.5.0) ──────────────────────────
  //
  // The plugins service holds a `signed` commit whose Index-Source-Commit
  // neither equals nor descends from the served one's: at an equal serial
  // under 3.5.0's rule, at a higher one under bullet 4. A changed or re-signed
  // catalogue names this run's Source-Commit, so the signer refuses a run whose
  // Source-Commit does not equal or descend from `signed`'s Index-Source-Commit.
  // sign.yml always passes main's head, which does. The guard is for every
  // other caller: a shell, a rehearsal generator, a workflow edited later. The
  // first case is the commit TRUST-43a exists to refuse: a side branch forked
  // before the served trailer, at the same DEC-9 count.

  await test("a run whose Source-Commit does not descend from `signed`'s Index-Source-Commit is refused, a side branch at the same count included, and one that does commits", async () => {
    const t = makeTree("lineage-guard");
    t.addListing("dice-roller");
    const m0 = t.commit("a listing");
    const available = [signerFor(KEY_A)];
    const delegatedAt = new Map([[KEY_A, "2026-09-01T00:00:00Z"]]);
    const RUN_URL = "https://github.com/mihailinl/astra-registry/actions/runs/43";
    const run = (sourceCommit, head, now) => signRun({ root: t.dir, sourceCommit, head, now, available, delegatedAt });
    // `signed`'s head as the signer reads it: a real commit, with its trailers.
    const commitAsHead = (record, parent) => headFrom({
      index: JSON.parse(record.files[SIGNED_FILES.index]),
      revocations: JSON.parse(record.files[SIGNED_FILES.revocations]),
      trust: JSON.parse(record.files[SIGNED_FILES.trust]),
      sha: buildSignedCommit({ root: t.dir, files: record.files, parent, message: commitMessage(record, RUN_URL) }),
    });

    const s0 = commitAsHead(await run(m0, { present: false }, "2026-09-19T00:00:00Z"), null);
    t.write("docs/notes.md", "a note\n");
    const m1 = t.commit("a note, outside plugins/");
    const second = await run(m1, s0, "2026-09-20T00:00:00Z");
    assertEqual(`${second.documents.index.decision} ${second.commit} ${second.index_source_commit === m1}`, "resign true true",
      "the fixture's head is not a re-sign naming m1, so the served Index-Source-Commit is not the one the cases assume");
    const head = commitAsHead(second, s0.sha);

    t.git("checkout", "-q", "-b", "side", m0);
    t.write("docs/side.md", "from a branch forked before the served Index-Source-Commit\n");
    const side = t.commit("a side branch, forked before the served Index-Source-Commit");
    assertEqual(serialsAt({ root: t.dir, sha: side }).index, serialsAt({ root: t.dir, sha: m1 }).index,
      "the side branch is not at the served catalogue's serial, so it is not the commit TRUST-43a's equal-serial rule refuses");

    // 25 hours after the head: a re-sign, which would name the Source-Commit.
    const LATER = "2026-09-21T01:00:00Z";
    for (const [what, sourceCommit] of [["a side branch forked before it, at the same count", side], ["an older commit of main", m0]]) {
      t.git("checkout", "-q", "--detach", sourceCommit);
      const record = await run(sourceCommit, head, LATER);
      assertEqual(record.commit, false,
        `${what}: the run would commit a catalogue naming ${sourceCommit.slice(0, 12)}, which does not descend from the ` +
        `served Index-Source-Commit ${m1.slice(0, 12)}, and the plugins service holds that commit (TRUST-43a)`);
      assert(record.codes.includes("SIGNER_BLOCKED"), `${what}: the refusal is not reported as a block: ${record.codes.join(" ")}`);
      assert(record.refusals.some((r) => r.includes("TRUST-43a") && r.includes(m1.slice(0, 12)) && r.includes(sourceCommit.slice(0, 12))),
        `${what}: the refusal has to name the rule, the served Index-Source-Commit and this Source-Commit: ${record.refusals.join(" | ")}`);
      assertEqual(record.status, "red", `${what}: a run that publishes nothing reported green`);
    }

    t.git("checkout", "-q", "main");
    t.git("merge", "-q", "--no-ff", "-m", "merge the side branch", "side");
    const merge = t.head();
    for (const [what, sourceCommit] of [["the served Index-Source-Commit itself", m1], ["a merge of that side branch, which descends from it", merge]]) {
      t.git("checkout", "-q", "--detach", sourceCommit);
      const record = await run(sourceCommit, head, LATER);
      assertEqual(`${record.commit} ${record.refusals.join(" | ")}`, "true ", `${what}: the run was refused`);
      assertEqual(record.index_source_commit, sourceCommit, `${what}: the re-sign does not name this run's Source-Commit`);
    }
    t.git("checkout", "-q", "main");
  });

  await test("the lineage guard asks nothing of the first run, which has no `signed` head to descend from", async () => {
    const t = makeTree("lineage-guard-first");
    t.addListing("dice-roller");
    const m0 = t.commit("a listing");
    const record = await signRun({
      root: t.dir, sourceCommit: m0, head: { present: false }, now: "2026-09-19T00:00:00Z",
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]),
    });
    assertEqual(`${record.commit} ${record.refusals.join(" | ")}`, "true ",
      "the run that creates `signed` was refused, and with no head there is no Index-Source-Commit to descend from");
    assertEqual(record.index_source_commit, m0, "the first catalogue does not name its own Source-Commit");
  });

  await test("the first `signed` commit is an orphan, the next is its child, and neither touches the working tree", async () => {
    // Plumbing, and never `git checkout signed`. The working tree in the
    // publish job is `main` at the Source-Commit — the tree the documents were
    // generated from — and a job that switches branches to make a commit is a
    // job whose failure leaves a checkout of `signed` behind for whatever runs
    // next. It also gives the run that CREATES the branch the same code path as
    // every run after it.
    const t = makeTree("plumbing");
    t.addListing("dice-roller");
    t.commit("a listing");
    const before = t.git("rev-parse", "--abbrev-ref", "HEAD");
    const tracked = t.git("ls-files").split("\n").sort().join("\n");

    const files = { [SIGNED_FILES.index]: "{}\n", [SIGNED_FILES.revocations]: "{}\n", [SIGNED_FILES.trust]: "{}\n", [SIGNED_FILES.root]: "{}\n" };
    const first = buildSignedCommit({ root: t.dir, files, parent: null, message: "first\n\nSigner: sign.yml\n" });
    assertEqual(t.git("rev-list", "--count", first), "1", "the first `signed` commit has a parent");
    assertEqual(
      t.git("ls-tree", "-r", "--name-only", first).split("\n").sort().join(" "),
      Object.values(SIGNED_FILES).sort().join(" "),
      "the `signed` tree holds something other than the four documents",
    );

    const second = buildSignedCommit({
      root: t.dir, files: { ...files, [SIGNED_FILES.index]: '{"x":1}\n' }, parent: first, message: "second\n",
    });
    assertEqual(t.git("rev-parse", `${second}^`), first, "the second commit is not the first's child");

    assertEqual(t.git("rev-parse", "--abbrev-ref", "HEAD"), before, "the working tree changed branch");
    assertEqual(t.git("ls-files").split("\n").sort().join("\n"), tracked, "the working tree's index changed");
    assertEqual(t.git("status", "--porcelain"), "", "the working tree is dirty after making a commit in it");
    assert(!fs.existsSync(path.join(t.dir, ".git", "astra-signer-index")),
      "the signer's temporary index was left behind, so the next `git` call in this job reads it");
  });

  await test("the push is retried while the plan holds, and refused the moment `signed` has moved", async () => {
    // "Fast-forward only, retried after a fetch only while the plan still
    // holds" (RC-R1-2). The plan holds iff `signed`'s head is still the commit
    // this run planned against. If it is not, the documents in hand were
    // generated and signed against a head that is gone — pushing them would
    // either lose that commit or stack a document on a parent it was never
    // compared with, and TRUST-28's equal-serial rule and SERVE-36 are both
    // decided against that parent.
    const bare = path.join(tmp, "push-remote.git");
    execFileSync("git", ["init", "-q", "--bare", "-b", "main", bare], { env: fixtureEnv(bare) });
    const t = makeTree("push");
    t.addListing("dice-roller");
    t.commit("a listing");
    t.git("remote", "add", "origin", bare);
    t.git("push", "-q", "origin", "main");

    const files = { [SIGNED_FILES.index]: "{}\n", [SIGNED_FILES.revocations]: "{}\n", [SIGNED_FILES.trust]: "{}\n", [SIGNED_FILES.root]: "{}\n" };
    const first = buildSignedCommit({ root: t.dir, files, parent: null, message: "first\n" });
    const opening = pushSigned({ root: t.dir, sha: first, parent: null });
    assertEqual(opening.pushed, true, `the first push failed: ${opening.reason}`);
    assertEqual(opening.attempts, 1, "the opening push took more than one attempt");
    assertEqual(t.git("ls-remote", "origin", "refs/heads/signed").split("\t")[0], first, "`signed` is not at the new commit");

    // Somebody else moves `signed`. From this run's point of view that is a
    // second publisher, a run that overtook it, or a hand push; all three are
    // the same fact and the same answer.
    const overtaking = buildSignedCommit({
      root: t.dir, files: { ...files, [SIGNED_FILES.index]: '{"someone":"else"}\n' }, parent: first, message: "overtaking\n",
    });
    t.git("push", "-q", "origin", `${overtaking}:refs/heads/signed`);

    const mine = buildSignedCommit({
      root: t.dir, files: { ...files, [SIGNED_FILES.index]: '{"mine":true}\n' }, parent: first, message: "mine\n",
    });
    const refused = pushSigned({ root: t.dir, sha: mine, parent: first, attempts: 3 });
    assertEqual(refused.pushed, false, "a push whose parent is no longer the head succeeded, which means it was forced");
    assertEqual(refused.attempts, 1, "the run kept retrying a push whose plan had stopped holding");
    assertEqual(refused.head, overtaking, "the refusal does not say where `signed` actually is");
    assert(refused.reason.includes("no longer holds"), refused.reason);
    assertEqual(t.git("ls-remote", "origin", "refs/heads/signed").split("\t")[0], overtaking,
      "the other publisher's commit was overwritten");
  });

  await test("an equal-serial re-sign is the schedule's: a push or workflow_run run leaves it alone until 34 h, and the CLI reads the event", async () => {
    // ROLL-14's first condition is three CONSECUTIVE UNATTENDED re-signs, and
    // on 2026-09-24 four of the five re-signs `signed` had ever received were
    // fired by a `push`: a pull request merged minutes after the 20-hour mark
    // took the refresh from the schedule and reset the count (ops
    // notes/state.md, RC-R1-9(c)). The decision was blind to what started the
    // run. So this is asked through the command line `sign.yml` runs, with
    // `--event` as sign.yml passes it, and with GITHUB_EVENT_NAME set to
    // something else to show the flag, not the environment, decides: an event
    // that never reaches the plan is a rule that holds only in a unit test.
    const t = makeTree("event-cadence", { trustKeys: [BOOTSTRAP] });
    t.addListing("dice-roller");
    const sourceCommit = t.commit("a listing");
    const T0 = Date.parse("2026-09-20T00:00:00Z");
    const at = (hours) => new Date(T0 + hours * 3600 * 1000).toISOString().replace(/\.\d+Z$/, "Z");
    const opening = await signRun({
      root: t.dir, sourceCommit, head: { present: false }, now: at(0), available: [signerFor(BOOTSTRAP)],
    });
    assertEqual(opening.commit, true, "the opening run, which creates `signed`, committed nothing");
    const signedSha = buildSignedCommit({
      root: t.dir, files: opening.files, parent: null, message: commitMessage(opening, "https://example.invalid/runs/1"),
    });
    t.git("update-ref", "refs/heads/signed", signedSha);
    t.git("remote", "add", "origin", t.dir);

    const RUN = path.join(import.meta.dirname, "..", "signer", "run.mjs");
    const PREPARE = path.join(import.meta.dirname, "..", "signer", "prepare.mjs");
    const cli = (event, hours) => {
      const out = path.join(tmp, `event-cadence-${event ?? "none"}-${event === "" ? "empty-" : ""}${hours}`);
      const record = `${out}.json`;
      // Nothing of the job this suite runs in may reach the child: not its
      // GITHUB_OUTPUT (the child would append to the real step's outputs),
      // not its own event, and never a signing key (`--test-key` refuses one).
      const env = Object.fromEntries(Object.entries(fixtureEnv(t.dir)).filter(([k]) =>
        !k.startsWith("GITHUB_") && !k.startsWith("ASTRA_INDEX_SIGNING_KEY")));
      env.GITHUB_EVENT_NAME = "pull_request";
      // The prepare job's step, then the publish job's, as sign.yml runs them (contract 6.48.0).
      const prepared = `${out}.prepared`;
      const prep = spawnSync(process.execPath, [PREPARE, "--step", "prepare", "--root", t.dir, "--source-commit", sourceCommit,
        "--out", prepared], { env, encoding: "utf8" });
      if (prep.status !== 0) return { status: prep.status, said: `${prep.stdout}${prep.stderr}`, record: null };
      const r = spawnSync(process.execPath, [
        RUN, "--step", "sign", "--root", t.dir, "--source-commit", sourceCommit, "--prepared", prepared, "--now", at(hours),
        ...(event === null ? [] : ["--event", event]),
        "--test-key", `${BOOTSTRAP}=${KEY_A}`, "--out", out, "--record", record,
      ], { env, encoding: "utf8" });
      return {
        status: r.status,
        said: `${r.stdout}${r.stderr}`,
        record: r.status === 0 ? JSON.parse(fs.readFileSync(record, "utf8")) : null,
      };
    };
    const expect = (event, hours, resigned) => {
      const r = cli(event, hours);
      const who = `${event ?? "a run with no --event"} at ${hours} h`;
      assertEqual(r.status, 0, `${who} exited ${r.status}: ${r.said}`);
      for (const name of ["index", "revocations"]) {
        assertEqual(r.record.documents[name].decision, resigned ? "resign" : "unchanged",
          `${who}: the ${name} decision`);
      }
      assertEqual(r.record.commit, resigned, `${who}: commit`);
    };
    expect("schedule", 20, true);
    expect("workflow_dispatch", 20, true);
    expect("push", 25, false);
    expect("workflow_run", 25, false);
    expect("push", 33, false);
    expect("push", 34, true);
    expect("workflow_run", 34, true);
    expect("schedule", 19, false);
    expect(null, 20, true);

    const odd = cli("pull_request", 25);
    assertEqual(odd.status, 2, `an event sign.yml does not list was planned anyway: ${odd.said}`);
    assert(odd.said.includes("pull_request") && odd.said.includes("RESIGN_HOURS_BY_EVENT"),
      `the refusal does not name the event: ${odd.said}`);
    const empty = cli("", 25);
    assertEqual(empty.status, 2, `an empty --event was planned as a shell run: ${empty.said}`);
  });

  // ── trust.json and root.json publish on their own (2026-10-12) ───────────
  //
  // Found doing the root ceremony for real: registry #426 merged trust.json
  // serial 3 as `beedffa`, and sign.yml's push run 38197920341 logged
  // `catalogue 57 (unchanged), list 16 (unchanged); commit=false`, then
  // `nothing changed at this Source-Commit`. `planRun` decided from the
  // catalogue and the list alone, and a `signed` commit carries four
  // documents (D2), so a Source-Commit that changed only trust.json committed
  // nothing until the list happened to cross its 20-hour re-sign. No test had
  // a Source-Commit that changed only trust.json, and the dry run stops
  // before publication, so this is asked through both steps `sign.yml` runs,
  // on a `push`, the event whose re-sign waits 34 h.
  await test("a Source-Commit that changes only trust.json, or only root.json, publishes at once on a push run with the catalogue and the list byte for byte; one that changes neither commits nothing", async () => {
    const t = makeTree("copy-only", { trustKeys: [BOOTSTRAP] });
    t.addListing("dice-roller");
    const listed = t.commit("a listing");
    const T0 = Date.parse("2026-10-12T00:00:00Z");
    const at = (hours) => new Date(T0 + hours * 3600 * 1000).toISOString().replace(/\.\d+Z$/, "Z");
    const opening = await signRun({
      root: t.dir, sourceCommit: listed, head: { present: false }, now: at(0), available: [signerFor(BOOTSTRAP)],
    });
    assertEqual(opening.commit, true, "the opening run, which creates `signed`, committed nothing");
    const openingSha = buildSignedCommit({
      root: t.dir, files: opening.files, parent: null, message: commitMessage(opening, "https://example.invalid/runs/1"),
    });
    t.git("update-ref", "refs/heads/signed", openingSha);
    t.git("remote", "add", "origin", t.dir);

    const RUN = path.join(import.meta.dirname, "..", "signer", "run.mjs");
    // Nothing of the job this suite runs in reaches the child: not its
    // GITHUB_OUTPUT, not its event, and never a signing key.
    const env = Object.fromEntries(Object.entries(fixtureEnv(t.dir)).filter(([k]) =>
      !k.startsWith("GITHUB_") && !k.startsWith("ASTRA_INDEX_SIGNING_KEY")));
    const PREPARE = path.join(import.meta.dirname, "..", "signer", "prepare.mjs");
    const node = (args, script = RUN) => {
      const r = spawnSync(process.execPath, [script, ...args], { env, encoding: "utf8" });
      return { status: r.status, said: `${r.stdout}${r.stderr}` };
    };
    const blob = (ref, rel) => t.git("show", `${ref}:${rel}`);
    // `sign.yml`'s prepare job and its publish job's two steps, as it runs them on a push.
    const publish = (label, sourceCommit, hours) => {
      const out = path.join(tmp, `copy-only-${label}`);
      const recordFile = `${out}.json`;
      const before = t.git("rev-parse", "refs/heads/signed");
      const prepared = `${out}.prepared`;
      const prep = node(["--step", "prepare", "--root", t.dir, "--source-commit", sourceCommit, "--out", prepared], PREPARE);
      assertEqual(prep.status, 0, `${label}: the prepare step exited ${prep.status}: ${prep.said}`);
      const sign = node([
        "--step", "sign", "--root", t.dir, "--source-commit", sourceCommit, "--prepared", prepared, "--now", at(hours), "--event", "push",
        "--test-key", `${BOOTSTRAP}=${KEY_A}`, "--out", out, "--record", recordFile,
      ]);
      assertEqual(sign.status, 0, `${label}: the sign step exited ${sign.status}: ${sign.said}`);
      const commit = node(["--step", "commit", "--root", t.dir, "--record", recordFile, "--tree", out]);
      assertEqual(commit.status, 0, `${label}: the commit step exited ${commit.status}: ${commit.said}`);
      return {
        before,
        after: t.git("rev-parse", "refs/heads/signed"),
        record: JSON.parse(fs.readFileSync(recordFile, "utf8")),
        said: `${sign.said}${commit.said}`,
      };
    };
    const carriedByteForByte = (label, r) => {
      for (const name of ["index", "revocations"]) {
        assertEqual(r.record.documents[name].decision, "unchanged", `${label}: the ${name} decision`);
        assertEqual(blob(r.after, SIGNED_FILES[name]), blob(r.before, SIGNED_FILES[name]),
          `${label}: ${SIGNED_FILES[name]} is not the previous \`signed\` commit's bytes`);
      }
      assertEqual(r.record.refusals.join(" | "), "", `${label}: the run was refused`);
      assertEqual(r.record.status, "green", `${label}: a copy-only commit raised the alarm`);
    };

    // A root ceremony's trust.json, and nothing else.
    t.write(SIGNED_FILES.trust, trustDelegating([BOOTSTRAP], 2));
    const trustOnly = t.commit("the root ceremony: trust.json at serial 2, nothing else");
    const trust = publish("trust", trustOnly, 1);
    assertEqual(trust.record.commit, true, `a Source-Commit that changed only trust.json committed nothing: ${trust.said}`);
    assert(trust.said.includes(`${SIGNED_FILES.trust} changed at this Source-Commit; commit=true`),
      `the summary line does not say why an unchanged catalogue and list committed: ${trust.said}`);
    assert(trust.after !== trust.before, "the commit step reported success and `signed` did not move");
    assertEqual(t.git("rev-parse", `${trust.after}^`), trust.before, "the copy-only commit is not a child of the last (SERVE-18)");
    assertEqual(blob(trust.after, SIGNED_FILES.trust), blob(trustOnly, SIGNED_FILES.trust),
      "`signed`'s trust.json is not main's bytes at the Source-Commit (TRUST-3)");
    assertEqual(trailersOf(t.git("log", "-1", "--format=%B", trust.after))["Source-Commit"], trustOnly,
      "the copy-only commit names another Source-Commit");
    carriedByteForByte("trust", trust);

    // root.json alone.
    t.write(SIGNED_FILES.root, { ...ROOT_DOC, $comment: "a root.json the ceremony rewrote" });
    const rootOnly = t.commit("root.json, nothing else");
    const rootRun = publish("root", rootOnly, 2);
    assertEqual(rootRun.record.commit, true, `a Source-Commit that changed only root.json committed nothing: ${rootRun.said}`);
    assert(rootRun.said.includes(`${SIGNED_FILES.root} changed at this Source-Commit; commit=true`), rootRun.said);
    assert(!rootRun.said.includes(`${SIGNED_FILES.trust} changed`), `the unchanged trust.json is named as changed: ${rootRun.said}`);
    assertEqual(blob(rootRun.after, SIGNED_FILES.root), blob(rootOnly, SIGNED_FILES.root), "`signed`'s root.json is not main's");
    assertEqual(blob(rootRun.after, SIGNED_FILES.trust), blob(trust.after, SIGNED_FILES.trust), "trust.json moved with root.json");
    carriedByteForByte("root", rootRun);

    // Neither, and nothing else the signer publishes: still a no-op.
    t.write("README.md", "a sentence that is not signed\n");
    const neither = t.commit("a README, nothing signed");
    const quiet = publish("neither", neither, 3);
    assertEqual(quiet.record.commit, false, `a Source-Commit that changed nothing signed made a commit: ${quiet.said}`);
    assertEqual(quiet.after, quiet.before, "`signed` moved on a Source-Commit that changed nothing it holds");
    assert(!quiet.said.includes("changed at this Source-Commit;"), `an unchanged copy is named as changed: ${quiet.said}`);
    assert(quiet.said.includes("nothing changed at this Source-Commit"), quiet.said);
  });

  await test("a trust.json that drops the key the unchanged documents are signed by still commits nothing, and a recorded retirement over a dual-signed head publishes", async () => {
    // The one refusal on a copy-only commit, and it is SERVE-95's: the
    // catalogue and the list are re-committed byte for byte, so beside a
    // trust.json that no longer delegates their signer they are documents
    // SERVE-15 refuses, and SERVE-91 would then refuse all four. D10 step 4
    // wants both re-signed in that run instead (plan.mjs's header); until the
    // plan does that, the run must be refused, not published.
    const t = makeTree("copy-only-drop", { trustKeys: [KEY_A, KEY_B] });
    t.addListing("dice-roller");
    const first = t.commit("a listing, both keys delegated");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const now = "2026-09-19T01:00:00Z";
    const catalogue = buildIndex({ root: t.dir, serial: 1 });
    const list = { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } };
    const delegatedAt = new Map([[KEY_A, "2026-01-01T00:00:00Z"], [KEY_B, "2026-06-01T00:00:00Z"]]);
    const push = RESIGN_HOURS_BY_EVENT.push;
    const run = (head, sourceCommit) => signRun({
      root: t.dir, sourceCommit, head, now, available: [signerFor(KEY_B)], delegatedAt, resignAfterHours: push,
    });

    t.write(SIGNED_FILES.trust, trustDelegating([KEY_B], 2));
    const dropped = t.commit("trust.json drops KEY_A, and nothing else");

    // KEY_A alone signed what `signed` holds, as it does inside SERVE-30's
    // seven hours, or on any day before an incoming key exists.
    const solo = headFrom({
      index: signIndex(catalogue, { signer: signerFor(KEY_A), issuedAt }),
      revocations: signRevocations(list, { signer: signerFor(KEY_A), issuedAt }),
      trust: trustDelegating([KEY_A, KEY_B]),
      sha: first,
    });
    // The plan has to want this commit, or the refusal below is the old
    // silence and proves nothing about the guard.
    const plan = await planRun({ root: t.dir, sourceCommit: dropped, head: solo, now, resignAfterHours: push });
    assertEqual(`${plan.documents.index.decision} ${plan.documents.revocations.decision}`, "unchanged unchanged",
      "the fixture changed a document, so this is not a copy-only commit");
    assertEqual(plan.copies.trust.decision, "changed", "the plan did not see trust.json change");
    assertEqual(plan.commit_reasons.join(" | "), `${SIGNED_FILES.trust} changed at this Source-Commit`, "the plan's reasons");
    assertEqual(plan.commit, true, "the plan would not commit a changed trust.json");

    const refused = await run(solo, dropped);
    assertEqual(refused.key_mode, "compromise", "a drop no record names is not compromise mode");
    assertEqual(refused.commit, false, "a trust.json was committed beside documents it cannot verify");
    assert(refused.codes.includes("SIGNER_TRUST_REFUSED_DOCUMENT"), `the refusal is not SERVE-95's: ${refused.codes.join(" ")}`);
    for (const rel of [SIGNED_FILES.index, SIGNED_FILES.revocations]) {
      assert(refused.refusals.some((r) => r.includes(rel) && r.includes("SERVE-95")),
        `${rel} is not named in a SERVE-95 refusal: ${refused.refusals.join(" | ")}`);
    }
    assertEqual(refused.status, "red", "a refused trust.json reported green");

    // The same drop, recorded as SERVE-30's planned retirement, over a head
    // both keys signed: the unchanged documents verify beside the new
    // trust.json, so it publishes on a push, byte for byte.
    t.write(RETIREMENTS_PATH, { schema: RETIREMENTS_SCHEMA, retirements: [{ key_id: KEY_A, retired_from: "2026-09-18T00:00:00Z" }] });
    const recorded = t.commit("the retirement, recorded");
    const both = [signerFor(KEY_A), signerFor(KEY_B)];
    const dual = headFrom({
      index: signIndex(catalogue, { signers: both, issuedAt }),
      revocations: signRevocations(list, { signers: both, issuedAt }),
      trust: trustDelegating([KEY_A, KEY_B]),
      sha: first,
    });
    const retired = await run(dual, recorded);
    assertEqual(retired.key_mode, "retirement", "a recorded retirement read as something else");
    assertEqual(`${retired.commit} ${retired.refusals.join(" | ")}`, "true ", "a safe trust.json-only drop did not publish");
    assertEqual(retired.files[SIGNED_FILES.index], dual.bytes.index, "the catalogue is not the head's bytes");
    assertEqual(retired.files[SIGNED_FILES.revocations], dual.bytes.revocations, "the list is not the head's bytes");
    assertEqual(retired.files[SIGNED_FILES.trust], fs.readFileSync(path.join(t.dir, SIGNED_FILES.trust), "utf8"),
      "trust.json is not main's bytes");
  });

  // ── SERVE-49 on the bytes a client receives (ops couplings 155) ───────────
  //
  // The client refuses a served, signed document over 1,048,576 bytes, and so
  // does the service (SERVE-50). The plan's gate measures the generator's
  // output, before `issued_at`, `expires_at` and the signatures are added,
  // so a catalogue a few hundred bytes under the cap passed it and was signed
  // past it: 239 bytes with one signer on `signed`'s serial-54 head. Each
  // fixture below is sized from its own bytes, just under the cap before
  // signing and one byte over it after, so neither the cap nor today's
  // envelope is pinned.
  const envelopeFixture = async (name, { trustKeys, signer, head }) => {
    const t = makeTree(name, { trustKeys });
    t.addListing("dice-roller");
    const first = t.commit("a listing");
    const builtHead = head ? head({ t, first }) : { present: false };
    t.addListing("second-plugin");
    const sourceCommit = t.commit("a second listing");
    const now = "2026-09-20T00:00:00Z";
    const serial = serialsAt({ root: t.dir, sha: sourceCommit }).index;
    const candidate = buildIndex({ root: t.dir, serial });
    const unsigned = Buffer.byteLength(catalogueStringify(candidate), "utf8");
    const served = Buffer.byteLength(
      catalogueStringify(signIndex(candidate, { signer: signerFor(signer), issuedAt: new Date(now) })), "utf8");
    assert(served > unsigned + 1, `signing added ${served - unsigned} byte(s), so no cap sits between the two`);
    return { t, sourceCommit, now, head: builtHead, unsigned, served };
  };

  await test("SERVE-49 measures the signed catalogue: under the cap before signing and over it after is carried, never served", async () => {
    const f = await envelopeFixture("serve49-envelope-carry", {
      trustKeys: [KEY_A],
      signer: KEY_A,
      head: ({ t }) => headFrom({
        index: signIndex(buildIndex({ root: t.dir, serial: 1 }), {
          signer: signerFor(KEY_A), issuedAt: new Date("2026-09-19T00:00:00Z"),
        }),
        revocations: signRevocations(
          { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } },
          { signer: signerFor(KEY_A), issuedAt: new Date("2026-09-19T00:00:00Z") },
        ),
        trust: trustDelegating([KEY_A]),
        sha: t.head(),
      }),
    });
    const run = (limit) => signRun({
      root: f.t.dir, sourceCommit: f.sourceCommit, head: f.head, now: f.now, limit,
      available: [signerFor(KEY_A)],
      delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]),
    });

    // At the signed size exactly: signed, and the bytes written are the bytes
    // this fixture predicted, so the cap below sits where it claims to.
    const at = await run(f.served);
    assertEqual(at.documents.index.decision, "changed", `a catalogue exactly at the cap was not signed: ${at.alerts.join(" | ")}`);
    assertEqual(Buffer.byteLength(at.files[SIGNED_FILES.index], "utf8"), f.served,
      "the run wrote other bytes than the fixture measured, so the cap below is not one byte under them");

    // One byte under the signed size, and still over the unsigned one.
    const limit = f.served - 1;
    assert(f.unsigned <= limit, `the fixture is not under the cap before signing (${f.unsigned} > ${limit})`);
    const plan = await planRun({ root: f.t.dir, sourceCommit: f.sourceCommit, head: f.head, now: f.now, limit });
    assertEqual(plan.gates.index.ok, true,
      "the plan's pre-signing gate refused this catalogue, so the fixture does not reach the case the signed bytes decide");

    const over = await run(limit);
    assertEqual(over.documents.index.decision, "carry",
      `a catalogue signed to ${f.served} bytes, over a ${limit}-byte cap, was ${over.documents.index.decision}`);
    assertEqual(over.files[SIGNED_FILES.index], f.head.bytes.index, "the carry is not byte-for-byte the head's");
    assert(Buffer.byteLength(over.files[SIGNED_FILES.index], "utf8") <= limit, "the catalogue the run would serve is over the cap");
    assertEqual(over.codes.includes("SIGNER_CARRIED_INDEX"), true, `${over.codes.join(" ")}`);
    assertEqual(over.alerts.length, 1, `every carry alerts: ${over.alerts.join(" | ")}`);
    assert(over.alerts[0].includes("SERVE-49") && over.alerts[0].includes(String(f.served)) && over.alerts[0].includes("signed"),
      `the alert has to name the rule and the signed size: ${over.alerts[0]}`);
    assertEqual(over.status, "red", "a carry reported green");
  });

  await test("SERVE-49 measures the signed catalogue: with nothing to carry, over the cap after signing blocks the run", async () => {
    const f = await envelopeFixture("serve49-envelope-block", { trustKeys: [BOOTSTRAP], signer: BOOTSTRAP });
    const limit = f.served - 1;
    assert(f.unsigned <= limit, `the fixture is not under the cap before signing (${f.unsigned} > ${limit})`);
    const record = await signRun({
      root: f.t.dir, sourceCommit: f.sourceCommit, head: { present: false }, now: f.now, limit,
      available: [signerFor(BOOTSTRAP)],
    });
    assertEqual(record.documents.index.decision, "blocked",
      `a first catalogue signed past the cap was ${record.documents.index.decision}`);
    assertEqual(record.commit, false, "the run committed a catalogue every client refuses");
    assertEqual(record.files[SIGNED_FILES.index], undefined, "a blocked catalogue still has bytes to write");
    assert(record.refusals.some((r) => r.includes("SERVE-49") && r.includes(String(f.served))),
      `the refusal has to name the rule and the signed size: ${record.refusals.join(" | ")}`);
    assertEqual(record.status, "red", "a blocked run reported green");
  });

  // ── the early word before SERVE-49 (tools/lib/index-budget.mjs) ──────────
  //
  // Three listings with icons of known sizes, a head carrying two of them, and
  // a Source-Commit adding the third. The cap is chosen per case, from the
  // signed size this fixture measures, so each case sits on the side of the
  // 70% line it claims to.
  const budgetFixture = (name) => {
    const t = makeTree(name, { trustKeys: [KEY_A] });
    const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const withIcon = (id, size) => {
      t.write(`plugins/${id}/plugin.json`, { ...listing(id), icon: "icon.png" });
      t.write(`plugins/${id}/versions/1.0.0.json`, release(id));
      fs.writeFileSync(path.join(t.dir, "plugins", id, "icon.png"), Buffer.concat([PNG, Buffer.alloc(size - PNG.length, 1)]));
    };
    withIcon("small-icon", 900);
    withIcon("big-icon", 6000);
    t.commit("two listings");
    const headCatalogue = signIndex(buildIndex({ root: t.dir, serial: 1 }), {
      signer: signerFor(KEY_A), issuedAt: new Date("2026-09-19T00:00:00Z"),
    });
    const head = headFrom({
      index: headCatalogue,
      revocations: signRevocations(
        { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } },
        { signer: signerFor(KEY_A), issuedAt: new Date("2026-09-19T00:00:00Z") },
      ),
      trust: trustDelegating([KEY_A]),
      sha: t.head(),
    });
    withIcon("medium-icon", 3000);
    const sourceCommit = t.commit("a third listing, with a 3,000-byte icon");
    const now = "2026-09-20T00:00:00Z";
    const serial = serialsAt({ root: t.dir, sha: sourceCommit }).index;
    const served = Buffer.byteLength(catalogueStringify(signIndex(buildIndex({ root: t.dir, serial }), {
      signer: signerFor(KEY_A), issuedAt: new Date(now),
    })), "utf8");
    const run = ({ limit, headOverride = head, at = now }) => signRun({
      root: t.dir, sourceCommit, head: headOverride, now: at, limit,
      available: [signerFor(KEY_A)],
      delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]),
    });
    return { t, head, sourceCommit, now, serial, served, run };
  };

  await test("a catalogue that grows past 70% of the cap is published and pages, naming its three largest listings", async () => {
    const f = budgetFixture("budget-grew-near");
    // 80% of the cap: over the line, under the wall.
    const limit = Math.ceil((f.served * 100) / 80);
    const record = await f.run({ limit });
    assertEqual(record.documents.index.decision, "changed", "a catalogue under the cap was not published");
    assertEqual(record.codes.includes("SIGNER_INDEX_NEAR_CAP"), true, `no page: ${record.codes.join(" ")}`);
    assertEqual(record.status, "red", "the early warning did not reach the alarm");
    assertEqual(record.warnings.length, 1, `one warning: ${JSON.stringify(record.warnings)}`);
    const w = record.warnings[0];
    for (const want of ["big-icon", "icon 6,000 bytes image/png", "medium-icon", "icon 3,000 bytes", "small-icon", "icon 900 bytes", String(limit).replace(/\B(?=(\d{3})+(?!\d))/g, ",")]) {
      assert(w.includes(want), `the warning does not say ${JSON.stringify(want)}: ${w}`);
    }
    assert(w.indexOf("big-icon") < w.indexOf("medium-icon") && w.indexOf("medium-icon") < w.indexOf("small-icon"),
      `heaviest first: ${w}`);
    assertEqual(record.alerts.length, 0, "the early warning is not a carry and must not read as one in the commit message");
    const percent = `${Math.floor((f.served * 1000) / limit) / 10}%`;
    assert(record.notes.some((note) => note.startsWith("the signed catalogue is ") && note.includes(percent)),
      `the budget line is missing from the notes: ${record.notes.join(" | ")}`);
  });

  await test("under 70% of the cap there is a note and nothing else", async () => {
    const f = budgetFixture("budget-under");
    const limit = f.served * 2;
    const record = await f.run({ limit });
    assertEqual(record.documents.index.decision, "changed", "the catalogue was not published");
    assertEqual(record.codes.includes("SIGNER_INDEX_NEAR_CAP"), false, `paged at 50%: ${record.codes.join(" ")}`);
    assertEqual(record.warnings.length, 0, `warned at 50%: ${JSON.stringify(record.warnings)}`);
    assertEqual(record.status, "green", "a catalogue at half the cap reported red");
    assert(record.notes.some((note) => note.startsWith("the signed catalogue is ")),
      `the budget line is missing from the notes: ${record.notes.join(" | ")}`);
  });

  await test("an unchanged catalogue over the line warns in the log every run and does not page again", async () => {
    // The page is about GROWTH. Once the catalogue that crossed the line is
    // `signed`'s head, the hourly run that finds nothing new re-commits it as
    // `unchanged` — and a page every hour about a state nobody changed is how
    // an alarm channel gets muted. The warning stays, in the log.
    const f = budgetFixture("budget-unchanged");
    const limit = Math.ceil((f.served * 100) / 80);
    const first = await f.run({ limit });
    assertEqual(first.codes.includes("SIGNER_INDEX_NEAR_CAP"), true, "the fixture's first run did not page");
    const published = first.files;
    const again = headFrom({
      index: JSON.parse(published[SIGNED_FILES.index]),
      revocations: JSON.parse(published[SIGNED_FILES.revocations]),
      trust: trustDelegating([KEY_A]),
      sha: f.t.head(),
    });
    const record = await f.run({ limit, headOverride: again, at: "2026-09-20T01:00:00Z" });
    assertEqual(record.documents.index.decision, "unchanged", "the fixture does not reach the unchanged case");
    assertEqual(record.codes.includes("SIGNER_INDEX_NEAR_CAP"), false, `paged again for the same catalogue: ${record.codes.join(" ")}`);
    assertEqual(record.warnings.length, 1, "the log stopped saying the catalogue is near its cap");
    assertEqual(record.status, "green", "an unchanged catalogue reported red");
  });

  await test("a catalogue that shrinks while still over the line warns and does not page", async () => {
    // A release that drops an oversized icon is the fix working. Paging for it
    // would teach the reader that the page means nothing.
    const f = budgetFixture("budget-shrank");
    const limit = Math.ceil((f.served * 100) / 80);
    // A head one listing heavier than the Source-Commit: its catalogue, with a
    // fourth listing's worth of icon carried in `small-icon`'s place.
    const unsigned = buildIndex({ root: f.t.dir, serial: f.serial - 1 });
    unsigned.signed.plugins.push({ ...unsigned.signed.plugins[0], id: "gone-listing" });
    const heavier = JSON.parse(stableStringify(signIndex(unsigned, {
      signer: signerFor(KEY_A), issuedAt: new Date("2026-09-19T00:00:00Z"),
    })));
    const head = headFrom({
      index: heavier,
      revocations: JSON.parse(f.head.bytes.revocations),
      trust: trustDelegating([KEY_A]),
      sha: f.head.sha,
    });
    assert(Buffer.byteLength(head.bytes.index, "utf8") > f.served, "the fixture's head is not heavier than the new catalogue");
    const record = await f.run({ limit, headOverride: head });
    assertEqual(record.documents.index.decision, "changed", "the catalogue was not published");
    assertEqual(record.codes.includes("SIGNER_INDEX_NEAR_CAP"), false, `paged for a catalogue that shrank: ${record.codes.join(" ")}`);
    assertEqual(record.warnings.length, 1, "the log stopped saying the catalogue is near its cap");
  });

  // ── TRUST-43a's equal-serial rule (contract 3.5.0), the signer's half ──────
  //
  // minice-e4's words (2026-10-03): "A `signed` commit whose catalogue serial
  // equals the served one's is held unless its `Index-Source-Commit` equals,
  // or descends from, the served one's." Bullet 4 already holds a RISING
  // serial to strict descent. An equal one was open: a writer to `signed`
  // could name a side-branch commit with the same DEC-9 count after the
  // served catalogue's source was flagged. The plugins service enforces the
  // rule. This is the check that our own signer never trips it, because a
  // re-sign the service holds is a catalogue that stops refreshing — the
  // unattended re-sign ROLL-14 counts, then the catalogue's expiry — with
  // nothing red on this side.
  //
  // Two facts make it true, one in each of two files:
  //   * `signRun` (tools/signer/run.mjs) names either the head's own trailer
  //     (an `unchanged` or `carry` catalogue) or this run's Source-Commit (a
  //     `changed` or `resign` one), and nothing else;
  //   * the Source-Commit is the run's own commit, `github.sha`, which is
  //     `main`'s head when the run was created (sign.yml's checkout since
  //     contract 6.43.0, the second test below), runs are serialised
  //     (repo-rules.mjs, "every publishing job is serialised"), and `main` is
  //     never rewritten (ROLL-5), so each run's Source-Commit descends from
  //     the last run's, and that from the trailer the last run wrote.
  // `signRun` does not check the second fact itself. Handed a Source-Commit
  // that does not descend from the head's trailer, it would write it, and
  // sign.yml never hands it one.
  //
  // So this runs the signer as sign.yml does, over a `main` that moves in
  // three ways. A commit outside plugins/: the re-sign at 20 h names the new
  // head. An advisory: the list publishes, and the catalogue is `unchanged` and
  // keeps the head's trailer. A merge of a branch forked BEFORE the served
  // trailer: its tip has the same DEC-9 count and does not descend from that
  // trailer, which makes it exactly the commit the rule exists to refuse.
  // Then it walks the fixture's `signed` pair by pair, as the service would.
  // The same walk over the real `signed` on 2026-10-04 (aa1db24, 27 commits)
  // found 20 pairs at an equal serial, 8 with the same trailer and 12
  // descending, and none breaking the rule.

  await test("TRUST-43a (3.5.0): at an equal catalogue serial the signer's Index-Source-Commit equals or descends from the previous `signed` head's, through a commit outside plugins/, an advisory and a merge", async () => {
    const t = makeTree("equal-serial-lineage");
    t.addListing("dice-roller");
    const m0 = t.commit("a listing");
    const available = [signerFor(KEY_A)];
    const delegatedAt = new Map([[KEY_A, "2026-09-01T00:00:00Z"]]);
    const ref = "refs/astra-signer/signed";
    const RUN_URL = "https://github.com/mihailinl/astra-registry/actions/runs/435";
    const isAncestor = (a, b) =>
      spawnSync("git", ["-C", t.dir, "merge-base", "--is-ancestor", a, b], { env: fixtureEnv(t.dir) }).status === 0;
    let clock = Date.parse("2026-09-19T00:00:00Z");

    // One run as sign.yml makes it: main's head as the Source-Commit with the
    // working tree at it (the gate validates and generates from the checkout),
    // `signed`'s head read the way the signer reads it, the commit made with
    // its trailers, and the branch moved.
    const runAt = async (hours, what) => {
      clock += hours * 3600 * 1000;
      const now = new Date(clock).toISOString().replace(/\.\d{3}Z$/, "Z");
      const head = fetchSignedHead({ root: t.dir, fetch: false, ref });
      const record = await signRun({ root: t.dir, sourceCommit: t.head(), head, now, available, delegatedAt });
      assertEqual(`${record.commit} ${record.refusals.join(" | ")}`, "true ", `${what}: the run did not commit`);
      const sha = buildSignedCommit({
        root: t.dir, files: record.files, parent: head.present ? head.sha : null, message: commitMessage(record, RUN_URL),
      });
      t.git("update-ref", ref, sha);
      return record;
    };

    const first = await runAt(0, "the first run");
    assertEqual(first.documents.index.decision, "changed", "the first run did not generate the catalogue");

    t.write("docs/notes.md", "a note\n");
    const m1 = t.commit("a note, outside plugins/");
    const resigned = await runAt(RESIGN_AFTER_HOURS + 1, "a re-sign after a commit outside plugins/");
    assertEqual(resigned.documents.index.decision, "resign",
      "the catalogue was not re-signed at its serial, so the first equal-serial pair is not a re-sign");

    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory");
    const listed = await runAt(1, "a withdrawal list over an unchanged catalogue");
    assertEqual(`${listed.documents.index.decision} ${listed.documents.revocations.decision}`, "unchanged changed",
      "the advisory did not publish the list over an unchanged catalogue, so the head's trailer was never kept");

    // A branch forked at m0, BEFORE the served trailer m1, merged into main.
    t.git("checkout", "-q", "-b", "side", m0);
    t.write("docs/side.md", "from a branch forked before the served Index-Source-Commit\n");
    const side = t.commit("a side branch, forked before the served Index-Source-Commit");
    t.git("checkout", "-q", "main");
    t.write("docs/main.md", "main, meanwhile\n");
    t.commit("main moves on");
    t.git("merge", "-q", "--no-ff", "-m", "merge the side branch", "side");
    const merge = t.head();
    assertEqual(serialsAt({ root: t.dir, sha: side }).index, serialsAt({ root: t.dir, sha: merge }).index,
      "the side branch's tip does not share the merge's catalogue serial, so it is not the commit the rule refuses");
    assert(!isAncestor(m1, side), "the side branch descends from the served trailer, so naming it would break nothing");
    const merged = await runAt(RESIGN_AFTER_HOURS + 1, "a re-sign at a merge");
    assertEqual(merged.documents.index.decision, "resign", "the catalogue was not re-signed at the merge");

    t.addListing("second-plugin");
    t.commit("a second listing");
    const rose = await runAt(1, "a changed catalogue");
    assertEqual(rose.documents.index.decision, "changed", "the second listing did not change the catalogue");

    // The walk, over every consecutive pair on the fixture's `signed`.
    const TRUST43A =
      "TRUST-43a (contract 3.5.0) holds a `signed` commit whose catalogue serial equals the served one's unless its " +
      "Index-Source-Commit equals or descends from the served one's, and bullet 4 holds a higher serial to strict " +
      "descent. The plugins service would hold this commit, and every re-sign after it, until a TRUST-42 " +
      "acknowledgement: the catalogue would stop refreshing with nothing red here. Repair signRun's choice of " +
      "Index-Source-Commit (tools/signer/run.mjs); do not edit this check to match";
    const chain = t.git("rev-list", "--reverse", "--first-parent", ref).split("\n");
    const read = (sha) => ({
      sha,
      serial: JSON.parse(t.git("show", `${sha}:${SIGNED_FILES.index}`)).signed.serial,
      isc: trailersOf(t.git("log", "-1", "--format=%B", sha))["Index-Source-Commit"],
    });
    const seen = { same: 0, descends: 0, rises: 0 };
    const broken = [];
    for (let i = 1; i < chain.length; i++) {
      const [prev, next] = [read(chain[i - 1]), read(chain[i])];
      const names = `${next.sha.slice(0, 12)} at serial ${next.serial} names ${String(next.isc).slice(0, 12)}, after ` +
        `${prev.sha.slice(0, 12)} at serial ${prev.serial} named ${String(prev.isc).slice(0, 12)}`;
      if (next.serial === prev.serial) {
        if (next.isc === prev.isc) seen.same++;
        else if (isAncestor(prev.isc, next.isc)) seen.descends++;
        else broken.push(`${names}, which it neither is nor descends from`);
      } else if (next.serial > prev.serial && next.isc !== prev.isc && isAncestor(prev.isc, next.isc)) {
        seen.rises++;
      } else {
        broken.push(`${names}, and a higher serial must strictly descend`);
      }
    }
    assertEqual(broken.join("\n"), "", TRUST43A);
    assertEqual(`${seen.same} same, ${seen.descends} descending, ${seen.rises} rising`, "1 same, 2 descending, 1 rising",
      "the fixture's `signed` does not hold the pairs this case was built for, so the walk above asked less than it says");
  });

  // ── contract 6.28.0/6.29.0: the icon and the README as asset files ─────────
  //
  // BOT-109: the signer writes each file a listing's `icon` or `readme_file`
  // names into the SAME `signed` commit as the catalogue, from the committed
  // file under plugins/**. SERVE-115 refuses the whole commit when one is
  // missing or is not what its member says, so every test below is about a
  // commit the plugins service would otherwise refuse, or would serve wrong.

  // A PNG and a WebP as far as every reader checks one: the signature bytes.
  const PNG = (fill) => Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.from(fill)]);
  const WEBP = (fill) => Buffer.concat([Buffer.from("RIFF"), Buffer.from([1, 0, 0, 0]), Buffer.from("WEBP"), Buffer.from(fill)]);
  const SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8"/></svg>\n';
  const README = "# A listing\n\nProse long enough to be a README a store would show, with a non-ASCII word: café.\n";

  const presentationTree = (name, opts) => {
    const t = makeTree(name, opts);
    t.addListing("raster-plugin");
    t.write("plugins/raster-plugin/plugin.json", { ...listing("raster-plugin"), icon: "icon.png", readme: "README.md" });
    fs.writeFileSync(path.join(t.dir, "plugins/raster-plugin/icon.png"), PNG("raster icon bytes"));
    t.write("plugins/raster-plugin/README.md", README);
    t.addListing("vector-plugin");
    t.write("plugins/vector-plugin/plugin.json", { ...listing("vector-plugin"), icon: "icon.svg", readme: "README.md" });
    t.write("plugins/vector-plugin/icon.svg", SVG);
    t.write("plugins/vector-plugin/README.md", "");
    t.addListing("webp-plugin");
    t.write("plugins/webp-plugin/plugin.json", { ...listing("webp-plugin"), icon: "icon.webp", readme: "README.md" });
    fs.writeFileSync(path.join(t.dir, "plugins/webp-plugin/icon.webp"), WEBP("webp icon bytes"));
    // The same README bytes as raster-plugin's: one file, named twice.
    t.write("plugins/webp-plugin/README.md", README);
    return t;
  };

  await test("BOT-109: the members are derived from the committed files, the inline forms are unchanged, and an SVG or empty README has no pair", () => {
    const t = presentationTree("assets-derive");
    t.commit("three listings with pictures and prose");
    const { doc, assets } = buildCatalogue({ root: t.dir, serial: 1 });
    const by = Object.fromEntries(doc.signed.plugins.map((p) => [p.id, p]));
    const png = fs.readFileSync(path.join(t.dir, "plugins/raster-plugin/icon.png"));
    const readme = fs.readFileSync(path.join(t.dir, "plugins/raster-plugin/README.md"));

    const r = by["raster-plugin"];
    assertEqual(JSON.stringify(r.icon), JSON.stringify({
      path: `assets/${sha256Hex(png)}.png`, sha256: sha256Hex(png), size: png.length, media_type: "image/png",
    }), "the icon member is not the committed file's digest, size and type");
    assertEqual(JSON.stringify(r.readme_file), JSON.stringify({
      path: `assets/${sha256Hex(readme)}.md`, sha256: sha256Hex(readme), size: readme.length,
    }), "the readme_file member is not the committed file's digest and size");
    // 6.28.0's transition: the inline forms stay, byte for byte what they were.
    assertEqual(r.icon_url, `data:image/png;base64,${png.toString("base64")}`, "the inline icon_url changed");
    assertEqual(r.readme, README, "the inline readme changed");
    assertEqual(by["webp-plugin"].icon.media_type, "image/webp", "a WebP icon's pair");
    assert(by["webp-plugin"].icon.path.endsWith(".webp"), `a WebP icon's path: ${by["webp-plugin"].icon.path}`);

    // SVG: 6.28.0's path rule has no extension for it, so the inline form alone.
    const v = by["vector-plugin"];
    assertEqual(v.icon, undefined, "an SVG icon was given a pair the service and the client both refuse");
    assert(v.icon_url.startsWith("data:image/svg+xml;base64,"), `the SVG's inline icon_url: ${v.icon_url.slice(0, 40)}`);
    // An empty README: the service refuses a zero-byte member, so no pair.
    assertEqual(v.readme_file, undefined, "an empty README was given a zero-byte pair");
    assertEqual(v.readme, "", "the empty README's inline form changed");

    // The files: exactly the named set, shared README once, each its bytes.
    const named = namedAssets(doc);
    assertEqual(named.problems.join("; "), "", "the generator's own members break the service's rules");
    assertEqual([...assets.keys()].sort().join(" "), named.assets.map((a) => a.rel).sort().join(" "),
      "the generator's files are not exactly the set its members name");
    assertEqual(assets.size, 3, "one PNG, one WebP and one README shared by two listings are three files");
    assertEqual(assets.get(`${ASSETS_DIR}/${sha256Hex(png)}.png`).equals(png), true, "the icon file is not the committed bytes");
  });

  await test("BOT-109: a first `signed` commit holds the four documents and exactly the named asset files, with matching bytes", async () => {
    const t = presentationTree("assets-commit", { trustKeys: [BOOTSTRAP] });
    const sourceCommit = t.commit("three listings with pictures and prose");
    const record = await signRun({
      root: t.dir, sourceCommit, head: { present: false }, now: "2026-09-19T00:00:00Z",
      available: [signerFor(BOOTSTRAP)],
    });
    assertEqual(record.refusals.join("; "), "", "the first run refused");
    assertEqual(record.commit, true, "the first run committed nothing");
    const doc = JSON.parse(record.files[SIGNED_FILES.index]);
    const named = namedAssets(doc).assets.map((a) => a.rel).sort();
    assertEqual(named.length, 3, "the signed catalogue does not name the three files");
    assertEqual(Object.keys(record.files).sort().join(" "), [...Object.values(SIGNED_FILES), ...named].sort().join(" "),
      "the record's files are not the four documents and the named assets");
    assert(record.notes.some((n) => n.includes("3 asset file(s)") && n.includes(String(ASSETS_TOTAL_MAX_BYTES))),
      `no note of the asset total: ${record.notes.join(" | ")}`);

    // Through the disk, as sign.yml's two steps hand it over, and into a commit.
    const out = path.join(tmp, "assets-commit-out");
    writeTree({ out, files: record.files });
    const read = readSignedTree(out);
    assertEqual(read.problems.join("; "), "", "the commit step refused the tree the signing step wrote");
    const sha = buildSignedCommit({ root: t.dir, files: read.files, parent: null, message: "first\n" });
    const inTree = t.git("ls-tree", "-r", "--name-only", sha).split("\n").sort();
    assertEqual(inTree.join(" "), [...Object.values(SIGNED_FILES), ...named].sort().join(" "),
      "the `signed` commit holds something other than the documents and the named files");
    // SERVE-115's check, over the commit itself: every named file, its bytes.
    const blob = (rel) => execFileSync("git", ["-C", t.dir, "show", `${sha}:${rel}`], { env: fixtureEnv(t.dir) });
    const check = assetFilesFor(doc, (a) => blob(a.rel));
    assertEqual(check.problems.join("; "), "", "a file in the commit is not what its member says");
    const png = fs.readFileSync(path.join(t.dir, "plugins/raster-plugin/icon.png"));
    assertEqual(blob(`${ASSETS_DIR}/${sha256Hex(png)}.png`).equals(png), true,
      "the committed icon is not the listing's committed bytes");

    // Pages serves the head's asset files beside its index (CLIENT-104
    // resolves a path against the host the index came from).
    const pages = headAssetFiles({ root: t.dir, sha });
    assertEqual(Object.keys(pages).sort().join(" "), named.join(" "), "Pages would not serve exactly the head's asset files");
    for (const rel of named) assertEqual(pages[rel].equals(read.files[rel]), true, `Pages would serve other bytes for ${rel}`);

    // The commit step holds every file to its name once more, with root code
    // alone (TRUST-49). Which files the catalogue names is the prepare job's
    // check, before signing (`catalogueGate`, BOT-109).
    const victim = path.join(out, named[0]);
    const bytes = fs.readFileSync(victim);
    fs.writeFileSync(victim, Buffer.concat([bytes, Buffer.from("x")]));
    assert(readSignedTree(out).problems.some((p) => p.includes("not the sha256 its name is")), "an altered asset file reached the commit");
    fs.writeFileSync(victim, bytes);
    fs.writeFileSync(path.join(out, ASSETS_DIR, "icon.png"), bytes);
    assert(readSignedTree(out).problems.some((p) => p.includes("is not registry/v1/assets/<sha256>")), "a file under no sha256 name reached the commit");
  });

  await test("BOT-109: a carried catalogue's asset files come from the `signed` head it was published in, and a head without them commits nothing", async () => {
    const t = presentationTree("assets-carry", { trustKeys: [KEY_B] });
    const first = t.commit("three listings");
    const published = buildCatalogue({ root: t.dir, serial: 1 });
    const headIndex = signIndex(published.doc, { signer: signerFor(KEY_B), issuedAt: new Date("2026-09-19T00:00:00Z") });
    const headList = signRevocations(
      { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } },
      { signer: signerFor(KEY_B), issuedAt: new Date("2026-09-19T00:00:00Z") },
    );
    const documents = { index: headIndex, revocations: headList, trust: trustDelegating([KEY_B]) };
    const headFiles = Object.fromEntries(Object.entries(SIGNED_FILES).map(([n, rel]) =>
      [rel, n === "index" ? catalogueStringify(headIndex) : stableStringify(n === "root" ? ROOT_DOC : documents[n])]));
    const headSha = buildSignedCommit({
      root: t.dir, files: { ...headFiles, ...Object.fromEntries(published.assets) }, parent: null, message: "head\n",
    });

    // A new icon on main, and a catalogue no key may sign yet: a carry.
    const oldPng = fs.readFileSync(path.join(t.dir, "plugins/raster-plugin/icon.png"));
    fs.writeFileSync(path.join(t.dir, "plugins/raster-plugin/icon.png"), PNG("a different picture"));
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory("ASTRA-2026-0001", "raster-plugin"));
    const sourceCommit = t.commit("a new icon and an advisory");
    const carry = (sha) => signRun({
      root: t.dir, sourceCommit, head: headFrom({ ...documents, sha }), now: "2026-09-19T02:00:00Z",
      available: [signerFor(KEY_B)], delegatedAt: new Map([[KEY_B, "2026-09-19T00:00:00Z"]]),
    });

    const record = await carry(headSha);
    assertEqual(record.documents.index.decision, "carry", "the fixture's catalogue was not carried");
    assertEqual(record.refusals.join("; "), "", "the carry was refused");
    assertEqual(record.commit, true, "the withdrawal list waited for the catalogue");
    const oldRel = `${ASSETS_DIR}/${sha256Hex(oldPng)}.png`;
    assert(Buffer.isBuffer(record.files[oldRel]) && record.files[oldRel].equals(oldPng),
      "the carried catalogue's icon file is not the head's bytes");
    const named = namedAssets(JSON.parse(record.files[SIGNED_FILES.index])).assets.map((a) => a.rel).sort();
    assertEqual(Object.keys(record.files).filter((f) => f.startsWith(`${ASSETS_DIR}/`)).sort().join(" "), named.join(" "),
      "the commit holds files the carried catalogue does not name (the new icon), or lacks one it does");

    // The same carry over a head commit that does not hold the files: root
    // copies what that head holds, and no more. Whether a head's catalogue
    // names files it lacks is not a question root code reads the catalogue
    // for (contract 6.48.0's TRUST-31: the asset checks run in the prepare
    // job); SERVE-115 refuses such a commit at the service, and the head the
    // signer itself made always holds them.
    const bare = await carry(first);
    assertEqual(Object.keys(bare.files).filter((f) => f.startsWith(`${ASSETS_DIR}/`)).join(" "), "",
      "root wrote asset files the head it carries from does not hold");
    // A head whose directory holds a file under a name that is not its sha256 commits nothing.
    const bentSha = buildSignedCommit({
      root: t.dir, files: { ...headFiles, [`${ASSETS_DIR}/${"0".repeat(64)}.png`]: oldPng }, parent: null, message: "bent head\n",
    });
    const bent = await carry(bentSha);
    assertEqual(bent.commit, false, "a commit holding a file whose bytes are not its name was made");
    assert(bent.codes.includes("SIGNER_ASSET_REFUSED"), `the refusal's code: ${bent.codes.join(" ")}`);
    assert(bent.refusals.some((r) => r.includes("TRUST-49") && r.includes("SERVE-115")), bent.refusals.join(" | "));
  });

  await test("BOT-109 and 6.29.0: a file over its cap, a total over 32 MiB and a malformed member are refused before any file is read", () => {
    const hex = (i) => i.toString(16).padStart(64, "0");
    const icon = (i, size) => ({ path: `assets/${hex(i)}.png`, sha256: hex(i), size, media_type: "image/png" });
    const docOf = (plugins) => ({ signed: { plugins } });
    let reads = 0;
    const lookup = () => { reads++; return null; };

    const cases = [
      ["an icon one byte over its cap", [{ id: "a", icon: icon(1, ICON_ASSET_MAX_BYTES + 1) }], "outside 1..131072"],
      ["a README one byte over its cap", [{ id: "a", readme_file: { path: `assets/${hex(2)}.md`, sha256: hex(2), size: README_ASSET_MAX_BYTES + 1 } }], "outside 1..16384"],
      ["a zero-byte file", [{ id: "a", icon: icon(3, 0) }], "outside 1.."],
      ["a path whose hex is not its sha256", [{ id: "a", icon: { ...icon(4, 10), sha256: hex(5) } }], "whose name is not its `sha256`"],
      ["a path with a host", [{ id: "a", icon: { ...icon(6, 10), path: `https://example.invalid/assets/${hex(6)}.png` } }], "not assets/<sha256>"],
      ["a path with ..", [{ id: "a", icon: { ...icon(7, 10), path: `assets/../${hex(7)}.png` } }], "not assets/<sha256>"],
      ["an SVG pair", [{ id: "a", icon: { ...icon(8, 10), path: `assets/${hex(8)}.svg`, media_type: "image/svg+xml" } }], "not assets/<sha256>"],
      ["a media type the extension disagrees with", [{ id: "a", icon: { ...icon(9, 10), media_type: "image/webp" } }], "media_type"],
      ["one file named with two sizes", [{ id: "a", icon: icon(10, 10) }, { id: "b", icon: icon(10, 11) }], "listing a says it is 10"],
      ["257 icons at their cap, over the total", Array.from({ length: 257 }, (_, i) => ({ id: `p${i}`, icon: icon(100 + i, ICON_ASSET_MAX_BYTES) })), "over the 33554432"],
    ];
    for (const [what, plugins, word] of cases) {
      const made = assetFilesFor(docOf(plugins), lookup);
      assert(made.problems.some((p) => p.includes(word)), `${what} was not refused for its reason: ${made.problems.join(" | ") || "(accepted)"}`);
      assertEqual(Object.keys(made.files).length, 0, `${what} still produced files to commit`);
    }
    assertEqual(reads, 0, "a file was read for a catalogue whose members are refused (6.29.0: the index decides first)");

    // At the total exactly, accepted: the cap is not one byte early.
    const atCap = Array.from({ length: 256 }, (_, i) => ({ id: `p${i}`, icon: icon(1000 + i, ICON_ASSET_MAX_BYTES) }));
    assertEqual(namedAssets(docOf(atCap)).problems.join("; "), "", "256 icons at their cap, exactly 32 MiB, was refused");
    assertEqual(namedAssets(docOf(atCap)).total, ASSETS_TOTAL_MAX_BYTES, "the fixture is not at the total");
  });

  await test("an entry that only gains the asset pair at an equal serial is withheld, not carried, like owner_id", () => {
    const t = presentationTree("assets-withhold");
    t.commit("three listings");
    const { doc } = buildCatalogue({ root: t.dir, serial: 1 });
    const before = structuredClone(doc);
    for (const p of before.signed.plugins) { delete p.icon; delete p.readme_file; }
    const held = withholdGainedMembers(doc, before);
    assertEqual(JSON.stringify(held.doc), JSON.stringify(before), "the gained pair was not withheld");
    assertEqual(held.members.join(","), "icon,readme_file", `withheld members: ${held.members.join(",")}`);
    // A CHANGED pair is not a gain, and stays to be refused by TRUST-28.
    const changed = structuredClone(doc);
    changed.signed.plugins[0].icon = { ...changed.signed.plugins[0].icon, size: 1 };
    assertEqual(withholdGainedMembers(changed, doc).ids.length, 0, "a changed member was withheld as if gained");
  });

  await test("contract 6.38.0: an omitted README at an equal serial is withheld, at a higher serial it publishes, and no other loss is", async () => {
    const t = presentationTree("readme-loss");
    t.commit("three listings with pictures and prose");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const headIndex = signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt });
    const headList = signRevocations(
      { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signer: signerFor(KEY_A), issuedAt });
    const head = headFrom({ index: headIndex, revocations: headList, trust: trustDelegating([KEY_A]), sha: t.head() });
    const withReadme = (doc) => doc.signed.plugins.filter((p) => typeof p.readme === "string" && p.readme !== "").map((p) => p.id).sort().join(",");
    assertEqual(withReadme(headIndex), "raster-plugin,webp-plugin", "the head does not carry the READMEs the test turns on");

    // A commit OUTSIDE plugins/ pushes the inline build over the line: serial 1 still.
    const limits = JSON.parse(fs.readFileSync(path.join(t.dir, "policy", "limits.json"), "utf8"));
    t.write("policy/limits.json", { ...limits, max_index_bytes: 1000 });
    const flip = t.commit("a cap the inline build is over");
    assertEqual(withReadme(buildIndex({ root: t.dir, serial: 1 })), "", "the fixture's rule does not omit, so nothing is withheld below");
    const limit = limits.max_index_bytes;
    assertEqual(serialsAt({ root: t.dir, sha: flip }).index, 1, "the commit outside plugins/ moved the serial");
    const equal = await catalogueGate({ root: t.dir, serial: 1, head, limit });
    assert(!equal.failures.some((f) => f.includes("TRUST-28")), `the omission failed TRUST-28: ${equal.failures.join(" | ")}`);
    assertEqual(withReadme(equal.candidate), "raster-plugin,webp-plugin", "the omission was signed at an equal serial");
    const wantNote = readmeLossNote({ ids: ["raster-plugin", "webp-plugin"] }, 1);
    assert(equal.notes.includes(wantNote), `no withheld-loss note: ${equal.notes.join(" | ")}`);
    assertEqual(stableStringify(equal.candidate.signed.plugins), stableStringify(headIndex.signed.plugins), "signed is not the head's listings");

    // A commit under plugins/ raises the serial and the omission publishes.
    t.write("plugins/raster-plugin/README.md", `${README}\nOne more line.\n`);
    const next = t.commit("a README edit");
    assertEqual(serialsAt({ root: t.dir, sha: next }).index, 2, "the plugins/ commit did not raise the serial");
    const raised = await catalogueGate({ root: t.dir, serial: 2, head, limit });
    assertEqual(withReadme(raised.candidate), "", "the omission did not publish at the next serial");
    assert(!raised.notes.includes(wantNote), "a note for a loss that is published");
    assertEqual(raised.failures.join(" | "), "", "the omission at a higher serial failed");

    // Only that loss: an entry with no readme_file, or a README that changed, is not restored.
    const noFile = structuredClone(headIndex);
    const lost = structuredClone(headIndex);
    for (const p of lost.signed.plugins) { delete p.readme; delete p.readme_file; }
    assertEqual(withholdReadmeLoss(lost, noFile).ids.length, 0, "a loss without readme_file was restored");
    const changed = structuredClone(headIndex);
    changed.signed.plugins[0].readme = "# other";
    const cand = structuredClone(headIndex);
    for (const p of cand.signed.plugins) delete p.readme;
    const held = withholdReadmeLoss(cand, changed);
    assertEqual(held.doc.signed.plugins[0].readme, "# other", "the head's text was not the one restored");
    assert(typeof withheldNote === "function", "withheldNote is still the gain note");
  });

  await test("contract 6.39.0: the withheld README is measured against SERVE-49 after the restore; a changed README and a new entry are left alone; a gained pair with a lost README is withheld whole", async () => {
    const t = presentationTree("readme-loss-size");
    t.commit("three listings with pictures and prose");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const headOf = (index) => headFrom({
      index: signIndex(index, { signer: signerFor(KEY_A), issuedAt }),
      revocations: signRevocations({ signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signer: signerFor(KEY_A), issuedAt }),
      trust: trustDelegating([KEY_A]), sha: t.head(),
    });
    const full = buildIndex({ root: t.dir, serial: 1 });
    const head = headOf(full);
    const limits = JSON.parse(fs.readFileSync(path.join(t.dir, "policy", "limits.json"), "utf8"));
    t.write("policy/limits.json", { ...limits, max_index_bytes: 1000 });
    t.commit("a cap the inline build is over");
    const omitted = buildCatalogue({ root: t.dir, serial: 1 }).doc;
    const omittedBytes = Buffer.byteLength(catalogueStringify(omitted), "utf8");
    const restoredBytes = Buffer.byteLength(catalogueStringify(full), "utf8");
    assert(omittedBytes < restoredBytes, "the omission did not shrink the fixture");

    // 1. Over the wall only once the README is back: the plan fails, naming SERVE-49.
    const tight = await catalogueGate({ root: t.dir, serial: 1, head, limit: omittedBytes });
    assert(tight.failures.some((f) => f.includes("SERVE-49")), `the restored README was not measured: ${tight.failures.join(" | ")}`);
    const roomy = await catalogueGate({ root: t.dir, serial: 1, head, limit: restoredBytes });
    assertEqual(roomy.failures.join(" | "), "", "at the restored size exactly, the gate refused");

    // 2. Direct calls.
    const changed = structuredClone(full);
    changed.signed.plugins[0].readme = "# other";
    const cand = structuredClone(full);
    for (const p of cand.signed.plugins) if (p.readme_file) delete p.readme;
    const heldChanged = withholdReadmeLoss(cand, changed);
    const restored = new Set(heldChanged.ids);
    assert(restored.has(changed.signed.plugins[0].id), "the entry whose README differs in the head was not given the head's text");
    // A README the candidate CHANGED (present, different) is left alone, for TRUST-28.
    const edited = structuredClone(full);
    edited.signed.plugins[0].readme = "# edited";
    assertEqual(withholdReadmeLoss(edited, full).doc.signed.plugins[0].readme, "# edited", "a changed README was overwritten");
    assertEqual(withholdReadmeLoss(edited, full).ids.includes(edited.signed.plugins[0].id), false, "a changed README was counted as a loss");
    // A new entry has no head entry: skipped.
    const withNew = structuredClone(cand);
    withNew.signed.plugins.push({ id: "brand-new", readme_file: withNew.signed.plugins[0].readme_file });
    const skipped = withholdReadmeLoss(withNew, full);
    assertEqual(skipped.ids.includes("brand-new"), false, "a new entry was restored");
    assertEqual(Object.hasOwn(skipped.doc.signed.plugins.at(-1), "readme"), false, "a new entry was given a README");
    // `readme_file` gained and `readme` lost together: the loss pass restores, the gain pass withholds the pair.
    const bare = structuredClone(full);
    for (const p of bare.signed.plugins) { delete p.icon; delete p.readme_file; }
    const both = withholdGainedMembers(withholdReadmeLoss(cand, bare).doc, bare);
    assertEqual(stableStringify(both.doc.signed.plugins), stableStringify(bare.signed.plugins), "gained-and-lost was not withheld to the head");

    // 3. The same through the gate: signed equals head, both notes.
    const bareHead = headOf(bare);
    const gate = await catalogueGate({ root: t.dir, serial: 1, head: bareHead, limit: limits.max_index_bytes });
    assertEqual(gate.failures.join(" | "), "", "the gained-and-lost case failed");
    assertEqual(stableStringify(gate.candidate.signed.plugins), stableStringify(bare.signed.plugins), "signed is not the head's listings");
    const ids = ["raster-plugin", "webp-plugin"];
    assert(gate.notes.includes(readmeLossNote({ ids }, 1)), `no README note: ${gate.notes.join(" | ")}`);
    assert(gate.notes.includes(withheldNote({ ids, members: ["icon", "readme_file"] }, 1)),
      `no gain note: ${gate.notes.join(" | ")}`);
  });

  await test("6.48.0: the prepare job builds the list, root keeps the head's entries in a withdrawal-only run, and recounts the catalogue's serial", async () => {
    // The two checks root code adds over the prepare job's artifact, through
    // the signer itself: a withdrawal-only run signs no list that drops an
    // entry the served list holds, and a catalogue whose serial is not D3's
    // count at the Source-Commit is carried, whoever wrote it.
    const t = makeTree("split-superset");
    t.addListing("dice-roller");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const first = t.commit("a listing and an advisory");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const built = await planRun({ root: t.dir, sourceCommit: first, head: { present: false }, now: "2026-09-19T00:00:00Z" });
    const served = built.gates.revocations.candidate;
    assert(served.signed.revocations.length === 1, "the fixture's list holds no entry to keep");
    const head = headFrom({
      index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
      revocations: signRevocations(served, { signer: signerFor(KEY_A), issuedAt }),
      trust: trustDelegating([KEY_A]), sha: first,
    });
    // The advisory is taken back at the next commit: an un-withdrawal.
    t.git("rm", "-q", "tools/revocations/ASTRA-2026-0001.json");
    const back = t.commit("the advisory is taken back");
    const opts = { root: t.dir, sourceCommit: back, head, now: "2026-09-19T02:00:00Z",
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) };

    // Live, the owner's acknowledged tree takes it back, as a moderator's revert does.
    const live = await signRun({ ...opts, verdict: { outcome: "live", answers: [], message: "live" } });
    assertEqual(live.documents.revocations.decision, "changed", "live: a list that takes an entry back was not signed");
    // Held, it is not signed: the list at the head stays served, and the alert says why.
    const held = await signRun({ ...opts, verdict: { outcome: "hold", answers: [], message: "TRUST-31's verdict read gave no answer for abc (404)" } });
    // The list that drops the entry is not signed; the head's, two hours old, stays served until its re-sign is due.
    assertEqual(held.documents.revocations.decision, "carry", "held: a list that drops a served entry was signed");
    assertEqual(held.files[SIGNED_FILES.revocations], head.bytes.revocations, "held: the served list is not the head's bytes");
    assert(held.alerts.some((a) => a.startsWith("RESIGNED registry/v1/revocations.json AS SERVED")), `held: no RESIGNED alert: ${held.alerts.join(" | ")}`);
    assert(held.alerts.some((a) => a.includes("drops 1 entry of the list at `signed`'s head (ASTRA-2026-0001)")),
      `the carry does not name the dropped entry: ${held.alerts.join(" | ")}`);

    // A prepared catalogue at another serial than D3's count is carried, the list unaffected.
    const prepared = await catalogueGate({ root: t.dir, serial: serialsAt({ root: t.dir, sha: back }).index, head, limit: 1048576 });
    const bent = { ...prepared, serial: prepared.serial + 5,
      candidate: { ...prepared.candidate, signed: { ...prepared.candidate.signed, serial: prepared.serial + 5 } } };
    const recount = await signPrepared({ ...opts, prepared: bent });
    assertEqual(recount.documents.index.decision, "carry", "a catalogue at a serial root did not count was not carried");
    assert(recount.alerts.some((a) => a.includes("D3's count at the Source-Commit")), `no alert names the recount: ${recount.alerts.join(" | ")}`);
    assertEqual(recount.serials.index, prepared.serial, "the record's serial is not root's count");
    // And signRun never builds a catalogue of its own.
    let refused = null;
    try { await signPrepared(opts); } catch (e) { refused = e.message; }
    assert(refused?.includes("root code never builds one"), `signRun ran without a prepared catalogue: ${refused}`);
  });

  await test("6.48.0 review F1/F2: a catalogue root cannot sign, or over the knob or root's 16 MiB bound, is carried and the list still commits", async () => {
    // The withdrawal list must always go out. Each catalogue below reaches
    // signRun past readPrepared (as a bent prepare job's catalogueGate would
    // hand it in a suite), and each is carried at the head while the list,
    // which the prepare job builds apart, commits.
    const t = makeTree("split-unsignable");
    t.addListing("dice-roller");
    const first = t.commit("a listing");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const head = headFrom({
      index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
      revocations: signRevocations({ signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signer: signerFor(KEY_A), issuedAt }),
      trust: trustDelegating([KEY_A]), sha: first,
    });
    t.addListing("second-plugin");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const both = t.commit("a second listing and an advisory");
    const opts = { root: t.dir, sourceCommit: both, head, now: "2026-09-19T02:00:00Z",
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) };
    const gate = { ...await catalogueGate({ root: t.dir, serial: serialsAt({ root: t.dir, sha: both }).index, head, limit: 1048576 }),
      list: prepareList({ root: t.dir, sourceCommit: both, head }) };
    const bend = (signed) => ({ ...gate, candidate: { ...gate.candidate, signed: { ...gate.candidate.signed, ...signed } } });
    const carried = async (what, prepared, extra = {}) => {
      let r;
      try { r = await signPrepared({ ...opts, ...extra, prepared }); } catch (e) { assert(false, `${what}: the run threw (${e.message})`); }
      assertEqual(`${r.documents.index.decision} ${r.documents.revocations.decision} ${r.commit}`, "carry changed true",
        `${what}: not the catalogue carried and the list committed`);
      assertEqual(r.files[SIGNED_FILES.index], head.bytes.index, `${what}: the carried catalogue is not the head's bytes`);
      return r;
    };
    await carried("a number that is not a safe integer", bend({ x: 0.5 }));
    await carried("a lone surrogate", bend({ x: "a\ud800" }));
    // A schema signIndex refuses: the signing throws, and that refusal is the catalogue's alone.
    const schema = await carried("another schema", bend({ schema: "astra.registry.trust/1" }));
    assert(schema.alerts.some((a) => a.includes("could not be signed as built")), `no alert names the refused signing: ${schema.alerts.join(" | ")}`);
    // F2, since contract 6.56.0: `max_index_bytes` is the one knob, and root holds no copy of it, only a 16 MiB
    // memory-safety bound. A catalogue over the knob it is handed is carried, naming that number...
    const wide = bend({ plugins: gate.candidate.signed.plugins.map((p, i) => (i ? p : { ...p, description: "x".repeat(2_200_000) })) });
    const overKnob = await carried("over the 2 MiB knob", wide, { limit: 2 * 1024 * 1024 });
    assert(overKnob.alerts.some((a) => a.includes("2097152")), `the carry does not name the knob: ${overKnob.alerts.join(" | ").slice(0, 400)}`);
    // ...the same catalogue under a knob raised to the desktop's 4 MiB is signed, not carried...
    const raised = await signPrepared({ ...opts, prepared: wide, limit: 4 * 1024 * 1024 });
    assertEqual(`${raised.documents.index.decision} ${raised.commit}`, "changed true",
      `a catalogue under the raised knob was not signed: ${raised.alerts.join(" | ").slice(0, 300)}`);
    // ...and a knob above root's 16 MiB bound is cut to it, whatever policy/limits.json says.
    const huge = bend({ plugins: gate.candidate.signed.plugins.map((p, i) => (i ? p : { ...p, description: "x".repeat(17_000_000) })) });
    const overHard = await carried("over root's 16 MiB bound under a 64 MiB knob", huge, { limit: 64 * 1024 * 1024 });
    assert(overHard.alerts.some((a) => a.includes("16777216")), `the carry does not name root's bound: ${overHard.alerts.join(" | ").slice(0, 400)}`);
    assert(!overHard.alerts.some((a) => a.includes("LEGACY CLIENT LINE")),
      "a carried catalogue was also called signed over the legacy line: the head's bytes are what is served");

    // Contract 6.55.0: between 1 MiB and the 2 MiB knob it is SIGNED, and the run is red with an alert that says why.
    const between = bend({ plugins: gate.candidate.signed.plugins.map((p, i) => (i ? p : { ...p, description: "x".repeat(1_100_000) })) });
    const signedOver = await signPrepared({ ...opts, prepared: between });
    assertEqual(`${signedOver.documents.index.decision} ${signedOver.commit}`, "changed true",
      `a catalogue over the legacy line but under the knob was not signed: ${signedOver.alerts.join(" | ").slice(0, 300)}`);
    const servedBytes = signedOver.files[SIGNED_FILES.index];
    assert(Buffer.byteLength(servedBytes, "utf8") > 1048576 && Buffer.byteLength(servedBytes, "utf8") <= 2097152,
      `the fixture is not between the legacy line and the knob: ${Buffer.byteLength(servedBytes, "utf8")}`);
    const legacy = signedOver.alerts.filter((a) => a.startsWith("LEGACY CLIENT LINE"));
    assertEqual(legacy.length, 1, `the legacy alert was raised ${legacy.length} times: ${signedOver.alerts.join(" | ").slice(0, 300)}`);
    assert(legacy[0].includes("1,048,576") && legacy[0].includes("0.2.7"), `the alert does not say what it is: ${legacy[0]}`);
    assertEqual(signedOver.status, "red", "the legacy alert did not turn the run red");
    assertEqual(signedOver.refusals.length, 0, `the legacy line refused: ${signedOver.refusals.join(" | ")}`);
    assert(commitMessage(signedOver, "https://example.invalid/run").includes("LEGACY CLIENT LINE"), "the commit message does not carry the alert");
    // And the ordinary catalogue, under 1 MiB, raises none.
    const ordinary = await signPrepared({ ...opts, prepared: gate });
    assertEqual(ordinary.alerts.filter((a) => a.includes("LEGACY CLIENT LINE")).length, 0, "a catalogue under the legacy line alerted");
  });

  await test("6.48.0 re-check: any throw on the catalogue side is a carried catalogue, and the list commits; a null listing through the artifact too", async () => {
    // An equal-serial run: the head's catalogue is at the Source-Commit's
    // serial, so TRUST-28's comparison reads every listing the prepare job
    // handed over. The Source-Commit adds an advisory, so the list changes.
    const t = makeTree("split-catalogue-throws");
    t.addListing("dice-roller");
    const first = t.commit("a listing");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const head = headFrom({
      index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
      revocations: signRevocations({ signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signer: signerFor(KEY_A), issuedAt }),
      trust: trustDelegating([KEY_A]), sha: first,
    });
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const advisoryOnly = t.commit("an advisory");
    const serial = serialsAt({ root: t.dir, sha: advisoryOnly }).index;
    assertEqual(serial, 1, "the fixture is not an equal-serial run");
    const opts = { root: t.dir, sourceCommit: advisoryOnly, head, now: "2026-09-19T02:00:00Z",
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) };
    const listGoesOut = (what, r) => {
      assertEqual(`${r.documents.index.decision} ${r.documents.revocations.decision} ${r.commit}`, "carry changed true",
        `${what}: not the catalogue carried and the list committed`);
    };

    // A gate stubbed to throw on every read of the candidate.
    const list = prepareList({ root: t.dir, sourceCommit: advisoryOnly, head });
    const stub = { ok: true, failures: [], notes: [], assets: new Map(), serial, list, get candidate() { throw new Error("the stub throws"); } };
    let thrown = null;
    let r;
    try { r = await signPrepared({ ...opts, prepared: stub }); } catch (e) { thrown = e.message; }
    assertEqual(thrown, null, "a throw on the catalogue side took the run down");
    listGoesOut("a throwing gate", r);
    assert(r.alerts.some((a) => a.includes("could not be judged") && a.includes("the stub throws")), `no alert names the throw: ${r.alerts.join(" | ")}`);

    // A null listing, written as the prepare job writes it and read back as root reads it.
    const gate = await catalogueGate({ root: t.dir, serial, head, limit: 1048576 });
    const nulled = { ...gate, list, candidate: { ...gate.candidate, signed: { ...gate.candidate.signed, plugins: [...gate.candidate.signed.plugins, null] } } };
    const dir = path.join(tmp, "split-null-listing", "prepared");
    writePrepared(dir, { sourceCommit: advisoryOnly, gate: nulled, list });
    const read = readPrepared(dir, { sourceCommit: advisoryOnly });
    assertEqual(read.ok, false, "a null listing read as a catalogue");
    listGoesOut("a null listing through the artifact", await signPrepared({ ...opts, prepared: read }));
    // And handed past the reader, straight to the signer: carried, never thrown.
    listGoesOut("a null listing past the reader", await signPrepared({ ...opts, prepared: nulled }));
  });

  await test("the split changes no signed byte: what root commits is the generators' output, signed, through the artifact or in one process", async () => {
    // The checks and the list's build left the key job (contract 6.48.0's
    // TRUST-31); what a client is served must not move by a byte. The
    // catalogue and the list root commits are exactly build-index's and
    // revocations.mjs's documents signed by bot/sign-index.mjs and
    // tools/sign-revocations.mjs, and the artifact round trip (writePrepared,
    // then readPrepared, as sign.yml's two jobs hand it over) changes nothing.
    const t = presentationTree("bytes-unchanged", { trustKeys: [BOOTSTRAP] });
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory("ASTRA-2026-0001", "raster-plugin"));
    const sourceCommit = t.commit("three listings with pictures, and an advisory");
    const now = "2026-09-19T00:00:00Z";
    const opts = { root: t.dir, sourceCommit, head: { present: false }, now, available: [signerFor(BOOTSTRAP)] };
    const inProcess = await signRun(opts);
    assertEqual(inProcess.commit, true, `the run did not commit: ${inProcess.refusals.join(" | ")}`);
    const serials = serialsAt({ root: t.dir, sha: sourceCommit });
    const issuedAt = new Date(now);
    const built = buildCatalogue({ root: t.dir, serial: serials.index });
    assertEqual(inProcess.files[SIGNED_FILES.index],
      catalogueStringify(signIndex(built.doc, { signer: signerFor(BOOTSTRAP), issuedAt })), "the catalogue's bytes moved");
    assertEqual(inProcess.files[SIGNED_FILES.revocations],
      stableStringify(signRevocations(buildRevocations({ root: t.dir, serial: serials.revocations }), { signer: signerFor(BOOTSTRAP), issuedAt })),
      "the withdrawal list's bytes moved");
    for (const [rel, bytes] of built.assets) assertEqual(inProcess.files[rel]?.equals(bytes), true, `${rel} moved`);

    const dir = path.join(tmp, "bytes-unchanged-artifact");
    const documents = await prepareDocuments({ root: t.dir, sourceCommit, head: { present: false }, limit: 1048576 });
    writePrepared(dir, { sourceCommit, gate: documents, list: documents.list });
    const viaArtifact = await signPrepared({ ...opts, prepared: readPrepared(dir, { sourceCommit }) });
    assertEqual(Object.keys(viaArtifact.files).sort().join(" "), Object.keys(inProcess.files).sort().join(" "), "the artifact changed which files commit");
    for (const [rel, bytes] of Object.entries(inProcess.files)) {
      assertEqual(Buffer.from(viaArtifact.files[rel]).equals(Buffer.from(bytes)), true, `${rel} differs through the artifact`);
    }
  });

  await test("the key job signs a document only on the prepare job's pass: a verdict missing or failed, a malformed list, each refuses that document alone", async () => {
    const t = makeTree("verdicts");
    t.addListing("dice-roller");
    const first = t.commit("a listing");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const head = headFrom({
      index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
      revocations: signRevocations({ signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } }, { signer: signerFor(KEY_A), issuedAt }),
      trust: trustDelegating([KEY_A]), sha: first,
    });
    t.addListing("second-plugin");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const both = t.commit("a second listing and an advisory");
    const opts = { root: t.dir, sourceCommit: both, head, now: "2026-09-19T02:00:00Z",
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) };
    const documents = await prepareDocuments({ root: t.dir, sourceCommit: both, head, limit: 1048576 });
    const through = async (name, edit) => {
      const dir = path.join(tmp, `verdicts-${name}`);
      writePrepared(dir, { sourceCommit: both, gate: documents, list: documents.list });
      edit(dir);
      return signPrepared({ ...opts, prepared: readPrepared(dir, { sourceCommit: both }) });
    };
    const editJson = (dir, file, fn) => {
      const doc = JSON.parse(fs.readFileSync(path.join(dir, file), "utf8"));
      fn(doc);
      fs.writeFileSync(path.join(dir, file), JSON.stringify(doc));
    };
    const outcome = (r) => `${r.documents.index.decision} ${r.documents.revocations.decision} ${r.commit}`;

    const passed = await through("pass", () => {});
    assertEqual(outcome(passed), "changed changed true", "both passed and were not both signed");
    // The catalogue's verdict: anything but "pass" carries it, and the list still commits.
    for (const [what, verdict] of [["failed", "fail"], ["a word that is not pass", "ok"], ["null", null]]) {
      const r = await through(`catalogue-${what.split(" ")[0]}`, (d) => {
        editJson(d, "plan.json", (p) => { p.catalogue.verdict = verdict; if (verdict === "fail") p.catalogue.failures = ["the schema refused it"]; });
        if (verdict === "fail") { fs.rmSync(path.join(d, "index.json")); fs.rmSync(path.join(d, "assets"), { recursive: true, force: true }); }
      });
      assertEqual(outcome(r), "carry changed true", `a catalogue whose verdict is ${what} was signed, or took the list down`);
    }
    // An asset file the catalogue does not name refuses the catalogue alone (SERVE-115's rule, in root).
    const stray = await through("asset-stray", (d) => {
      const bytes = Buffer.from("a file nobody names");
      fs.mkdirSync(path.join(d, "assets"), { recursive: true });
      fs.writeFileSync(path.join(d, "assets", `${sha256Hex(bytes)}.md`), bytes);
    });
    assertEqual(outcome(stray), "carry changed true", "a catalogue with a stray asset file was signed, or took the list down");
    // The list's verdict, and its shape: the list is carried, and the catalogue still commits.
    const failedList = await through("list-fail", (d) => {
      editJson(d, "plan.json", (p) => { p.list.verdict = "fail"; p.list.failures = ["an advisory breaks MOD-41"]; });
      fs.rmSync(path.join(d, "revocations.json"));
    });
    // The head's list is two hours old: it stays served, on the re-sign schedule, and the run says so.
    assertEqual(outcome(failedList), "changed carry true", "a list whose verdict failed was signed");
    assertEqual(failedList.files[SIGNED_FILES.revocations], head.bytes.revocations, "the fallback is not the head's list as served");
    assert(failedList.alerts.some((a) => a.includes("an advisory breaks MOD-41")), `the carry does not say why: ${failedList.alerts.join(" | ")}`);
    const malformed = await through("list-shape", (d) => editJson(d, "revocations.json", (l) => { l.signed.revocations[0].kind = "url"; }));
    assertEqual(outcome(malformed), "changed carry true", "a malformed list was signed");
    assert(malformed.alerts.some((a) => a.includes("has the kind \"url\"")), `the carry does not name the shape: ${malformed.alerts.join(" | ")}`);
    const recount = await through("list-serial", (d) => {
      editJson(d, "revocations.json", (l) => { l.signed.serial += 5; });
      editJson(d, "plan.json", (p) => { p.list.serial += 5; });
    });
    // The serial is root's count and the content root's build: a list the prepare job wrote at another serial changes neither.
    assertEqual(outcome(recount), "changed changed true", "root did not sign its own build");
    assertEqual(JSON.parse(recount.files[SIGNED_FILES.revocations]).signed.serial, serialsAt({ root: t.dir, sha: both }).revocations,
      "the signed list is not at root's count");
    assertEqual(recount.files[SIGNED_FILES.revocations], passed.files[SIGNED_FILES.revocations], "the prepare job's serial reached the signed bytes");

    // The withdrawal-only run (no verdict to read) signs the list from the artifact, and nothing else new.
    const hold = { outcome: "hold", answers: [], message: "TRUST-31's verdict read gave no answer for abc (404)" };
    const dir = path.join(tmp, "verdicts-hold");
    writePrepared(dir, { sourceCommit: both, gate: documents, list: documents.list });
    const held = await signPrepared({ ...opts, verdict: hold, prepared: readPrepared(dir, { sourceCommit: both }) });
    assertEqual(outcome(held), "carry changed true", "the withdrawal-only run did not sign the list alone");
  });

  await test("a failed build never ages the list: with no artifact, the head's list is re-signed at its serial with fresh times", async () => {
    const t = makeTree("list-never-ages");
    t.addListing("dice-roller");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const first = t.commit("a listing and an advisory");
    const issuedAt = new Date("2026-09-12T00:00:00Z");
    const served = signRevocations(buildRevocations({ root: t.dir, serial: serialsAt({ root: t.dir, sha: first }).revocations }),
      { signer: signerFor(KEY_A), issuedAt });
    const head = headFrom({
      index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
      revocations: served, trust: trustDelegating([KEY_A]), sha: first,
    });
    const now = "2026-09-18T23:00:00Z";
    const missing = readPrepared(path.join(tmp, "list-never-ages-none"), { sourceCommit: first });
    const r = await signPrepared({ root: t.dir, sourceCommit: first, head, now, prepared: missing,
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) });
    assertEqual(`${r.documents.revocations.decision} ${r.commit}`, "resign true", "the list was carried as it was, to expire");
    const list = JSON.parse(r.files[SIGNED_FILES.revocations]);
    assertEqual(stableStringify(contentOf(list)), stableStringify(contentOf(served)), "the re-signed list is not the head's content");
    assertEqual([list.signed.issued_at, list.signed.expires_at].join(" "), "2026-09-18T23:00:00Z 2026-09-25T23:00:00Z", "the times are not fresh");
    assertEqual(r.documents.index.decision, "carry", "the catalogue was not carried");
    assert(r.alerts.some((a) => a.startsWith("RESIGNED registry/v1/revocations.json AS SERVED")), `no alert says so: ${r.alerts.join(" | ")}`);
    assertEqual(r.status, "red", "a run that publishes nothing new reported green");

    // On the re-sign schedule, not every run: a head list issued an hour ago stays served as it is, with the alert.
    const fresh = headFrom({
      index: head.documents.index, sha: first, trust: trustDelegating([KEY_A]),
      revocations: signRevocations({ $comment: served.$comment, signatures: [], signed: contentOf(served) },
        { signer: signerFor(KEY_A), issuedAt: new Date("2026-09-18T22:00:00Z") }),
    });
    const early = await signPrepared({ root: t.dir, sourceCommit: first, head: fresh, now, prepared: missing,
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) });
    assertEqual(`${early.documents.revocations.decision} ${early.commit}`, "carry false", "a fresh head list was re-signed before its schedule");
    assertEqual(early.files[SIGNED_FILES.revocations], fresh.bytes.revocations, "the fresh head list is not served as it is");
    assert(early.alerts.some((a) => a.startsWith("RESIGNED registry/v1/revocations.json AS SERVED") && a.includes("at 20 h")),
      `the first failing run raised no RESIGNED alert: ${early.alerts.join(" | ")}`);
    // And on a push run, the 34 h backstop holds the same way.
    const pushed = await signPrepared({ root: t.dir, sourceCommit: first, head, now: "2026-09-12T23:00:00Z", prepared: missing,
      resignAfterHours: 34, available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) });
    assertEqual(pushed.documents.revocations.decision, "carry", "a 23 h old list was re-signed before the 34 h backstop");
  });

  await test("#552 N1: a `signed` head that does not verify is never a floor, a trust.json or a list root re-signs", async () => {
    // Any writer can fast-forward `signed`. A forged head list at serial
    // 999999, empty, used to raise SERVE-36's floor over root's own list, and
    // the fallback then re-signed the forgery with the real key, lifting
    // every withdrawal.
    const t = makeTree("forged-head");
    t.addListing("dice-roller");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const first = t.commit("a listing and an advisory");
    const recount = serialsAt({ root: t.dir, sha: first }).revocations;
    const issuedAt = new Date("2026-09-12T00:00:00Z");
    const now = "2026-09-18T23:00:00Z";
    const keys = { available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]) };
    const index = signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt });
    const emptyAt = (serial) => ({ signed: { schema: REVOCATIONS_SCHEMA, serial, revocations: [] } });
    // The forger holds no index key and no root key: KEY_B, under a trust.json KEY_B signed itself.
    const selfTrust = signEnvelope({ domain: TRUST_SCHEMA, signed: trustDelegating([KEY_B]).signed, signers: [{ key_id: KEY_B, privateKey: testKeys[KEY_B].privateKey }] });
    const forged = headFrom({
      index: signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_B), issuedAt }),
      revocations: signRevocations(emptyAt(999999), { signer: signerFor(KEY_B), issuedAt }), trust: selfTrust, sha: first,
    });
    assertEqual(forged.verified, false, "a head whose trust.json no root signed was verified");
    assert(forged.verify_problems.some((p) => p.includes("not signed by a root key")), forged.verify_problems.join(" | "));
    // A real trust.json, but a list its index key never signed, is not verified either.
    // At root's own count, so only the verdict keeps it from a re-sign.
    const swapped = headFrom({ index, revocations: signRevocations(emptyAt(recount), { signer: signerFor(KEY_B), issuedAt }), trust: trustDelegating([KEY_A]), sha: first });
    assertEqual(swapped.verified, false, "a list signed by an undelegated key verified");

    // The prepare job reads the same verdict: the forgery raises no floor there either.
    const prepared = await prepareDocuments({ root: t.dir, sourceCommit: first, head: { ...forged, verified: undefined }, limit: 1048576, rootKeys: TEST_ROOT_KEYS });
    assertEqual(`${prepared.ok} ${prepared.list.ok}`, "true true", `the prepare job compared against an unverified head: ${[...prepared.failures, ...prepared.list.failures].join(" | ")}`);
    // With root's own list built: it is signed at root's count, the forgery's floor ignored.
    const r = await signRun({ root: t.dir, sourceCommit: first, head: forged, now, ...keys });
    assertEqual(`${r.documents.revocations.decision} ${r.documents.revocations.serial}`, `changed ${recount}`, `root's own list was not signed: ${r.refusals.join(" | ")}`);
    assertEqual(JSON.parse(r.files[SIGNED_FILES.revocations]).signed.revocations.length, 1, "the advisory is not in the signed list");
    assert(r.alerts.some((a) => a.startsWith("UNVERIFIED `signed` HEAD")), `no alert names the unverified head: ${r.alerts.join(" | ")}`);
    // And the catalogue publishes past it (review of f4b49453, S2): a refusal
    // would carry the forgery's bytes for as long as it stands.
    assertEqual(r.documents.index.decision, "changed", `one bad push to \`signed\` stopped the catalogue: ${r.alerts.join(" | ")}`);
    assert(r.files[SIGNED_FILES.index] !== forged.bytes.index, "the forged head's catalogue bytes were committed");

    // With no list from the prepare job: the forgery is carried as it is, never re-signed.
    const missing = readPrepared(path.join(tmp, "forged-head-none"), { sourceCommit: first });
    for (const [what, head] of [["forged", forged], ["swapped", swapped]]) {
      const fb = await signPrepared({ root: t.dir, sourceCommit: first, head, now, prepared: missing, ...keys });
      assertEqual(fb.documents.revocations.decision, "carry", `${what}: the unverified head's list was ${fb.documents.revocations.decision}`);
      assertEqual(fb.files[SIGNED_FILES.revocations] ?? head.bytes.revocations, head.bytes.revocations, `${what}: the carried list is not the head's bytes`);
      assertEqual(fb.commit, false, `${what}: a run carrying an unverified head committed`);
    }

    // A verified head is re-signed only at a serial not above root's count, and only in the shape root signs.
    const realTrust = trustDelegating([KEY_A]);
    const above = headFrom({ index, revocations: signRevocations(emptyAt(recount + 1), { signer: signerFor(KEY_A), issuedAt }), trust: realTrust, sha: first });
    assertEqual(above.verified, true, "the fixture's verified head did not verify");
    const high = await signPrepared({ root: t.dir, sourceCommit: first, head: above, now, prepared: missing, ...keys });
    assertEqual(high.documents.revocations.decision, "carry", "a head list above root's own count was re-signed");
    const bent = signEnvelope({ domain: REVOCATIONS_SCHEMA, signed: { schema: REVOCATIONS_SCHEMA, serial: recount, issued_at: issuedAt.toISOString(),
      expires_at: "2026-09-19T00:00:00Z", revocations: [{ kind: "no-such-kind", value: "x" }] }, signers: [{ key_id: KEY_A, privateKey: testKeys[KEY_A].privateKey }] });
    const shaped = headFrom({ index, revocations: bent, trust: realTrust, sha: first });
    assertEqual(shaped.verified, true, "the bent list's head did not verify");
    const odd = await signPrepared({ root: t.dir, sourceCommit: first, head: shaped, now, prepared: missing, ...keys });
    assertEqual(odd.documents.revocations.decision, "carry", "a head list of a shape root does not sign was re-signed");

    // A trust.json that fails root's check finds no stand-in in an unverified head: the run refuses.
    t.write(SIGNED_FILES.trust, { ...realTrust, signatures: [] });
    const unsigned = t.commit("an unsigned trust.json");
    let refused = null;
    try { await signRun({ root: t.dir, sourceCommit: unsigned, head: forged, now, ...keys }); } catch (e) { refused = e.message; }
    assert(refused?.includes("`signed`'s head is not verified"), `the run planned from an unverified head's trust.json: ${refused}`);
  });

  await test("the prepare job runs the checks the key job dropped and records each document's verdict", async () => {
    // A catalogue the schema refuses in its signed form, a catalogue naming an
    // asset the build has no bytes for, and an advisory MOD-41 refuses: each
    // is a "fail" in the plan, apart from the other document.
    const t = makeTree("prepare-checks");
    t.addListing("dice-roller");
    t.write("tools/revocations/ASTRA-2026-0001.json", { ...advisory(), reason: "see https://example.com" });
    const sourceCommit = t.commit("a listing and an advisory whose reason is a link");
    const head = { present: false };
    const documents = await prepareDocuments({ root: t.dir, sourceCommit, head, limit: 1048576 });
    const dir = path.join(tmp, "prepare-checks-artifact");
    const plan = writePrepared(dir, { sourceCommit, gate: documents, list: documents.list });
    assertEqual(`${plan.catalogue.verdict} ${plan.list.verdict}`, "pass fail", "the advisory's MOD-41 failure was not the list's verdict alone");
    assert(plan.list.failures.some((f) => f.includes("URI scheme")), `the list's failure does not say why: ${plan.list.failures.join(" | ")}`);
    assertEqual(fs.existsSync(path.join(dir, "revocations.json")), false, "a failed list was written");

    // The schema, on the signed form: a member index-v1.json does not allow.
    const bent = { ...documents.candidate, signed: { ...documents.candidate.signed, unexpected: true } };
    assert(/does not validate against schema\/index-v1\.json/.test(indexSchemaProblem({ doc: signIndex(bent, { signer: signerFor(KEY_A), issuedAt: new Date() }) }) ?? ""),
      "the schema check passed a catalogue with a member the schema does not allow");
    // An asset the build has no bytes for fails the gate, with the build's own read.
    const withIcon = presentationTree("prepare-checks-assets", { trustKeys: [KEY_A] });
    const sha = withIcon.commit("three listings with pictures");
    const good = await catalogueGate({ root: withIcon.dir, serial: serialsAt({ root: withIcon.dir, sha }).index, head, limit: 1048576 });
    assertEqual(good.ok, true, good.failures.join(" | "));
    assert(typeof good.largest === "string" && good.largest.length > 0, "the gate does not name the heaviest listings");
    const missing = assetFilesFor(good.candidate, () => null);
    assert(missing.problems.length > 0, "the asset check passes a catalogue whose files are not there");
  });

  await test("TRUST-31's verdict (6.43.0): live signs, shadow signs nothing, no answer signs the withdrawal list alone", async () => {
    // The owner's stop has to stop what installations are served. Before
    // 6.43.0 shadow withheld bot calls and nothing else, and this job signed a
    // stopped commit at its next run. One tree, one head, and the four answers
    // the run can get, through `signRun` with the committed TEST keys.
    const t = makeTree("trust31-verdict");
    t.addListing("dice-roller");
    const first = t.commit("a listing");
    const issuedAt = new Date("2026-09-19T00:00:00Z");
    const headIndex = signIndex(buildIndex({ root: t.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt });
    const headList = signRevocations(
      { signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } },
      { signer: signerFor(KEY_A), issuedAt },
    );
    const head = headFrom({ index: headIndex, revocations: headList, trust: trustDelegating([KEY_A]), sha: first });
    const now = "2026-09-19T02:00:00Z";
    const sign = (sourceCommit, verdict, at = now) => signRun({
      root: t.dir, sourceCommit, head, now: at, verdict,
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]),
    });
    const LIVE = { outcome: "live", answers: [], message: "live" };
    const UNREAD = { outcome: "hold", answers: [], message: "TRUST-31's verdict read gave no answer for abc (404)" };
    const STOPPED = { outcome: "hold", answers: [], message: "TRUST-31 holds abc (shadow, root acknowledged) in shadow for a cause outside the trust root" };

    // An index change and a withdrawal in one commit.
    t.addListing("second-plugin");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const both = t.commit("a second listing and an advisory");

    // live: signs as before.
    const live = await sign(both, LIVE);
    assertEqual(live.documents.index.decision, "changed", "live: the catalogue change was not signed");
    assertEqual(live.documents.revocations.decision, "changed", "live: the withdrawal was not signed");
    assertEqual(live.commit, true, "live: nothing committed");
    assertEqual(live.warnings.filter((w) => w.startsWith("held")).length, 0, `live held something: ${live.warnings.join(" | ")}`);

    // shadow (or unjudged past 300 s, or an error): never planned, nothing signed.
    let refused = null;
    try { await sign(both, { outcome: "refuse", answers: [], message: "shadow" }); } catch (e) { refused = e.message; }
    assert(refused && refused.includes("signs nothing"), `a refused verdict reached the signing: ${refused}`);

    // no answer, with an index delta: the catalogue and its assets are carried
    // at the head, the withdrawal list alone is signed, and a warning names
    // the held change.
    const held = await sign(both, UNREAD);
    assertEqual(held.documents.index.decision, "carry", "no answer: the catalogue change was signed");
    assertEqual(held.files[SIGNED_FILES.index], head.bytes.index, "no answer: the carried catalogue is not the head's bytes");
    assertEqual(held.documents.revocations.decision, "changed", "no answer: the withdrawal did not go out");
    assertEqual(held.commit, true, "no answer: the withdrawal list did not commit");
    assertEqual(held.refusals.join("; "), "", "no answer: the run refused");
    assert(held.warnings.some((w) => w.startsWith("held") && w.includes(SIGNED_FILES.index)),
      `no warning names the held catalogue change: ${held.warnings.join(" | ")}`);
    assertEqual(held.codes.includes("SIGNER_CARRIED_INDEX"), true, `the held catalogue is not a carry: ${held.codes.join(" ")}`);

    // shadow with the root acknowledged: the same withdrawal-only run, the cause named.
    const stopped = await sign(both, STOPPED);
    assertEqual(`${stopped.documents.index.decision} ${stopped.documents.revocations.decision} ${stopped.commit}`, "carry changed true",
      "shadow with the root acknowledged: not the withdrawal-only run");
    assert(stopped.warnings.some((w) => w.includes("cause outside the trust root")), `the cause is not named: ${stopped.warnings.join(" | ")}`);

    // no answer, the index alone changed: nothing to sign, nothing commits.
    const t2 = makeTree("trust31-verdict-index-only");
    t2.addListing("dice-roller");
    const first2 = t2.commit("a listing");
    const head2 = headFrom({
      index: signIndex(buildIndex({ root: t2.dir, serial: 1 }), { signer: signerFor(KEY_A), issuedAt }),
      revocations: headList, trust: trustDelegating([KEY_A]), sha: first2,
    });
    const sign2 = (sourceCommit, verdict, at = now) => signRun({
      root: t2.dir, sourceCommit, head: head2, now: at, verdict,
      available: [signerFor(KEY_A)], delegatedAt: new Map([[KEY_A, "2026-09-01T00:00:00Z"]]),
    });
    // no answer, a re-sign of identical content: passes, it serves nothing the head did not.
    // (Before the next commit: the gate generates from the working tree.)
    const resign = await sign2(first2, UNREAD, "2026-09-20T02:00:00Z");
    assertEqual(resign.documents.index.decision, "resign", `a content-identical re-sign was held: ${resign.alerts.join(" | ")}`);
    assertEqual(resign.documents.revocations.decision, "resign", "the list's re-sign was held");
    assertEqual(resign.commit, true, "the re-signs did not commit");

    t2.addListing("second-plugin");
    const indexOnly = t2.commit("a second listing");
    const quiet = await sign2(indexOnly, UNREAD);
    assertEqual(quiet.documents.index.decision, "carry", "index only, no answer: the change was signed");
    assertEqual(quiet.commit, false, "index only, no answer: a run with nothing to sign committed");

    // no answer, a trust.json change: kept at the head's bytes, the list still signs.
    t2.write(SIGNED_FILES.trust, trustDelegating([KEY_A], 2));
    t2.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const trustMoved = t2.commit("trust.json serial 2 and an advisory");
    const kept = await sign2(trustMoved, UNREAD);
    assertEqual(kept.documents.trust.decision, "held", "no answer: the trust.json change was not held");
    assertEqual(kept.files[SIGNED_FILES.trust], head2.bytes.trust, "no answer: trust.json is not the head's bytes");
    assertEqual(kept.documents.revocations.decision, "changed", "no answer: the withdrawal did not go out");
    assertEqual(kept.commit, true, "no answer: the withdrawal list did not commit beside the kept trust.json");
    assert(kept.warnings.some((w) => w.startsWith("held") && w.includes(SIGNED_FILES.trust)),
      `no warning names the held trust.json: ${kept.warnings.join(" | ")}`);
    const keptLive = await sign2(trustMoved, LIVE);
    assertEqual(keptLive.documents.trust.decision, "copied", "live: trust.json was not copied from the Source-Commit");
  });

  await test("sign.yml's publish job hands the signer the workflow's own commit to ask about", () => {
    const text = fs.readFileSync(path.join(REPO_ROOT, ".github", "workflows", "sign.yml"), "utf8");
    const passed = [...text.matchAll(/--workflow-sha\s+("[^"\n]*"|\S+)/g)].map((m) => m[1]);
    assertEqual(passed.join(" "), '"$GITHUB_WORKFLOW_SHA"',
      "TRUST-31 asks about the commit whose sign.yml runs; without it a real-key run refuses to start");
  });

  await test("sign.yml's source step, run for real, refuses a commit that is not on main and passes one that is", () => {
    // A `workflow_dispatch` on a branch runs sign.yml from that branch, at
    // that branch's commit. The store serves main's tree, so such a run signs
    // nothing: the source step ends the job before the key is read.
    const text = fs.readFileSync(path.join(REPO_ROOT, ".github", "workflows", "sign.yml"), "utf8");
    const script = sourceStepScript(text);
    assert(script.includes("merge-base --is-ancestor"), "the source step asks nothing about main");
    const dir = path.join(tmp, "source-step");
    const bare = path.join(dir, "origin.git");
    const work = path.join(dir, "work");
    fs.mkdirSync(dir, { recursive: true });
    const g = (cwd, ...a) => execFileSync("git", ["-C", cwd, "-c", "user.name=f", "-c", "user.email=f@example.invalid",
      "-c", "commit.gpgsign=false", ...a], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(cwd) }).trim();
    execFileSync("git", ["init", "-q", "--bare", "-b", "main", bare], { env: fixtureEnv(dir) });
    execFileSync("git", ["clone", "-q", bare, work], { env: fixtureEnv(dir), stdio: "ignore" });
    fs.writeFileSync(path.join(work, "a"), "a\n");
    g(work, "add", "-A");
    g(work, "commit", "-q", "-m", "on main");
    g(work, "push", "-q", "origin", "HEAD:main");
    const onMain = g(work, "rev-parse", "HEAD");
    const step = () => {
      const output = path.join(dir, `output-${Math.random().toString(16).slice(2)}`);
      fs.writeFileSync(output, "");
      const r = spawnSync("bash", ["-e", "-c", script], {
        cwd: work, encoding: "utf8",
        env: { ...fixtureEnv(work), GITHUB_OUTPUT: output, GITHUB_SHA: g(work, "rev-parse", "HEAD"), TRIGGER_HEAD_SHA: "" },
      });
      return { status: r.status, said: `${r.stdout}${r.stderr}`, output: fs.readFileSync(output, "utf8") };
    };
    const good = step();
    assertEqual(good.status, 0, `the source step refused main's own commit: ${good.said}`);
    assertEqual(good.output, `sha=${onMain}\n`, "the source step did not output main's commit");
    g(work, "checkout", "-q", "-b", "elsewhere");
    fs.writeFileSync(path.join(work, "a"), "b\n");
    g(work, "commit", "-q", "-am", "off main");
    const bad = step();
    assertEqual(bad.status, 1, `the source step passed a commit that is not on main: ${bad.said}`);
    assert(bad.said.includes("is not on main"), `the refusal does not say why: ${bad.said}`);
    assertEqual(bad.output, "", "a refused commit was still handed on as the Source-Commit");
  });

  await test("the Source-Commit sign.yml hands the signer is the run's own commit, the one the deployment rule approves (6.43.0)", () => {
    // Contract 6.43.0, "The service gates the key's environment": the
    // deployment protection rule on environment `publish` approves the run's
    // commit, so the code that runs with the key has to be that commit
    // (`github.sha`), never `main` as the job finds it, where a commit landed
    // after the approval would run unapproved. It is also what the lineage
    // above rests on: `github.sha` is `main`'s head when the run was created
    // (on `workflow_run` too: the default branch's last commit), runs are
    // serialised, and `main` only moves forward. A run that finds itself
    // behind the served Index-Source-Commit is refused by TRUST-43a in signRun.
    const text = fs.readFileSync(path.join(REPO_ROOT, ".github", "workflows", "sign.yml"), "utf8");
    assertEqual(sourceCommitProblems(text).join("; "), "",
      "sign.yml's publish job no longer signs the run's own commit, so the key can run code the deployment rule " +
      "did not approve (TRUST-31, 6.43.0)");
    // And the check refuses the ways it could stop being true.
    const doctored = [
      ["a checkout of main as the job finds it", text.replace(/(\n {10}ref:\s*)\$\{\{ github\.sha \}\}(\s*\n {10}fetch-depth: 0\n\n {6}- uses: actions\/setup-node)/, "$1main$2")],
      ["a checkout of the triggering run's head", text.replace(/(\n {10}ref:\s*)\$\{\{ github\.sha \}\}(\s*\n {10}fetch-depth: 0\n\n {6}- uses: actions\/setup-node)/, "$1${{ github.event.workflow_run.head_sha }}$2")],
      ["a Source-Commit from the triggering run",
        text.replace('--source-commit "${{ steps.source.outputs.sha }}"', '--source-commit "${{ github.event.workflow_run.head_sha }}"')],
      ["a source step that does not ask whether the commit is on main",
        text.replace(/\n {10}if ! git merge-base --is-ancestor "\$sha" refs\/remotes\/origin\/main; then\n[^\n]*\n {12}exit 1\n {10}fi\n/, "\n")],
    ];
    for (const [what, copy] of doctored) {
      assert(copy !== text, `the doctored copy with ${what} is sign.yml unchanged, so the refusal below proves nothing`);
      assert(sourceCommitProblems(copy).length > 0, `the check passed a sign.yml with ${what}`);
    }
  });
}

/**
 * Why sign.yml's `publish` job would sign at something other than the run's
 * own commit, or nothing: one checkout, of `ref: ${{ github.sha }}`; a
 * `source` step after it that reads `git rev-parse HEAD`; and that step's
 * output as the only `--source-commit`.
 */
/** The `run: |` block of the publish job's `source` step, as bash would get it. */
function sourceStepScript(src) {
  const job = src.slice(src.search(/^ {2}publish:\s*$/m));
  const step = job.split(/\n(?= {6}- )/).find((s) => /^\s+id:\s*source\s*$/m.test(s)) ?? "";
  const at = step.search(/^ {8}run: \|\s*$/m);
  if (at < 0) return "";
  return step.slice(at).split("\n").slice(1).filter((l) => l === "" || l.startsWith("          "))
    .map((l) => l.slice(10)).join("\n");
}

function sourceCommitProblems(src) {
  const start = src.search(/^ {2}publish:\s*$/m);
  if (start < 0) return ["sign.yml has no `publish` job"];
  const rest = src.slice(start + 1);
  const end = rest.search(/^ {2}[A-Za-z0-9_-]+:\s*$/m);
  const job = end < 0 ? rest : rest.slice(0, end);
  const steps = job.split(/\n(?= {6}- )/).slice(1);
  const problems = [];
  const checkouts = steps.filter((s) => /^ {6}- uses:\s*actions\/checkout@/.test(s));
  if (checkouts.length !== 1) problems.push(`the publish job has ${checkouts.length} checkout step(s), not one`);
  else if (!/^\s+ref:\s*\$\{\{ github\.sha \}\}\s*$/m.test(checkouts[0])) problems.push("its checkout is not `ref: ${{ github.sha }}`");
  const source = steps.find((s) => /^\s+id:\s*source\s*$/m.test(s));
  if (!source) problems.push("no step has `id: source`");
  else {
    if (!/^\s+sha=\$\(git rev-parse HEAD\)\s*$/m.test(source)) problems.push("the `source` step does not read `git rev-parse HEAD`");
    const ancestor = source.search(/^\s+if ! git merge-base --is-ancestor "\$sha" refs\/remotes\/origin\/main; then\s*$/m);
    const handed = source.search(/^\s+echo "sha=\$sha" >> "\$GITHUB_OUTPUT"\s*$/m);
    if (ancestor < 0) problems.push("the `source` step does not refuse a commit that is not on main");
    else if (handed >= 0 && handed < ancestor) problems.push("the `source` step hands the sha on before asking whether it is on main");
    if (checkouts.length === 1 && steps.indexOf(source) < steps.indexOf(checkouts[0])) {
      problems.push("the `source` step runs before the checkout");
    }
  }
  const passed = [...job.matchAll(/--source-commit\s+("[^"\n]*"|\S+)/g)].map((m) => m[1]);
  if (passed.join(" ") !== '"${{ steps.source.outputs.sha }}"') {
    problems.push(`the publish job passes --source-commit ${passed.join(", ") || "nowhere"}, not the \`source\` step's sha alone`);
  }
  return problems;
}
