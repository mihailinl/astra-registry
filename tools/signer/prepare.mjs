#!/usr/bin/env node
// The signer's work that holds no key: build and check the catalogue and the
// withdrawal list for the `publish` job, and assemble what Pages serves
// (contract 6.48.0; the narrowing plan's step 3 (a)). Not a trust-root file.
//
//     node tools/signer/prepare.mjs --step prepare --source-commit <sha> --out <dir>
//     node tools/signer/prepare.mjs --step pages   --out dist/pages --site dist/site --record pages.json
//
// `--step prepare` is `sign.yml`'s `prepare` job: no environment, `contents:
// read`, no secret, no cache. At the Source-Commit it runs the validation, the
// catalogue build and every check the key job no longer runs — the size, the
// schema on the signed form, the asset files, the index budget
// (`catalogueGate`) — and builds the withdrawal list from the advisories
// (`listGate`, both tools/signer/plan.mjs). It writes into `<dir>` the
// unsigned catalogue, the asset files it names, the unsigned list and a plan
// with each document's verdict (`pass` or `fail`), which the job uploads as
// one artifact. The `publish` job downloads that into $RUNNER_TEMP and its
// root code reads it as data (`readPrepared`, tools/signer/signed.mjs): it
// signs a document only on `pass`, holds the list to its shape, recounts the
// serials, stamps the times and signs. So nothing here is trusted where the
// key is, and nothing here can reach the key: this job never has it.
//
// A document that fails its checks is not an error here. The plan says so,
// with the failures, and the job exits 0, because the `publish` job must still
// run: the catalogue and the list are built apart, and each goes out whatever
// the other does (D4).
//
// `--step pages` is the `pages` job's, unchanged from when it was run.mjs's:
// it reads `signed`'s head and the site the job rendered, and holds no key.

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { catalogueStringify, stableStringify } from "../lib/canonical.mjs";
import { REPO_ROOT } from "../lib/sources.mjs";
import { PAGES_BASE, fetchServed } from "../served-set/served-vs-signed.mjs";
import { gitText } from "./git.mjs";
import { armingState, pagesRegistryFiles, pagesTree } from "./pages.mjs";
import { catalogueGate, listGate } from "./plan.mjs";
import { CODES, signRun, testRootKeys } from "./run.mjs";
import { compiledRootKeys } from "../../bot/lib/roots.mjs";
import {
  PREPARED_ASSETS, PREPARED_FAIL, PREPARED_INDEX, PREPARED_LIST, PREPARED_PASS, PREPARED_PLAN, PREPARED_SCHEMA,
  SIGNED_BRANCH, SIGNED_FILES, fetchSignedHead, maxIndexBytes, readTree, serialsAt, withHeadVerdict,
} from "./signed.mjs";

/**
 * The prepare job's catalogue: its gates at D3's serial for the Source-Commit,
 * against `signed`'s head (TRUST-28's equal-serial rule needs the head).
 */
export async function prepareCatalogue({ root, sourceCommit, head, limit }) {
  const serial = serialsAt({ root, sha: sourceCommit }).index;
  // The cap is policy/limits.json beside this module, never the tree under test's (maxIndexBytes).
  return catalogueGate({ root, serial, head, limit: limit ?? maxIndexBytes() });
}

/** The prepare job's withdrawal list: built from the advisories at D3's serial for the Source-Commit. */
export function prepareList({ root, sourceCommit, head }) {
  return listGate({ root, serial: serialsAt({ root, sha: sourceCommit }).revocations, head });
}

/**
 * Both documents the prepare job builds, in the shape `signRun` takes: the
 * catalogue gate, with the list's as its `list`. What the suites hand root
 * code in one process; a signer run writes them (`writePrepared`) and root
 * reads them back (`readPrepared`). With `rootKeys`, a head without a
 * verdict is verified first; the gates compare only against a verified head.
 */
export async function prepareDocuments({ root, sourceCommit, head, limit, rootKeys = null }) {
  if (rootKeys) head = withHeadVerdict(head, { rootKeys });
  const catalogue = await prepareCatalogue({ root, sourceCommit, head, limit });
  return { ...catalogue, list: prepareList({ root, sourceCommit, head }) };
}

/** One document's section of the plan: its verdict, its serial, what was found. */
function planSection(gate, built, what) {
  const pass = gate?.ok === true && built;
  return {
    verdict: pass ? PREPARED_PASS : PREPARED_FAIL,
    serial: gate?.serial ?? 0,
    failures: pass ? [] : (gate?.failures?.length ? gate.failures : [`the ${what} was not built`]),
    notes: gate?.notes ?? [],
    largest: typeof gate?.largest === "string" ? gate.largest : null,
  };
}

/**
 * Write the two gates as the artifact `readPrepared` reads: `plan.json`, with
 * each document's verdict; when the catalogue passed, `index.json` and the
 * asset files the catalogue names under `assets/`; when the list passed,
 * `revocations.json`. Only the named files, from the build's own read: a file
 * the build made for a member the equal-serial rule withheld is not the
 * catalogue's (`catalogueGate` keeps the named ones alone).
 *
 * @param {string} dir
 * @param {{sourceCommit: string, gate: object, list?: object, headSha?: string|null}} o  `list` absent writes a
 *   list that failed; `headSha` the `signed` head both gates were judged against, null when there was none
 */
export function writePrepared(dir, { sourceCommit, gate, list, headSha = null }) {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const plan = {
    schema: PREPARED_SCHEMA,
    source_commit: sourceCommit,
    head_sha: headSha ?? null,
    catalogue: { ...planSection(gate, gate?.candidate != null, "catalogue"), alerts: gate?.alerts ?? [] },
    list: planSection(list, list?.candidate != null, "withdrawal list"),
  };
  fs.writeFileSync(path.join(dir, PREPARED_PLAN), `${JSON.stringify(plan, null, 2)}\n`);
  if (plan.catalogue.verdict === PREPARED_PASS) {
    fs.writeFileSync(path.join(dir, PREPARED_INDEX), catalogueStringify(gate.candidate));
    for (const [rel, bytes] of gate.assets ?? []) {
      const file = path.join(dir, PREPARED_ASSETS, path.basename(rel));
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, bytes);
    }
  }
  if (plan.list.verdict === PREPARED_PASS) fs.writeFileSync(path.join(dir, PREPARED_LIST), stableStringify(list.candidate));
  return plan;
}

/**
 * Both jobs in one process, for the suites: the prepare job's documents, then
 * root's `signRun` over them. A signer run never takes this path; it splits it
 * across `sign.yml`'s two jobs, with the artifact between them.
 *
 * @param {object} o  as `signRun` (run.mjs) takes them, less `prepared`
 */
export async function prepareAndSign(o) {
  const prepared = o.prepared ?? await prepareDocuments({ root: o.root, sourceCommit: o.sourceCommit, head: o.head, limit: o.limit, rootKeys: o.rootKeys });
  return signRun({ ...o, prepared });
}

function parseArgs(argv) {
  const args = { step: null, root: REPO_ROOT, out: null, record: null, site: null, sourceCommit: null, testRoots: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--step") args.step = argv[++i];
    else if (flag === "--root") args.root = argv[++i];
    else if (flag === "--out") args.out = argv[++i];
    else if (flag === "--record") args.record = argv[++i];
    else if (flag === "--site") args.site = argv[++i];
    else if (flag === "--source-commit") args.sourceCommit = argv[++i];
    // A rehearsal's `signed` is anchored in the TEST roots, as `run.mjs --test-key` is.
    else if (flag === "--test-roots") args.testRoots = true;
    else throw new Error(`unknown argument: ${flag}`);
  }
  return args;
}

function output(pairs) {
  const file = process.env.GITHUB_OUTPUT;
  if (!file) return;
  fs.appendFileSync(file, `${Object.entries(pairs).map(([k, v]) => `${k}=${v}`).join("\n")}\n`);
}

const writeRecord = (file, record) => {
  if (file) fs.writeFileSync(file, `${JSON.stringify(record, null, 2)}\n`);
};

async function stepPrepare(args) {
  const root = args.root;
  if (!args.out) {
    console.error("FAIL  --out names the directory the artifact is written into");
    return 2;
  }
  const sourceCommit = args.sourceCommit ?? gitText(["rev-parse", "HEAD"], { root });
  const head = fetchSignedHead({ root, rootKeys: args.testRoots ? testRootKeys() : compiledRootKeys().keys });
  if (head.present && !head.verified) {
    console.log(`::warning::\`${SIGNED_BRANCH}\`'s head ${head.sha.slice(0, 12)} does not verify (${head.verify_problems.join("; ")}); nothing is compared against it`);
  }
  // Apart, so that a throw on one side is that document's failure and never the other's (D4).
  let gate;
  try { gate = await prepareCatalogue({ root, sourceCommit, head }); } catch (e) { gate = { ok: false, failures: [`the catalogue could not be built (${e.message})`], notes: [], serial: 0 }; }
  let list;
  try { list = prepareList({ root, sourceCommit, head }); } catch (e) { list = { ok: false, failures: [`the withdrawal list could not be built (${e.message})`], notes: [], serial: 0 }; }
  const plan = writePrepared(args.out, { sourceCommit, gate, list, headSha: head.present ? head.sha : null });
  for (const [name, what] of [["catalogue", "the catalogue"], ["list", "the withdrawal list"]]) {
    for (const note of plan[name].notes) console.log(`note  ${note}`);
    for (const failure of plan[name].failures) console.log(`::warning::${what} failed a check: ${failure}`);
  }
  console.log(
    `ok    ${args.out}: catalogue ${plan.catalogue.serial} ${plan.catalogue.verdict}, withdrawal list ${plan.list.serial} ` +
    `${plan.list.verdict}, at ${sourceCommit}${head.present ? `, against ${SIGNED_BRANCH}@${head.sha.slice(0, 12)}` : ""}; ` +
    `the publish job signs each on pass, or carries it at \`${SIGNED_BRANCH}\`'s head`,
  );
  return 0;
}

async function stepPages(args) {
  const root = args.root;
  const sourceCommit = args.sourceCommit ?? gitText(["rev-parse", "HEAD"], { root });
  const head = fetchSignedHead({ root });
  if (!head.present) {
    console.error(`::error::there is no \`${SIGNED_BRANCH}\` to deploy (${head.reason}); the publish job makes it first (D1)`);
    return 1;
  }
  const arming = armingState({ root, sourceCommit });
  const { files, list_source } = pagesRegistryFiles({ root, head, arming, sourceCommit });
  const { tree, overwritten } = pagesTree({ site: readTree(args.site), registry: files });
  const out = args.out ?? "dist/pages";
  fs.rmSync(out, { recursive: true, force: true });
  for (const [rel, bytes] of Object.entries(tree)) {
    const file = path.join(out, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, bytes);
  }

  // D5: deploy whenever Pages serves different bytes, so one failed deploy
  // cannot age the list. Unreachable counts as different — the cost of a
  // needless deploy is a minute, and the cost of the other answer is a
  // withdrawal list nobody is serving.
  const served = await fetchServed({ base: PAGES_BASE });
  const differing = [];
  for (const [name, rel] of Object.entries(SIGNED_FILES)) {
    const there = served[name];
    if (!there?.ok) differing.push(`${rel} (${there?.error ?? "no answer"})`);
    else if (there.body !== files[rel]) differing.push(rel);
  }

  // D5: "On a render failure, `pages` redeploys the newest `pages-site` with
  // the new `registry/v1/*` and alerts." The redeploy is the workflow's two
  // steps above this one; the ALERT is this, and it is read from the step's
  // outcome rather than decided in the workflow, so that the one place it can
  // be got wrong has a test. A non-fatal step that nobody hears about is a
  // website that quietly stops being rebuilt.
  const siteFailed = (process.env.ASTRA_SIGNER_SITE_OUTCOME ?? "").trim() === "failure";
  const codes = siteFailed ? [CODES.siteRender] : [];

  const record = {
    schema: "astra.registry.signer-run/1",
    step: "pages",
    source_commit: sourceCommit,
    signed_head: head.sha,
    armed: arming.armed,
    latch_commit: arming.latch_commit,
    list_source,
    site_files: Object.keys(tree).length - Object.keys(files).length,
    site_rendered: !siteFailed,
    overwritten,
    differing,
    deploy: differing.length > 0,
    codes,
    hexes: [sourceCommit],
    status: codes.length ? "red" : "green",
  };
  writeRecord(args.record, record);
  if (siteFailed) {
    console.log(
      `::warning::the site did not render this run; the four documents are deployed over the newest pages-site ` +
      `artifact (D5, MOD-46). The catalogue and the withdrawal list are this run's.`,
    );
  }
  console.log(
    `ok    ${out}: ${Object.keys(tree).length} file(s), list from ${list_source}` +
    `${arming.armed ? ` (armed at ${arming.latch_commit?.slice(0, 12)})` : " (not armed)"}; ` +
    `${differing.length ? `deploying — Pages differs on ${differing.join(", ")}` : "Pages already serves these bytes"}`,
  );
  output({
    deploy: String(record.deploy),
    list_source,
    armed: String(arming.armed),
    status: record.status,
    codes: codes.join(" "),
    hexes: record.hexes.join(" "),
  });
  return 0;
}

async function main(argv) {
  const args = parseArgs(argv);
  if (args.step === "prepare") return stepPrepare(args);
  if (args.step === "pages") return stepPages(args);
  throw new Error(`unknown --step ${JSON.stringify(args.step)}; it is one of prepare, pages`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exit(await main(process.argv.slice(2)));
}
