#!/usr/bin/env node
// The signer's work that holds no key: build the catalogue for the `publish`
// job, and assemble what Pages serves (contract 6.48.0; the narrowing plan's
// step 3 (a)). Not a trust-root file.
//
//     node tools/signer/prepare.mjs --step prepare --source-commit <sha> --out <dir>
//     node tools/signer/prepare.mjs --step pages   --out dist/pages --site dist/site --record pages.json
//
// `--step prepare` is `sign.yml`'s `prepare` job: no environment, `contents:
// read`, no secret, no cache. It runs the validation, the catalogue build and
// the early size gate (`catalogueGate`, tools/signer/plan.mjs) at the
// Source-Commit, and writes into `<dir>` the unsigned catalogue, the asset
// files it names and a plan of what it decided, which the job uploads as one
// artifact. The `publish` job downloads that into $RUNNER_TEMP and its root
// code reads it as data (`readPrepared`, tools/signer/signed.mjs): it builds
// the withdrawal list itself, recounts the serials, stamps the times and
// signs. So nothing here is trusted where the key is, and nothing here can
// reach the key: this job never has it.
//
// A catalogue that fails its gates is not an error here. The plan says so,
// with the failures, and the job exits 0, because the `publish` job must still
// run: the withdrawal list goes out whatever the catalogue does (D4).
//
// `--step pages` is the `pages` job's, unchanged from when it was run.mjs's:
// it reads `signed`'s head and the site the job rendered, and holds no key.

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { catalogueStringify } from "../lib/canonical.mjs";
import { REPO_ROOT } from "../lib/sources.mjs";
import { assetFilesFor } from "../lib/catalogue-assets.mjs";
import { PAGES_BASE, fetchServed } from "../served-set/served-vs-signed.mjs";
import { gitText } from "./git.mjs";
import { armingState, pagesRegistryFiles, pagesTree } from "./pages.mjs";
import { catalogueGate } from "./plan.mjs";
import { CODES, signRun } from "./run.mjs";
import {
  PREPARED_ASSETS, PREPARED_INDEX, PREPARED_PLAN, PREPARED_SCHEMA, SIGNED_BRANCH, SIGNED_FILES, fetchSignedHead,
  maxIndexBytes, readTree, serialsAt,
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

/**
 * Write a catalogue gate as the artifact `readPrepared` reads: `plan.json`,
 * and when the catalogue passed, `index.json` and the asset files the
 * catalogue names under `assets/`. Only the named files, from the build's own
 * read: a file the build made for a member the equal-serial rule withheld is
 * not the catalogue's, and the reader refuses an artifact carrying one.
 */
export function writePrepared(dir, { sourceCommit, gate }) {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const ok = gate.ok === true && gate.candidate !== null;
  const plan = {
    schema: PREPARED_SCHEMA,
    source_commit: sourceCommit,
    serial: gate.serial,
    ok,
    failures: ok ? [] : (gate.failures.length ? gate.failures : ["the catalogue was not built"]),
    notes: gate.notes,
    alerts: gate.alerts ?? [],
  };
  fs.writeFileSync(path.join(dir, PREPARED_PLAN), `${JSON.stringify(plan, null, 2)}\n`);
  if (!ok) return plan;
  fs.writeFileSync(path.join(dir, PREPARED_INDEX), catalogueStringify(gate.candidate));
  const { files } = assetFilesFor(gate.candidate, (a) => gate.assets?.get(a.rel) ?? null);
  for (const [rel, bytes] of Object.entries(files)) {
    const file = path.join(dir, PREPARED_ASSETS, path.basename(rel));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, bytes);
  }
  return plan;
}

/**
 * Both jobs in one process, for the suites: the prepare job's catalogue, then
 * root's `signRun` over it. A signer run never takes this path; it splits it
 * across `sign.yml`'s two jobs, with the artifact between them.
 *
 * @param {object} o  as `signRun` (run.mjs) takes them, less `prepared`
 */
export async function prepareAndSign(o) {
  const prepared = o.prepared ?? await prepareCatalogue({ root: o.root, sourceCommit: o.sourceCommit, head: o.head, limit: o.limit });
  return signRun({ ...o, prepared });
}

function parseArgs(argv) {
  const args = { step: null, root: REPO_ROOT, out: null, record: null, site: null, sourceCommit: null };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--step") args.step = argv[++i];
    else if (flag === "--root") args.root = argv[++i];
    else if (flag === "--out") args.out = argv[++i];
    else if (flag === "--record") args.record = argv[++i];
    else if (flag === "--site") args.site = argv[++i];
    else if (flag === "--source-commit") args.sourceCommit = argv[++i];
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
  const head = fetchSignedHead({ root });
  const gate = await prepareCatalogue({ root, sourceCommit, head });
  const plan = writePrepared(args.out, { sourceCommit, gate });
  for (const note of plan.notes) console.log(`note  ${note}`);
  for (const failure of plan.failures) console.log(`::warning::the catalogue failed a gate: ${failure}`);
  console.log(
    `ok    ${args.out}: catalogue ${plan.serial} ${plan.ok ? "built" : "not built"} at ${sourceCommit}` +
    `${head.present ? `, against ${SIGNED_BRANCH}@${head.sha.slice(0, 12)}` : ""}; the publish job signs it or carries ` +
    `${SIGNED_FILES.index} at \`${SIGNED_BRANCH}\`'s head`,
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
