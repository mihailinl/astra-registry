#!/usr/bin/env node
// The website that goes to Pages around the signed set, as sign.yml's `pages`
// job makes it: rendered from what `signed` holds, or, when it does not
// render, the newest one that did (registry plan D5; MOD-46, ROLL-55).
//
//     node tools/served-set/mirror/site.mjs --out <dir> --work <dir>
//
// A Pages deployment replaces everything Pages serves, so a run that mirrors
// four documents has to bring the site with them. Exit 1 says the site did not
// render, whether or not an older one was found: the step is not fatal, and
// `tools/signer/prepare.mjs --step pages` lays the documents over what is in
// `--out` either way.

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

import { REPO_ROOT } from "../../lib/sources.mjs";
import { SIGNED_FILES, fetchSignedHead } from "../../signer/signed.mjs";

const ARTIFACT = "pages-site";

/**
 * The run to take a rendered site from: the newest unexpired `pages-site`
 * whose run was on this repository's own `main`. A pull request's run is
 * listed beside ours, and its author chooses both the artifact's name and the
 * branch's, so the repository the head came from is asked as well.
 *
 * @param {object[]} artifacts  `GET /repos/{repo}/actions/artifacts`'s list
 * @returns {number|null} a run id
 */
export function newestSite(artifacts) {
  const ours = artifacts.filter((a) =>
    a?.name === ARTIFACT && a.expired === false && a.workflow_run?.head_branch === "main" &&
    Number.isSafeInteger(a.workflow_run.repository_id) && a.workflow_run.head_repository_id === a.workflow_run.repository_id);
  ours.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  return ours[0]?.workflow_run.id ?? null;
}

/** The render, as an argument list: sign.yml's command, `--redirects` included (site/selftest.mjs holds both to it). */
export function renderArgs({ root, out, work, repo }) {
  return [
    path.join(root, "site", "build.mjs"),
    "--index", path.join(work, SIGNED_FILES.index), "--revocations", path.join(work, SIGNED_FILES.revocations),
    "--registry-dir", path.join(work, path.dirname(SIGNED_FILES.index)), "--repo", repo,
    "--redirects", path.join(root, "site", "redirects.json"), "--out", out,
  ];
}

function render({ root, out, work, repo }) {
  const head = fetchSignedHead({ root });
  if (!head.present) throw new Error(`\`signed\` could not be read (${head.reason})`);
  for (const [name, rel] of Object.entries(SIGNED_FILES)) {
    const file = path.join(work, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, head.bytes[name]);
  }
  execFileSync(process.execPath, renderArgs({ root, out, work, repo }), { cwd: root, stdio: "inherit" });
}

function fallBack({ out, repo }) {
  const gh = (...args) => execFileSync("gh", args, { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  const { artifacts } = JSON.parse(gh("api", `repos/${repo}/actions/artifacts?name=${ARTIFACT}&per_page=100`));
  const run = newestSite(artifacts ?? []);
  // What a half-finished render left is not a site.
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(out, { recursive: true });
  if (run === null) return "no run on main holds one, so the documents go out alone";
  gh("run", "download", String(run), "--repo", repo, "--name", ARTIFACT, "--dir", out);
  return `taken from run ${run}`;
}

function main(argv) {
  const args = { root: REPO_ROOT, out: null, work: null };
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i].replace(/^--/, "");
    if (!Object.hasOwn(args, name) || argv[i + 1] === undefined) throw new Error(`unknown or empty argument: ${argv[i]}`);
    args[name] = path.resolve(argv[i + 1]);
  }
  if (!args.out || !args.work) throw new Error("--out is where the site goes, --work where the documents it is made from do");
  const repo = process.env.GITHUB_REPOSITORY ?? "mihailinl/astra-registry";
  try {
    render({ ...args, repo });
    return 0;
  } catch (e) {
    console.log(`::warning::the site did not render (${String(e?.message ?? e).split("\n")[0]}); falling back to the newest one that did (D5)`);
  }
  try {
    console.log(`note  the older site: ${fallBack({ ...args, repo })}`);
  } catch (e) {
    console.log(`::warning::no older site could be fetched (${String(e?.message ?? e).split("\n")[0]}); the documents go out alone`);
  }
  return 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exit(main(process.argv.slice(2)));
}
