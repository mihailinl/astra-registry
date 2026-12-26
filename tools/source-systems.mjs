#!/usr/bin/env node
// Which listed releases would name their `systems`, if they were published now.
//
//   node tools/source-systems.mjs               read GitHub with GITHUB_TOKEN, or with none
//   node tools/source-systems.mjs --gh          read it with the login `gh` holds
//   node tools/source-systems.mjs --json        the same rows as JSON
//
// A release published before the bot read an author's source has no `systems`,
// so a plugin that says `os = ["windows"]` in its source and was packed as one
// `noarch` bundle is still offered everywhere. This asks today's rule of the
// newest listed release of every plugin (bot/lib/github.mjs `sourceManifests`,
// bot/lib/probe.mjs `systemsFromSource`, the two functions the publishing path
// calls) and prints the records it would change.
//
// **It writes nothing, and there is no flag that makes it.** A record whose
// version `signed` already lists cannot gain the member: its catalogue entry
// would move from `noarch` to the named systems, and TRUST-51 puts the served
// record back at every signer run and pages an operator for each
// (tools/lib/served-restore.mjs). Changing that rule is a contract decision.
//
// Exit 0 with the answer, 2 when it could not be asked.

import { execFile } from "node:child_process";
import path from "node:path";

import { fetchRepositoryIds, sourceManifests } from "../bot/lib/github.mjs";
import { findProbe, systemsFromSource } from "../bot/lib/probe.mjs";
import { compareSemver } from "./lib/semver.mjs";
import { REPO_ROOT, loadSources } from "./lib/sources.mjs";
import { readWithheld, withheldVersions } from "./lib/withheld.mjs";

/** The newest release the catalogue offers of each listed plugin: not yanked, and not withheld. */
export function newestListed(plugins, root) {
  return plugins
    .filter((p) => p.doc?.id && p.doc.unlisted !== true)
    .map((p) => {
      const withheld = withheldVersions(readWithheld(root, p.dir).doc);
      return p.versions.map((v) => v.doc).filter((d) => d && d.yanked !== true && !withheld.has(d.version))
        .sort((a, b) => compareSemver(a.version, b.version)).at(-1);
    })
    .filter(Boolean);
}

/**
 * One row per newest release: `limit` (it would name `systems`), `none` (the
 * source sets no limit), `unread` (with why), or `native` (not one `noarch`
 * bundle, so its source is never read).
 */
export async function survey({ root = REPO_ROOT, fetchImpl = fetch } = {}) {
  const rows = [];
  for (const doc of newestListed(loadSources(root).plugins, root)) {
    const row = { id: doc.id, version: doc.version, repo: doc.release?.repo ?? null, commit: doc.release?.commit ?? null };
    if (Object.keys(doc.artifacts ?? {}).join() !== "noarch") {
      rows.push({ ...row, verdict: "native" });
      continue;
    }
    const ids = await fetchRepositoryIds(row.repo, { fetchImpl });
    const source = ids.status === "found"
      ? await sourceManifests({ repositoryId: ids.id, commit: row.commit, pluginId: doc.id, fetchImpl })
      : { texts: [], reason: `the repository: ${ids.reason}` };
    const { systems, why } = await systemsFromSource({ texts: source.texts, pluginId: doc.id });
    if (why) rows.push({ ...row, verdict: "unread", why: source.reason ?? why });
    else rows.push({ ...row, verdict: systems ? "limit" : "none", ...(systems ? { systems } : {}) });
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

async function main(argv) {
  const unknown = argv.filter((a) => a !== "--gh" && a !== "--json");
  if (unknown.length) throw new Error(`unknown argument: ${unknown[0]}`);
  if (!findProbe()) throw new Error("the manifest probe is not built (bot/manifest-probe/README.md), so no source could be read");
  const rows = await survey(argv.includes("--gh") ? { fetchImpl: ghFetch } : {});
  if (argv.includes("--json")) {
    console.log(JSON.stringify(rows, null, 2));
    return;
  }
  const of = (verdict) => rows.filter((r) => r.verdict === verdict);
  console.log(`${rows.length} listed plugin(s): ${of("limit").length} would name systems, ${of("none").length} set no limit, ` +
    `${of("native").length} are built per system, ${of("unread").length} could not be read. Nothing was written.`);
  for (const r of of("limit")) console.log(`  limit   plugins/${r.id}/versions/${r.version}.json  systems: ${r.systems.join(", ")}`);
  for (const r of of("unread")) console.log(`  unread  plugins/${r.id}/versions/${r.version}.json  ${r.why}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(`source-systems: ${e.message}`);
    process.exit(2);
  });
}
