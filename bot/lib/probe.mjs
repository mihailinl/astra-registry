// Talking to the Rust half.
//
// `bot/manifest-probe` links `astra-plugin-manifest` — the crate the DAEMON
// parses `plugin.toml` with — and answers one JSON object per bundle. This
// module finds it, feeds it, and refuses to guess when it is not there.
//
// **A missing probe is a failed run, not a skipped check.** The alternative is
// a bot that quietly stops validating manifests on a runner where the build
// step failed, and reports success. `E_PROBE_UNAVAILABLE` is an error level for
// that reason, and its remedy says plainly that it is the registry's bug rather
// than the author's.
//
// Nothing is written to disk on the way: `plugin.toml` and `MANIFEST.json` are
// lifted out of the archive in memory and handed over on stdin. A hostile
// bundle never reaches a filesystem here.

import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { SYSTEM_KEYS, limitingSystems } from "../../tools/lib/platform.mjs";
import { startsWith } from "./bundle.mjs";

const BOT_DIR = path.resolve(fileURLToPath(new URL("..", import.meta.url)));

/** Where the compiled probe might be, best first. */
export function probeCandidates(botDir = BOT_DIR) {
  const explicit = process.env.ASTRA_MANIFEST_PROBE;
  const exe = process.platform === "win32" ? ".exe" : "";
  return [
    explicit,
    path.join(botDir, "manifest-probe", "target", "release", `astra-manifest-probe${exe}`),
    path.join(botDir, "manifest-probe", "target", "debug", `astra-manifest-probe${exe}`),
  ].filter(Boolean);
}

export function findProbe(botDir = BOT_DIR) {
  for (const c of probeCandidates(botDir)) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

/**
 * @param {{pluginToml: string, manifestJson?: string|null, hostAstraVersion?: string|null,
 *          botDir?: string}} opts
 * @returns {Promise<{findings: {level: string, code: string, message: string}[], manifest: object|null}>}
 */
export async function runProbe(opts) {
  const botDir = opts.botDir ?? BOT_DIR;
  const bin = findProbe(botDir);
  if (!bin) {
    return {
      findings: [{
        level: "error",
        code: "E_PROBE_UNAVAILABLE",
        message:
          "the manifest probe is not built, so plugin.toml was parsed by nothing. Build it with " +
          "`bot/manifest-probe/link-deps.sh && cargo build --release --manifest-path " +
          "bot/manifest-probe/Cargo.toml`. Looked in: " +
          probeCandidates(botDir).join(", "),
      }],
      manifest: null,
    };
  }

  const request = JSON.stringify({
    plugin_toml: opts.pluginToml,
    manifest_json: opts.manifestJson ?? null,
    host_astra_version: opts.hostAstraVersion ?? null,
  });

  const { stdout, error } = await new Promise((resolve) => {
    const child = execFile(bin, [], { maxBuffer: 8 * 1024 * 1024, timeout: 30_000 },
      (error, stdout, stderr) => resolve({ error, stdout, stderr }));
    child.stdin.end(request);
  });

  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return {
      findings: [{
        level: "error",
        code: "E_PROBE_UNAVAILABLE",
        message: `the manifest probe produced no readable answer${error ? ` (${error.message})` : ""}`,
      }],
      manifest: null,
    };
  }

  // A probe built before `[tools.danger]` was read answers facts with no
  // `low_tools`. Taking that as "declares none" would write `low_tools: []`,
  // which says "probed, nothing Low" (Astra honours a declared Low tool only
  // when the signed index lists it), about a manifest nothing read for it.
  // So an outdated probe fails closed, like a missing one.
  if (parsed.manifest && !Array.isArray(parsed.manifest.low_tools)) {
    return {
      findings: [{
        level: "error",
        code: "E_PROBE_UNAVAILABLE",
        message: "the manifest probe answered without `low_tools`, so it predates the `[tools.danger]` read; " +
          "rebuild it from this checkout",
      }],
      manifest: null,
    };
  }

  return { findings: parsed.findings ?? [], manifest: parsed.manifest ?? null };
}

/**
 * The systems an author's source limits a plugin to: `[platform] os` of the
 * first text whose `[plugin] id` is the plugin's, read by the same probe the
 * bundle is judged with.
 *
 * It answers and never refuses. The release was judged on its own bytes; a
 * source nobody can read only means that no limit is known.
 *
 * @param {{texts: string[], pluginId: string, probe?: typeof runProbe}} opts
 * @returns {Promise<{systems: string[]|null, program?: string|null, why: string|null}>}
 *   `systems` is `limitingSystems`' answer; `program` is `startsWith`'s, absent
 *   when no text was the plugin's; `why` says what kept the author's list from
 *   being understood, and is null when it was, limit or none
 */
export async function systemsFromSource({ texts, pluginId, probe = runProbe }) {
  for (const pluginToml of texts) {
    const { manifest } = await probe({ pluginToml });
    if (manifest?.id !== pluginId) continue;
    const known = (manifest.platform_os ?? []).every((s) => Object.hasOwn(SYSTEM_KEYS, s));
    return {
      systems: limitingSystems(manifest.platform_os),
      program: startsWith(manifest.entry_command),
      why: known ? null : "its `[platform] os` names a system Astra does not run on",
    };
  }
  return { systems: null, why: `no source plugin.toml reads as ${pluginId}'s` };
}
