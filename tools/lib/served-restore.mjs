// A version `signed` ever listed keeps its bytes for ever (owner, 2026-12-17;
// contract TRUST-51). The one function that holds a candidate catalogue to it,
// called by the signer's gate (`tools/signer/plan.mjs`) and by TRUST-4's
// regeneration (`tools/regenerate-signed.mjs`), so that a catalogue the signer
// restored regenerates byte for byte and a carrier refuses nothing the signer
// was right to publish.
//
// Pure: it reads no git and no disk. Each caller reads `signed`'s head
// catalogue and its history (`tools/lib/signed-versions.mjs`) its own way, out
// of git objects, and hands them in.
//
// WHY. Since that date `main` may replace the record of a version no signed
// catalogue has listed yet: a re-cut of a release accepted while the signer was
// behind. The publish job reads the signed history before every attempt, but a
// signer run already in flight cannot be seen from there: the run reads `main`
// with bytes A, the publish job replaces them with B, the run signs A, and the
// next serial would list the same version as B. Clients would be served two
// sets of bytes under one (id, version).
//
// WHAT IT DOES.
//   * Where `signed`'s head lists the version, main's entry is KEPT — its later
//     yanks, owner_id, publisher, card and other releases included — and only
//     that version's release record is the head's. When the version is also
//     the entry's newest, the members build-index derives from the newest
//     release (`NEWEST_RELEASE_MEMBERS`) are derived again, by build-index's
//     own `flatDownloads`, from the head's record: so a version that became
//     the newest because main yanked a later one after the head publishes
//     instead of carrying, and the yank is not delayed. A note and a page
//     (`RESTORED …`) say so; nothing else of the run stops.
//   * Where only an OLDER signed catalogue listed it (the head dropped it and
//     main brought it back with other bytes), there is no record to put back:
//     a failure, so the catalogue is carried. Near-impossible, and worth a stop.
//   * Where the history could not be read, the head's catalogue is the whole
//     floor, and a note says so.

import { flatDownloads } from "../build-index.mjs";
import { assetFilesFor } from "./catalogue-assets.mjs";


/**
 * The members of a catalogue entry `tools/build-index.mjs` derives from the
 * listing's newest release (its `latest`), and nothing else of the entry.
 */
export const NEWEST_RELEASE_MEMBERS = Object.freeze(["version", "download_url", "platform_downloads", "capabilities", "updated_at", "staging"]);

/**
 * One release's digests as one comparable string: `artifactDigests`' sorted
 * `<platform>:<sha256>` list. Here and not in signed-versions.mjs, which runs
 * git: TRUST-4's regeneration loads this module from the pinned generator and
 * refuses a subprocess anywhere in its closure but build-index.
 */
export const digestKey = (digests) => JSON.stringify([...(digests ?? [])].sort());

/**
 * A version record's or a release record's digests, `<platform>:<sha256>`,
 * sorted. The spelling `bot/lib/policy/release.mjs`'s `artifactDigests` uses,
 * written again here because that module's closure reaches a dynamic import
 * the regeneration refuses; bot/tests/signed-versions.test.mjs holds the two
 * equal.
 */
export function artifactDigests(doc) {
  const artifacts = doc?.artifacts ?? {};
  return Object.keys(artifacts).sort().map((k) => `${k}:${artifacts[k]?.sha256 ?? ""}`);
}

const pluginsOf = (doc) => (doc?.signed ?? doc)?.plugins ?? [];

/**
 * @param {{candidate: object, headDoc: object|null, history: {ok: boolean, versions?: Map<string, Set<string>>, why?: string}}} o
 *   `candidate` the generated catalogue (an envelope or a bare `signed`);
 *   `headDoc` `signed`'s head catalogue, null when there is none;
 *   `history` `readSignedHistory`'s answer for that head, or `{ok: false, why}`.
 * @returns {{failures: string[], notes: string[], alerts: string[], candidate: object, restored: string[]}}
 *   `candidate` is the input unless a record was put back, then a copy;
 *   `restored` is `<id>@<version>` per record put back.
 */
export function restoreServedBytes({ candidate, headDoc, history }) {
  const failures = [];
  const notes = [];
  const alerts = [];
  const restored = [];
  if (!headDoc || !candidate) return { failures, notes, alerts, candidate, restored };
  const headEntry = new Map(pluginsOf(headDoc).filter((p) => typeof p?.id === "string").map((p) => [p.id, p]));
  const headRelease = (id, version) =>
    (Array.isArray(headEntry.get(id)?.releases) ? headEntry.get(id).releases : []).find((r) => r?.version === version) ?? null;
  if (!history?.ok) {
    notes.push(`the signed history could not be read (${history?.why ?? "not given"}); a version's bytes are held to \`signed\`'s head only`);
  }
  const signedBytes = (id, version) => {
    if (history?.ok) return history.versions.get(`${id}@${version}`) ?? null;
    const r = headRelease(id, version);
    return r ? new Set([digestKey(artifactDigests(r))]) : null;
  };

  let out = candidate;
  const plugins = pluginsOf(candidate);
  for (let i = 0; i < plugins.length; i++) {
    const p = plugins[i];
    for (const r of Array.isArray(p?.releases) ? p.releases : []) {
      const was = signedBytes(p.id, r?.version);
      const now = digestKey(artifactDigests(r));
      if (!was || was.has(now)) continue;
      const back = headRelease(p.id, r.version);
      if (!back) {
        failures.push(
          `${p.id} ${r.version} was signed with other bytes than main now lists (${now}), in a catalogue older ` +
          "than `signed`'s head, which does not list it. A signed version never changes its bytes: the served " +
          "catalogue is carried until main's version file is put back.",
        );
        continue;
      }
      if (out === candidate) out = structuredClone(candidate);
      const entry = pluginsOf(out)[i];
      entry.releases = entry.releases.map((x) => (x?.version === r.version ? structuredClone(back) : x));
      const newest = p.version === r.version;
      if (newest) {
        // As build-index derives them from `latest`, from the head's record.
        const { download_url, platform_downloads } = flatDownloads(back);
        const derived = {
          version: back.version,
          capabilities: back.capabilities ?? [],
          updated_at: back.published_at,
          ...(back.staging === true ? { staging: true } : {}),
          download_url,
          platform_downloads,
        };
        for (const k of NEWEST_RELEASE_MEMBERS) {
          if (Object.hasOwn(derived, k)) entry[k] = structuredClone(derived[k]);
          else delete entry[k];
        }
      }
      restored.push(`${p.id}@${r.version}`);
      const what =
        `${p.id} ${r.version}: main lists bytes ${now}, and \`signed\`'s head signed ${digestKey(artifactDigests(back))}. ` +
        `The signed release record${newest ? ", and the download members derived from it," : ""} are served in its place; ` +
        "a signed version never changes its bytes. Put main's version file back to the signed bytes, or leave it: " +
        "the bot refuses every later re-cut of this version.";
      notes.push(what);
      alerts.push(`RESTORED ${what}`);
    }
  }
  return { failures, notes, alerts, candidate: out, restored };
}

/**
 * The asset files a restored candidate names, exactly (BOT-109; TRUST-49): a
 * restored release record may name a `notes_file` main no longer has, whose
 * bytes are the head's, which served them. `known` is the generator's map
 * (`registry/v1/assets/<name>` → bytes); `fromHead(rel)` reads a path at
 * `signed`'s head, or null.
 *
 * @returns {{assets: Map<string, Buffer>, problems: string[]}}
 */
export function restoredAssets({ candidate, known, fromHead }) {
  const made = assetFilesFor(candidate, (a) => known.get(a.rel) ?? fromHead(a.rel));
  return {
    assets: new Map(Object.entries(made.files)),
    problems: made.problems.map((p) => `a restored record names an asset that cannot be served (BOT-109): ${p}`),
  };
}
