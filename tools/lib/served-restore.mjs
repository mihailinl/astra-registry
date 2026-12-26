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
// WHAT IT DOES. A version's record is held whole, but for its `review` mark
// (`mayServeInPlace`, tools/lib/signed-shape.mjs, root code, which also lets a
// noarch file be offered on FEWER systems than before): since registry
// #552's review, a re-cut that kept the digests and changed the permissions,
// the tools or a URL is a changed version too.
//   * Where `signed`'s head lists the version, main's entry is KEPT — its later
//     yanks, owner_id, publisher, card and other releases included — and only
//     that version's release record is the head's. When the version is also
//     the entry's newest, the members build-index derives from the newest
//     release (`NEWEST_RELEASE_MEMBERS`) are derived again, by build-index's
//     own derivation (`newestReleaseMembers`), from the head's record: so a version that became
//     the newest because main yanked a later one after the head publishes
//     instead of carrying, and the yank is not delayed. A note and a page
//     (`RESTORED …`) say so; nothing else of the run stops.
//   * Where only an OLDER signed catalogue listed it (the head dropped it and
//     main brought it back with other bytes), there is no record to put back:
//     a failure, so the catalogue is carried. Near-impossible, and worth a stop.
//   * Where the history could not be read, the head's catalogue is the whole
//     floor, and a note says so.
//   * Where the head does not verify, the caller hands no head: nothing is put
//     back, and the history alone fails any version it lists with another
//     record (anyone can fast-forward `signed`; tools/signer/plan.mjs).

import { assetFilesFor } from "./catalogue-assets.mjs";
import { NEWEST_RELEASE_MEMBERS, mayServeInPlace, newestReleaseMembers, servedRecordKey, widerRecords } from "./signed-shape.mjs";

// The members derived from the newest release, and the one TRUST-51 predicate,
// live in root code (tools/lib/signed-shape.mjs): root asks the same question
// of what this restore hands it, so the two can never answer differently.
export { NEWEST_RELEASE_MEMBERS, servedRecordKey };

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

/**
 * A signed release's digests in its version record's terms, which is what a
 * submission and `main` are compared in. A `noarch` bundle whose record names
 * its `systems` stands in the catalogue under those systems' keys
 * (tools/lib/platform.mjs `offeredArtifacts`), and its file name still says
 * what it is: `<id>-<version>-noarch.astraplugin`, which tools/validate.mjs
 * holds every record to. Read by key instead, the same bytes would be
 * `windows-x64:<sha>` here and `noarch:<sha>` on `main`, and a release
 * submitted again would be refused as other bytes under a published version.
 */
export function signedDigests(release) {
  const artifacts = release?.artifacts ?? {};
  const rows = Object.keys(artifacts).map((k) =>
    `${String(artifacts[k]?.filename ?? "").endsWith("-noarch.astraplugin") ? "noarch" : k}:${artifacts[k]?.sha256 ?? ""}`);
  return [...new Set(rows)].sort();
}

const pluginsOf = (doc) => (doc?.signed ?? doc)?.plugins ?? [];

/**
 * @param {{candidate: object, headDoc: object|null, history: {ok: boolean, records?: Map<string, Set<string>>, why?: string}}} o
 *   `candidate` the generated catalogue (an envelope or a bare `signed`);
 *   `headDoc` `signed`'s head catalogue when it verifies, null when there is
 *   none or it does not (nothing is then restored, and the history alone
 *   judges); `history` `readSignedHistory`'s answer for that head, or
 *   `{ok: false, why}`.
 * @returns {{failures: string[], notes: string[], alerts: string[], candidate: object, restored: string[]}}
 *   `candidate` is the input unless a record was put back, then a copy;
 *   `restored` is `<id>@<version>` per record put back.
 *
 * The rule is `mayServeInPlace` (tools/lib/signed-shape.mjs): the whole
 * release record but its `review` mark, or the same record with its one noarch
 * file offered on fewer systems. Where the head lists the version, the
 * head's record is the one asked first, as root asks it; only a version the
 * head does not list is held to the history.
 */
export function restoreServedBytes({ candidate, headDoc, history }) {
  const failures = [];
  const notes = [];
  const alerts = [];
  const restored = [];
  if (!candidate || (!headDoc && !history?.ok)) return { failures, notes, alerts, candidate, restored };
  const headEntry = new Map(pluginsOf(headDoc).filter((p) => typeof p?.id === "string").map((p) => [p.id, p]));
  const headRelease = (id, version) =>
    (Array.isArray(headEntry.get(id)?.releases) ? headEntry.get(id).releases : []).find((r) => r?.version === version) ?? null;
  if (!history?.ok) {
    notes.push(`the signed history could not be read (${history?.why ?? "not given"}); a version's record is held to \`signed\`'s head only`);
  }
  let out = candidate;
  const plugins = pluginsOf(candidate);
  for (let i = 0; i < plugins.length; i++) {
    const p = plugins[i];
    for (const r of Array.isArray(p?.releases) ? p.releases : []) {
      const back = headRelease(p.id, r?.version);
      if (!back) {
        const was = history?.ok ? history.records?.get(`${p.id}@${r?.version}`) ?? null : null;
        // A narrowing of any record it was signed with is that record (`widerRecords`). The history keeps no
        // `review` mark, so here, unlike against the head, one that moved meanwhile cannot be told.
        if (was && ![r, ...widerRecords(r)].some((x) => was.has(servedRecordKey(x)))) {
          failures.push(
            `${p.id} ${r.version} was signed with another release record than main now lists (${digestKey(artifactDigests(r))}), ` +
            `${headDoc ? "in a catalogue older than `signed`'s head, which does not list it" : "and `signed`'s head does not verify, so nothing is put back"}. ` +
            "A signed version never changes its record: the served catalogue is carried until main's version file is put back.",
          );
        }
        continue;
      }
      if (mayServeInPlace(r, back)) continue;
      if (out === candidate) out = structuredClone(candidate);
      const entry = pluginsOf(out)[i];
      entry.releases = entry.releases.map((x) => (x?.version === r.version ? structuredClone(back) : x));
      const newest = p.version === r.version;
      if (newest) {
        // As build-index derives them from `latest`, from the head's record.
        const derived = newestReleaseMembers(back);
        for (const k of NEWEST_RELEASE_MEMBERS) {
          if (Object.hasOwn(derived, k)) entry[k] = structuredClone(derived[k]);
          else delete entry[k];
        }
      }
      restored.push(`${p.id}@${r.version}`);
      const now = digestKey(artifactDigests(r));
      const then = digestKey(artifactDigests(back));
      const what =
        `${p.id} ${r.version}: main lists ${now === then ? "the same bytes with another release record" : `bytes ${now}`}, ` +
        `and \`signed\`'s head signed ${then}. ` +
        `The signed release record${newest ? ", and the download members derived from it," : ""} are served in its place; ` +
        "a signed version never changes. Put main's version file back to the signed record, or leave it: " +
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
