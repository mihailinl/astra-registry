// D2's commit trailers and receipt, spelt once for the signer that writes them
// and the check that reads them (contract 6.48.0: a trust-root file).
//
// The signer writes four trailers into every `signed` commit and uploads a
// zero-byte receipt named after it; `tools/served-set/provenance.mjs` is where
// SERVE-90 decides whether a `signed` commit was made by a signer run, from
// the same two spellings. They lived there until the narrowing plan's step 3
// moved them here, because `tools/signer/run.mjs` (the key-holding job's one
// script) imported them, and provenance.mjs imports the catalogue planner
// through `main-vs-signed.mjs`, which pulled the whole build into the job that
// holds the key. A second spelling in either place is a second answer waiting
// to disagree with the first, and the half that goes wrong silently is the
// signer's: a receipt uploaded under a name the check does not look for makes
// SERVE-90 red on every commit for ever, which reads as noise and gets
// switched off.
//
// A leaf: it imports nothing, so rooting it roots nothing else.

/**
 * D2's receipt, by name.
 *
 * One function so the signer, the check and anybody reading a run's artifact
 * list spell it one way. A check looking for `signed-commit-<sha>` while the
 * signer uploaded `signed_commit_<sha>` is a check that fails every run, is
 * read as noise, and is switched off.
 */
export const receiptName = (sha) => `signed-commit-${sha}`;

/**
 * The trailers of one commit message.
 *
 * The LAST occurrence of each key wins, because trailers live at the end and a
 * commit subject is free text that can contain a colon. Neither reader trusts
 * a trailer as proof: SERVE-90 only follows it to the run, and the signer
 * reads `Index-Source-Commit` off its own branch's head, which only a signer
 * run writes.
 */
export function trailersOf(body) {
  const out = {};
  for (const line of String(body).split("\n")) {
    const m = /^([A-Za-z][A-Za-z0-9-]*):[ \t]*(\S.*)$/.exec(line.trim());
    if (m) out[m[1]] = m[2].trim();
  }
  return out;
}
