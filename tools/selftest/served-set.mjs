// The served-set canaries: SERVE-85, SERVE-39's Pages half, D5's latch,
// SERVE-90's provenance fallback (registry plan RC-R1-4, RC-R1-5) and
// ROLL-45's trust.json runway (RC-R1-6's one live row).
//
// Every rule in `tools/served-set/` decides whether a person is woken, and
// none of them will ever run anywhere but a scheduled job on GitHub against a
// branch and a CDN. So each is exercised here against a fixture tree, a
// fixture `signed` head and a fixture deployment, and each is watched failing
// by removing the guard it names. The canaries RC-R1-4 and RC-R1-5 ask for are
// below by the names they are asked for by — a hand-pushed commit copying a
// real run's trailers, a Pages copy held back 31 minutes, a signed list before
// the flag, an unsigned list after a flag that was deleted, and a queued run
// that must raise nothing.
//
// One of these tests is not in either task's list and is the reason this
// module found a hole rather than only covering one: *the 30 minutes run from
// the commit under `tools/revocations/`, not from main's head*. SERVE-85's own
// words are "more than 30 minutes after that `main` commit", and read as main's
// HEAD commit that window is reset by every unrelated commit on a busy
// afternoon — so the dropped advisory the requirement exists for stays inside
// the window for ever.

import fs from "node:fs";
import path from "node:path";
import { createHash, generateKeyPairSync } from "node:crypto";
import { execFileSync } from "node:child_process";
import { fixtureEnv } from "../lib/git-env.mjs";

import { INDEX_SCHEMA, REVOCATIONS_SCHEMA, TRUST_SCHEMA, signEnvelope } from "../../bot/lib/sign.mjs";
import { signIndex } from "../../bot/sign-index.mjs";
import { stableStringify } from "../lib/canonical.mjs";
import { loadTestRoot } from "../testkeys/regenerate.mjs";
import { signRevocations } from "../sign-revocations.mjs";
import { armingState } from "../signer/pages.mjs";
import { SIGNED_FILES, serialsAt } from "../signer/plan.mjs";
import { SERIAL_PATHSPEC } from "../lib/revocations.mjs";
import { GRACE_MINUTES, emit, finding, minutesSince, verdict } from "../served-set/report.mjs";
import { gather, serve85, sourceOf } from "../served-set/main-vs-signed.mjs";
import { serve39 } from "../served-set/served-vs-signed.mjs";
import {
  CATALOGUE_HOSTS, HOST, HOST_BASE, RU_HOST, SERVED_JSON_PATH, WITNESS_FORWARD_SKEW_MS, WITNESS_GRACE_MINUTES,
  WITNESS_REREAD_MS, fetchWitness, isArmedGateRefusal,
} from "../served-set/catalogue-host.mjs";
import {
  AGE_OVER_MAX_AGE_IS_FATAL, EXTRA_PATHS, EXTRA_PATHS_FLOOR, HOST_MAY_BE_AHEAD, STATS_PATH, armedWitnessVerdict,
  artifactNameFrom, extraPathVerdict, fetchHost, fetchHosts, hostAgeVerdict, hostAgeVerdicts, otherSignersList, probeExtraPaths,
  probePaths, serve39Host, serve39Hosts,
} from "../served-set/host-vs-signed.mjs";
// PROVENANCE_WINDOW_DAYS is deliberately NOT imported. Both fixtures that used
// to compute an age from it could not see it move (2026-09-22: 7 → 1, nothing
// red anywhere in the suite), and they now write the window's two edges as
// literal hours either side of seven days. Importing it again is how this
// module stopped being able to test it.
import { parseRunUrl, provenance, receiptName, signedCommits, trailersOf } from "../served-set/provenance.mjs";
import { SILENT_JOB_CODE, UNRENDERABLE_CODE, composeVerdict, jobsFromEnv } from "../served-set/compose.mjs";
import { compose as composeCoverage } from "../coverage-verdict.mjs";
import { VERDICT_SCHEMA, verdictProblems } from "../../bot/lib/alert-verdict.mjs";
import { RUNWAY_DAYS, runwayVerdict } from "../served-set/runway.mjs";
import { JOBS } from "../served-set/check.mjs";
import { REPO_ROOT } from "../lib/sources.mjs";
import { test, assert, assertEqual, tmp } from "./harness.mjs";

const KEY_A = "TEST-ONLY-DO-NOT-TRUST-index-2026a";
const testKey = loadTestRoot(KEY_A);
const signerFor = () => ({ key_id: KEY_A, privateKey: testKey.privateKey, public_key: testKey.publicKeyB64 });

const trustDelegating = () => ({
  signatures: [],
  signed: {
    schema: TRUST_SCHEMA,
    serial: 1,
    issued_at: "2026-09-01T00:00:00Z",
    expires_at: "2027-09-01T00:00:00Z",
    index_keys: [{ key_id: KEY_A, public_key: testKey.publicKeyB64 }],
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

/** A throwaway registry tree with real git history: D3 counts commits, D5 reads them. */
function makeTree(name) {
  const dir = path.join(tmp, `served-set-${name}`);
  fs.mkdirSync(dir, { recursive: true });
  const git = (...a) =>
    execFileSync("git", ["-C", dir, ...a], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(dir) }).trimEnd();
  git("init", "-q", "-b", "main");
  git("config", "user.email", "served-set-fixture@example.invalid");
  git("config", "user.name", "served-set fixture");
  git("config", "commit.gpgsign", "false");
  const write = (rel, value) => {
    const file = path.join(dir, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, typeof value === "string" ? value : stableStringify(value));
  };
  // `at` is not decoration: D3 counts commits and SERVE-85's window is
  // measured from one of them, so a fixture whose commits are all "now" can
  // only ever test the inside of the window.
  const commit = (message, { at } = {}) => {
    git("add", "-A");
    execFileSync("git", ["-C", dir, "commit", "-qm", message], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      env: at ? { ...fixtureEnv(dir), GIT_AUTHOR_DATE: at, GIT_COMMITTER_DATE: at } : fixtureEnv(dir),
    });
    return git("rev-parse", "HEAD");
  };
  return { dir, git, write, commit, head: () => git("rev-parse", "HEAD") };
}

/** A `signed` head, in the shape `fetchSignedHead` returns. */
function headFrom({ revocations, trust = trustDelegating(), index = { signed: { schema: "x" } }, root = { schema: "astra.registry.root/1" }, sha = "a".repeat(40) }) {
  const bytes = {};
  const documents = {};
  for (const [name, doc] of Object.entries({ index, revocations, trust, root })) {
    bytes[name] = stableStringify(doc);
    documents[name] = JSON.parse(bytes[name]);
  }
  return { present: true, reason: null, sha, bytes, documents, parseErrors: [] };
}

/**
 * A deployment that serves exactly what `signed`'s head holds, plus a
 * passing `stats/v1/stats.json` (point 3: fetched, never compared) so every
 * test that does not care about it — nearly all of them — stays green
 * without naming it.
 */
const servedFrom = (head, overrides = {}) => {
  const served = {};
  for (const name of Object.keys(SIGNED_FILES)) {
    served[name] = { ok: true, url: `https://example.invalid/${name}`, status: 200, body: head.bytes[name], error: null };
  }
  served.stats = { ok: true, url: "https://example.invalid/stats", status: 200, body: "{}", error: null };
  return { ...served, ...overrides };
};

const minutesAgo = (from, n) => new Date(Date.parse(from) + n * 60000).toISOString();
const codesOf = (v) => v.findings.map((f) => f.code).join(",");

const HEAD_CLOCK = "2026-09-19T12:00:00Z";
const REPO = "mihailinl/astra-registry";

const signerRun = (overrides = {}) => ({
  ok: true,
  path: ".github/workflows/sign.yml",
  head_branch: "main",
  event: "schedule",
  head_sha: "b".repeat(40),
  artifacts: [],
  ...overrides,
});

export async function run() {
  // ── the grammar the alarm channel will carry ───────────────────────────────
  console.log("\nthe served-set report, and what the channel will carry");

  await test("a code the alarm channel would refuse is refused here, not in the alert job", () => {
    // The failure this stands for: a lower-case or over-long code reaches
    // `bot/lib/alert-verdict.mjs`, which refuses the WHOLE verdict, so
    // `bot/alert.mjs` exits non-zero and the alarm about a real drift is never
    // sent. The run goes red where nobody is looking and the heartbeat never
    // posts, because the alarm step failed before it. Caught here it is a red
    // CI run with its author standing in front of it.
    let threw = null;
    try {
      finding("serve_85_drift", "a code the channel will not carry");
    } catch (e) {
      threw = e.message;
    }
    assert(threw !== null && threw.includes("alarm channel"), `a refused code was accepted: ${threw}`);
    assertEqual(finding("SERVE_85_DRIFT", "x").code, "SERVE_85_DRIFT", "a real code was refused");
  });

  await test("emit writes the three outputs the alert job reads, and nothing else", () => {
    const out = path.join(tmp, "served-set-outputs");
    fs.writeFileSync(out, "");
    const v = verdict({
      findings: [finding("SERVE_85_SERIAL_DRIFT", "x"), finding("SERVE_85_SERIAL_DRIFT", "again")],
      hexes: ["c".repeat(40)],
    });
    emit(v, { out, log: { log() {}, error() {} } });
    const written = fs.readFileSync(out, "utf8");
    assertEqual(written, `status=red\ncodes=SERVE_85_SERIAL_DRIFT\nhexes=${"c".repeat(40)}\n`,
      "the alert job reads these three by name; a fourth line or a duplicated code is a verdict it cannot build");
  });

  await test("a hex that is not a commit sha never reaches a verdict", () => {
    // The channel takes 16, 40 and 64 hex characters, so a 12-character one is
    // refused there — in the alert job, after the drift was found.
    let threw = null;
    try {
      verdict({ hexes: ["abc123"] });
    } catch (e) {
      threw = e.message;
    }
    assert(threw !== null, "a short hex was accepted into a verdict");
  });

  // ── SERVE-85 ───────────────────────────────────────────────────────────────
  console.log("\nSERVE-85: the list on `main` against the list on `signed`");

  await test("an advisory main carries and `signed` never published goes red at 31 minutes, not at 29", () => {
    // RC-R1-4's canary, on a real tree: an advisory commit and no signer run.
    const t = makeTree("advisory-drift");
    t.write("tools/revocations/README.md", "fixtures\n");
    t.commit("a revocations directory", { at: "2026-09-19T09:00:00Z" });
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory nobody signed", { at: "2026-09-19T11:00:00Z" });

    const facts = gather({ root: t.dir });
    assertEqual(facts.generated.serial, 3, "D3's formula: two commits under tools/revocations, plus one");
    assertEqual(facts.generated.revocations.length, 1, "the advisory is in the generated list");

    // `signed` is still on the commit before the advisory.
    const head = headFrom({
      revocations: { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [] } },
    });

    const early = serve85({ ...facts, head, now: minutesAgo(facts.listClock, 29) });
    assertEqual(early.status, "green", `the signer has ${GRACE_MINUTES} minutes: ${codesOf(early)}`);

    const late = serve85({ ...facts, head, now: minutesAgo(facts.listClock, 31) });
    assertEqual(codesOf(late), "SERVE_85_SERIAL_DRIFT", "an unpublished advisory went unreported");
    assert(late.findings[0].message.includes("SERVE-44"),
      "the message has to name the failure it stands for: a pending run replaced, and the advisory dropped");
  });

  await test("the 30 minutes run from the commit under tools/revocations/, not from main's head", () => {
    // Not in RC-R1-4's list, and the reason this module exists in this shape.
    //
    // SERVE-85 says "more than 30 minutes after that `main` commit". Read as
    // main's HEAD commit, the window is reset by every unrelated commit — a
    // publication, a listing edit, a README fix — so on a `main` that takes a
    // commit every twenty minutes the dropped advisory is inside the window
    // continuously and this check never fires. Measured from the oldest commit
    // under `tools/revocations/` that `signed` does not carry, an unrelated
    // commit moves nothing — and neither does a later advisory, which is the
    // test after the next.
    //
    // **Three commits and three clocks, because two could not tell the
    // pathspec apart.** This fixture used to hold exactly two — the advisory
    // under `tools/revocations/` and the publication under `plugins/` — and
    // measured 2026-09-22 that was not enough to aim it: LIST_PATHSPEC widened
    // from "tools/revocations" to "tools" still selected the advisory commit,
    // because no other commit in the tree was under `tools/` at all, and this
    // check stayed green at the full suite. A check that cannot tell the
    // pathspec in its own name from a strictly wider one is a check about
    // `git log -1` and not about SERVE-85's clock.
    //
    // The middle commit closes that: it touches `tools/` OUTSIDE
    // `tools/revocations/` and is two minutes old, so the three candidate
    // clocks below are 180, 2 and 1 minutes old, and ONLY the narrow pathspec
    // leaves the difference outside the 30-minute grace. Widen the pathspec and
    // the fixture guard fires first, by name; read main's head instead and the
    // verdict assertion fires.
    const t = makeTree("busy-main");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory, three hours ago", { at: "2026-09-19T09:00:00Z" });
    t.write("tools/README-fixture.md", "a commit under tools/ that is not an advisory\n");
    t.commit("a tools/ change two minutes ago", { at: "2026-09-19T11:58:00Z" });
    t.write("plugins/dice-roller/plugin.json", { schema: "astra.registry.plugin/1", id: "dice-roller" });
    t.commit("a publication, one minute ago", { at: "2026-09-19T11:59:00Z" });

    const facts = gather({ root: t.dir });
    // The fixture guard, stated separately from the verdict so a widened
    // pathspec is reported as what it is rather than as a missing finding.
    const listAge = minutesSince(facts.listClock, "2026-09-19T12:00:00Z");
    assert(listAge !== null && listAge > 170 && listAge < 190,
      `the list's own clock is ${facts.listClock}, ${listAge} minute(s) old. It has to be the advisory commit's, ` +
      `three hours back. A pathspec wider than tools/revocations reaches the tools/ commit two minutes old, and ` +
      `main's head is the publication one minute old; either excuses a withdrawal that was dropped three hours ago`);

    const head = headFrom({
      revocations: { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: 1, revocations: [] } },
    });
    const v = serve85({ ...facts, head, now: "2026-09-19T12:00:00Z" });
    assertEqual(codesOf(v), "SERVE_85_SERIAL_DRIFT",
      "a publication one minute old excused a withdrawal three hours old; SERVE-85's own clock does that");
  });

  await test("an advisory merged from a long-lived branch is dated at the merge", () => {
    // Gap 68. The serial moves when an advisory becomes REACHABLE from main,
    // and for a pull request merged with a merge commit that is the merge.
    // `git log -1 -- <pathspec>` does not answer that: it simplifies history
    // through the merge, which is TREESAME to its branch parent for the path,
    // and dates the branch commit. Measured 2026-09-22 on this fixture before
    // the repair: the advisory committed at 09:00, merged at 12:00, listClock
    // 09:00, and SERVE_85_SERIAL_DRIFT one minute after the merge — "181
    // minutes after the commit" — for a signer that had had one minute. Every
    // advisory PR open longer than the grace paged the moment it merged.
    //
    // The fixture is the shape GitHub's merge button makes: the branch forks,
    // main moves on without touching tools/revocations/, and the merge is a
    // real two-parent commit three hours after the advisory.
    const t = makeTree("merged-from-branch");
    t.write("tools/revocations/README.md", "fixtures\n");
    t.commit("a revocations directory", { at: "2026-09-19T08:00:00Z" });
    t.git("checkout", "-q", "-b", "advisory");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory, on a branch, at nine", { at: "2026-09-19T09:00:00Z" });
    t.git("checkout", "-q", "main");
    t.write("plugins/dice-roller/plugin.json", { schema: "astra.registry.plugin/1", id: "dice-roller" });
    const before = t.commit("main moves on while the pull request is open", { at: "2026-09-19T09:30:00Z" });
    execFileSync("git", ["-C", t.dir, "merge", "-q", "--no-ff", "-m", "Merge pull request #1 from advisory", "advisory"], {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...fixtureEnv(t.dir), GIT_AUTHOR_DATE: "2026-09-19T12:00:00Z", GIT_COMMITTER_DATE: "2026-09-19T12:00:00Z" },
    });
    const merge = t.head();

    // The fixture guards, before the clock is asked. The merge has to be a
    // merge; the serial has to move AT it and not before it on main; and the
    // plain path-limited log has to date the branch commit — otherwise this
    // fixture cannot tell the two clocks apart and the check below would be
    // green about a difference it could not see.
    assertEqual(t.git("rev-list", "--parents", "-n", "1", merge).split(" ").length, 3,
      "the fixture's merge is not a two-parent commit, so there is no branch to date");
    const serialBefore = serialsAt({ root: t.dir, sha: before }).revocations;
    const serialAt = serialsAt({ root: t.dir, sha: merge }).revocations;
    // By two, not one, from contract 0.35.0: DEC-9's `--full-history` count
    // takes the branch's advisory commit AND the merge, whose tree under the
    // directory differs from its first parent's (ops register entry 117).
    assert(serialAt > serialBefore,
      `the serial is ${serialBefore} on main before the merge and ${serialAt} at it; the fixture has to move it at the merge`);
    assertEqual(t.git("log", "-1", "--format=%cI", merge, "--", SERIAL_PATHSPEC), "2026-09-19T09:00:00Z",
      "a plain path-limited log no longer dates the branch commit here, so this fixture no longer separates the two clocks");

    const facts = gather({ root: t.dir });
    assertEqual(facts.listClock, "2026-09-19T12:00:00Z",
      `SERVE-85's clock dates ${facts.listClock}, and the advisory became reachable from main at the merge, ` +
      `2026-09-19T12:00:00Z: tools/served-set/main-vs-signed.mjs has stopped reading main's first-parent line`);

    const head = headFrom({
      revocations: { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: serialBefore, revocations: [] } },
    });
    const early = serve85({ ...facts, head, now: "2026-09-19T12:01:00Z" });
    assertEqual(early.status, "green",
      `one minute after the merge the signer has had one minute, not ${GRACE_MINUTES}: ${codesOf(early)}`);
    // The control. A repair that stopped the clock firing at all would pass
    // the half above; the grace still has to run out, from the merge.
    const late = serve85({ ...facts, head, now: "2026-09-19T12:31:00Z" });
    assertEqual(codesOf(late), "SERVE_85_SERIAL_DRIFT",
      "31 minutes after the merge a withdrawal the signer never published went unreported");
  });

  await test("a busy main does not reset the clock: the 30 minutes run from the oldest list commit `signed` does not carry", () => {
    // Until 2026-09-22 the serial's clock was the NEWEST commit under
    // tools/revocations/, which is main's head one pathspec down: every
    // advisory restarted the window. Measured on this fixture before the
    // repair, with no signer run at all: two advisories, green at 00:41; a
    // third, green at 01:20 with the first 70 minutes unpublished. One
    // advisory alone was red at 00:41. A signer that died on a `main` taking
    // an advisory at least every half hour would never have been reported,
    // and SERVE-44's dropped advisory is the one most likely to have another
    // behind it.
    const t = makeTree("busy-list");
    t.write("tools/revocations/README.md", "fixtures\n");
    const lastSigned = t.commit("the list `signed` last published", { at: "2026-09-19T00:00:00Z" });
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory("ASTRA-2026-0001"));
    const first = t.commit("an advisory at 00:10", { at: "2026-09-19T00:10:00Z" });
    t.write("tools/revocations/ASTRA-2026-0002.json", advisory("ASTRA-2026-0002", "other-plugin"));
    const second = t.commit("another at 00:30", { at: "2026-09-19T00:30:00Z" });
    const two = gather({ root: t.dir });

    const signedAt = (sha) => headFrom({
      revocations: {
        signatures: [],
        signed: { schema: REVOCATIONS_SCHEMA, serial: serialsAt({ root: t.dir, sha }).revocations, revocations: [] },
      },
    });
    const dead = signedAt(lastSigned);

    // The fixture guard: at 00:41 the NEWEST list commit is 11 minutes old, so
    // this tree separates the two clocks, and a check dating the newest would
    // be green here for a reason other than the signer being on time.
    assertEqual(minutesSince(two.listClock, "2026-09-19T00:41:00Z"), 11,
      `the newest list commit is dated ${two.listClock}; the fixture needs it inside the grace at 00:41`);

    assertEqual(serve85({ ...two, head: dead, now: "2026-09-19T00:39:00Z" }).status, "green",
      "29 minutes after the first advisory the signer is still inside its window");
    const late = serve85({ ...two, head: dead, now: "2026-09-19T00:41:00Z" });
    assertEqual(codesOf(late), "SERVE_85_SERIAL_DRIFT",
      "the first advisory has waited 31 minutes and SERVE-85 dated the wait from the second");
    assert(late.findings[0].message.includes(first.slice(0, 12)),
      `the finding has to name the oldest commit \`signed\` does not carry, ${first.slice(0, 12)}: ${late.findings[0].message}`);

    t.write("tools/revocations/ASTRA-2026-0003.json", advisory("ASTRA-2026-0003", "third-plugin"));
    t.commit("a third at 00:55", { at: "2026-09-19T00:55:00Z" });
    const three = gather({ root: t.dir });
    assertEqual(codesOf(serve85({ ...three, head: dead, now: "2026-09-19T01:20:00Z" })), "SERVE_85_SERIAL_DRIFT",
      "the first advisory has waited 70 minutes and a third one, 25 minutes old, excused it");

    // The other direction, so "oldest" cannot become "oldest ever": what
    // `signed` carries is read from its serial, and once it carries the first
    // advisory the window is the second's.
    const caughtUp = signedAt(first);
    assertEqual(serve85({ ...two, head: caughtUp, now: "2026-09-19T00:59:00Z" }).status, "green",
      "`signed` carries the first advisory and the second has waited 29 minutes, and SERVE-85 still dated the first");
    const behindSecond = serve85({ ...two, head: caughtUp, now: "2026-09-19T01:01:00Z" });
    assertEqual(codesOf(behindSecond), "SERVE_85_SERIAL_DRIFT", "the second advisory has waited 31 minutes, unreported");
    assert(behindSecond.findings[0].message.includes(second.slice(0, 12)),
      `the finding names a commit other than the one \`signed\` does not carry: ${behindSecond.findings[0].message}`);
  });

  await test("the window opens at the commit that moved the serial, a README commit included", () => {
    // SERVE-85 compares SERIALS, and a README commit under tools/revocations/
    // moves the serial (gap 70: every serial this registry has published came
    // from one). So the walk that finds the oldest unsigned commit reads the
    // serial's pathspec, not the advisories' `*.json` that detector A7's list
    // half reads. Walking the advisories alone skips the README commit here
    // and dates the wait from the advisory 20 minutes later.
    const t = makeTree("readme-moves-serial");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const lastSigned = t.commit("the list `signed` last published", { at: "2026-09-19T00:00:00Z" });
    t.write("tools/revocations/README.md", "How to write an advisory.\n");
    const readme = t.commit("docs: how to write an advisory", { at: "2026-09-19T00:10:00Z" });
    t.write("tools/revocations/ASTRA-2026-0002.json", advisory("ASTRA-2026-0002", "other-plugin"));
    t.commit("an advisory", { at: "2026-09-19T00:30:00Z" });
    assertEqual(serialsAt({ root: t.dir, sha: readme }).revocations, serialsAt({ root: t.dir, sha: lastSigned }).revocations + 1,
      "the fixture's README commit has to move the serial, or it cannot tell the two pathspecs apart");
    const facts = gather({ root: t.dir });
    const head = headFrom({
      revocations: {
        signatures: [],
        signed: { schema: REVOCATIONS_SCHEMA, serial: serialsAt({ root: t.dir, sha: lastSigned }).revocations, revocations: [] },
      },
    });
    const v = serve85({ ...facts, head, now: "2026-09-19T00:41:00Z" });
    assertEqual(codesOf(v), "SERVE_85_SERIAL_DRIFT", "the serial moved 31 minutes ago and SERVE-85 dated the wait from a later commit");
    assert(v.findings[0].message.includes(readme.slice(0, 12)),
      `the finding names a commit other than the README commit that moved the serial: ${v.findings[0].message}`);
  });

  await test("a future-dated list commit is overdue, not early", () => {
    // A negative wait is inside any window, so `withinGrace` alone excused an
    // advisory until the date its committer's clock wrote. Measured before the
    // repair: an advisory dated 2026-06-01, green at 2026-01-01 — five months
    // of a withdrawal nobody was told had not been published. Past the grace's
    // own width the wait cannot be read, and an unreadable clock excuses
    // nothing; skew inside it is a runner and a committer disagreeing by
    // minutes, and must not page.
    const t = makeTree("future-list");
    t.write("tools/revocations/README.md", "fixtures\n");
    const lastSigned = t.commit("the list `signed` last published", { at: "2025-12-31T23:00:00Z" });
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory from a committer whose clock is five months fast", { at: "2026-06-01T00:00:00Z" });
    const facts = gather({ root: t.dir });
    const head = headFrom({
      revocations: {
        signatures: [],
        signed: { schema: REVOCATIONS_SCHEMA, serial: serialsAt({ root: t.dir, sha: lastSigned }).revocations, revocations: [] },
      },
    });

    const v = serve85({ ...facts, head, now: "2026-01-01T00:00:00Z" });
    assertEqual(codesOf(v), "SERVE_85_SERIAL_DRIFT", "an advisory dated five months after the run's clock was excused until its date");
    assert(v.findings[0].message.includes("cannot be read"), `the finding has to say the wait is unreadable: ${v.findings[0].message}`);
    assertEqual(serve85({ ...facts, head, now: minutesAgo("2026-06-01T00:00:00Z", -29) }).status, "green",
      "an advisory dated 29 minutes after the run's clock paged; that is skew inside the grace");
    assertEqual(codesOf(serve85({ ...facts, head, now: minutesAgo("2026-06-01T00:00:00Z", -31) })), "SERVE_85_SERIAL_DRIFT",
      "an advisory dated 31 minutes after the run's clock was excused");
  });

  await test("a serial difference no first-parent commit explains is overdue, not undated", () => {
    // `signed` behind a serial that no commit on main's first-parent line
    // raised is a formula disagreement, not a signer still inside its window,
    // so there is no clock to excuse it by. Until 2026-09-22 this fell back to
    // main's head, which a busy `main` resets.
    const t = makeTree("unexplained-serial");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory", { at: "2026-09-19T11:59:00Z" });
    const facts = gather({ root: t.dir });
    const head = headFrom({
      revocations: { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: facts.generated.serial - 1, revocations: [] } },
    });
    assertEqual(serve85({ ...facts, head, now: "2026-09-19T12:00:00Z" }).status, "green",
      "the fixture's control: one minute after the advisory, with its commit in listCommits, the signer is on time");
    const v = serve85({ ...facts, listCommits: [], head, now: "2026-09-19T12:00:00Z" });
    assertEqual(codesOf(v), "SERVE_85_SERIAL_DRIFT", "a serial difference with no commit to date it from was excused");
    assert(v.findings[0].message.includes("cannot be read"), `the finding has to say why there is no wait: ${v.findings[0].message}`);
  });

  await test("a future-dated head excuses no entry drift either", () => {
    // The entry half's clock is main's head, and it had the same `withinGrace`.
    const t = makeTree("future-entries");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory, dated five months ahead", { at: "2026-06-01T00:00:00Z" });
    const facts = gather({ root: t.dir });
    const head = headFrom({
      revocations: { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: facts.generated.serial, revocations: [] } },
    });
    assertEqual(codesOf(serve85({ ...facts, head, now: "2026-01-01T00:00:00Z" })), "SERVE_85_ENTRY_DRIFT",
      "an emptied list at the same serial was excused until main's head's date");
    assertEqual(serve85({ ...facts, head, now: minutesAgo("2026-06-01T00:00:00Z", -29) }).status, "green",
      "a head dated 29 minutes after the run's clock paged; that is skew inside the grace");
  });

  await test("a `signed` ahead of the commit this job read is the system working, not drift", () => {
    // This job reads one tree — the commit it checked out — and the signer
    // reads `main` as it is when it runs. A signer that publishes a newer
    // `main` while this run is in flight leaves a higher serial on `signed`,
    // and reporting that as drift would page on every busy afternoon.
    const t = makeTree("signer-ahead");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory", { at: "2026-09-19T09:00:00Z" });
    const facts = gather({ root: t.dir });
    const head = headFrom({
      revocations: {
        signatures: [],
        signed: { schema: REVOCATIONS_SCHEMA, serial: facts.generated.serial + 1, revocations: [] },
      },
    });
    const v = serve85({ ...facts, head, now: "2026-09-19T23:00:00Z" });
    assertEqual(v.status, "green", `a signer ahead of this checkout paged: ${codesOf(v)}`);
    assert(v.notes.some((n) => n.includes("the system working")), "the reason is not in the transcript");
  });

  await test("a `signed` ahead of a commit that contains its Source-Commit is a broken count, not the system working", () => {
    // Ops register entry 117. Under git's default count a merge could give the
    // list a serial below the one `signed` already served; the signer's
    // SERVE-36 gate then refused the list and carried the old one under the
    // merge's Source-Commit, and the test above's reading — `signed` ahead is
    // the race — called that state green for as long as it lasted. From
    // contract 0.35.0 DEC-9 counts `--full-history`, which cannot fall along
    // main, so `signed` ahead of a commit that CONTAINS its Source-Commit can
    // only be a count that is not DEC-9's, or a `signed` not made from main.
    const t = makeTree("signer-ahead-contained");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    const source = t.commit("an advisory", { at: "2026-09-19T09:00:00Z" });
    t.write("plugins/dice-roller/plugin.json", { schema: "astra.registry.plugin/1", id: "dice-roller" });
    const later = t.commit("main moves on", { at: "2026-09-19T09:30:00Z" });
    // A `signed` commit in the signer's form, one naming a commit main holds,
    // one naming the future and one naming nothing, each read by `sourceOf`.
    const signedWith = (trailer) => {
      const tree = t.git("mktree");
      const body = `signed: a fixture\n\n${trailer}\nRun: none\n`;
      return execFileSync("git", ["-C", t.dir, "commit-tree", tree, "-m", body],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(t.dir) }).trim();
    };
    const contained = sourceOf({ root: t.dir, sha: signedWith(`Source-Commit: ${source}`), mainSha: later });
    assertEqual(JSON.stringify(contained), JSON.stringify({ sha: source, contained: true }),
      "a Source-Commit the checked-out commit contains was not read as contained");
    const newer = sourceOf({ root: t.dir, sha: signedWith(`Source-Commit: ${later}`), mainSha: source });
    assertEqual(newer.contained, false, "a Source-Commit newer than the checked-out commit was read as contained");
    const absent = sourceOf({ root: t.dir, sha: signedWith(`Source-Commit: ${"f".repeat(40)}`), mainSha: later });
    assertEqual(absent.contained, null, "a Source-Commit this checkout does not hold was read as an answer");
    assertEqual(sourceOf({ root: t.dir, sha: signedWith("Index-Source-Commit: none"), mainSha: later }).sha, null,
      "a `signed` commit with no Source-Commit was read as naming one");

    const facts = gather({ root: t.dir });
    const head = headFrom({
      revocations: {
        signatures: [],
        signed: { schema: REVOCATIONS_SCHEMA, serial: facts.generated.serial + 1, revocations: [] },
      },
    });
    const v = serve85({ ...facts, head, signedSource: contained, now: "2026-09-19T09:31:00Z" });
    assertEqual(codesOf(v), "SERVE_85_SERIAL_AHEAD",
      `\`signed\` serves a serial main never reached at a commit main contains, one minute on, and SERVE-85 said ` +
        `${v.status}: ${v.notes.slice(1).join(" | ")}`);
    assert(v.hexes.includes(source), "the finding does not name the Source-Commit it measured from");
    // The control: the same serials with a Source-Commit this checkout does
    // not contain are still the race.
    for (const other of [newer, absent, null]) {
      const race = serve85({ ...facts, head, signedSource: other, now: "2026-09-19T09:31:00Z" });
      assertEqual(race.status, "green", `the race read as a broken count (${JSON.stringify(other)}): ${codesOf(race)}`);
    }

    // And end to end, the way the job reads it: a real `signed` branch in the
    // signer's form, fetched by `gather` from a remote, whose Source-Commit
    // the checked-out commit contains. Without this, `gather` could stop
    // asking `sourceOf` and every line above would still pass.
    const signedTree = (() => {
      const blob = execFileSync("git", ["-C", t.dir, "hash-object", "-w", "--stdin"], {
        input: stableStringify(head.documents.revocations), encoding: "utf8", stdio: ["pipe", "pipe", "pipe"],
        env: fixtureEnv(t.dir),
      }).trim();
      const v1 = execFileSync("git", ["-C", t.dir, "mktree"], {
        input: `100644 blob ${blob}\trevocations.json\n`, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"],
        env: fixtureEnv(t.dir),
      }).trim();
      const registry = execFileSync("git", ["-C", t.dir, "mktree"], {
        input: `040000 tree ${v1}\tv1\n`, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"],
        env: fixtureEnv(t.dir),
      }).trim();
      return execFileSync("git", ["-C", t.dir, "mktree"], {
        input: `040000 tree ${registry}\tregistry\n`, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"],
        env: fixtureEnv(t.dir),
      }).trim();
    })();
    const signedCommit = execFileSync("git", ["-C", t.dir, "commit-tree", signedTree, "-m",
      `signed: a fixture\n\nSource-Commit: ${source}\nRun: none\n`], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(t.dir) }).trim();
    t.git("update-ref", "refs/heads/signed", signedCommit);
    t.git("remote", "add", "origin", t.dir);
    const fetched = gather({ root: t.dir });
    assertEqual(fetched.head?.sha, signedCommit, `gather did not fetch the fixture's \`signed\`: ${fetched.head?.reason}`);
    assertEqual(JSON.stringify(fetched.signedSource), JSON.stringify({ sha: source, contained: true }),
      "gather does not say which Source-Commit `signed` names, or whether the checked-out commit contains it");
    assertEqual(codesOf(serve85({ ...fetched, now: "2026-09-19T09:31:00Z" })), "SERVE_85_SERIAL_AHEAD",
      "read through gather, a `signed` above a commit that contains its Source-Commit was not reported");
  });

  await test("entries that differ at one serial are drift, because an equal serial has to mean an equal list", () => {
    const t = makeTree("entry-drift");
    t.write("tools/revocations/ASTRA-2026-0001.json", advisory());
    t.commit("an advisory", { at: "2026-09-19T09:00:00Z" });
    const facts = gather({ root: t.dir });
    const head = headFrom({
      revocations: {
        signatures: [],
        signed: { schema: REVOCATIONS_SCHEMA, serial: facts.generated.serial, revocations: [] },
      },
    });
    const v = serve85({ ...facts, head, now: "2026-09-19T23:00:00Z" });
    assertEqual(codesOf(v), "SERVE_85_ENTRY_DRIFT", "an emptied list at the same serial was accepted");
  });

  await test("no `signed` branch is a stated wait until sign.yml exists, and a failure the moment it does", () => {
    // attack B-1's finding, one task along: a check that paged every fifteen
    // minutes through the whole of R1 about a branch nothing had yet been
    // written to create would be switched off by the third night, and R1 is
    // the step whose exit arms every shipped client's 7-day block. The wait is
    // keyed on a file in the same tree, so it retires itself.
    const t = makeTree("no-branch");
    t.write("tools/revocations/README.md", "fixtures\n");
    t.commit("a tree", { at: "2026-09-19T09:00:00Z" });
    const facts = gather({ root: t.dir });
    const absent = { present: false, reason: "no origin/signed", sha: null, bytes: {}, documents: {} };

    const waiting = serve85({ ...facts, head: absent, signerWorkflowPresent: false, now: "2026-09-19T23:00:00Z" });
    assertEqual(waiting.status, "green", "a branch nothing could have created was paged about");
    assertEqual(waiting.waiting.length, 1, "the wait has to be stated, not silent");

    const armed = serve85({ ...facts, head: absent, signerWorkflowPresent: true, now: "2026-09-19T23:00:00Z" });
    assertEqual(codesOf(armed), "SERVE_85_NO_SIGNED_BRANCH",
      "sign.yml is on main and a missing `signed` was still treated as a wait");
  });

  // ── SERVE-39 and the latch ─────────────────────────────────────────────────
  console.log("\nSERVE-39: what Pages serves, and D5's arming latch");

  await test("a Pages copy held back 31 minutes fails, and at 29 it does not", () => {
    // RC-R1-5's canary, and the same shape answers "a run queued behind
    // another while `main` moves raises no alarm": the window is measured from
    // the `signed` commit, so a deployment that has not caught up with a
    // commit made five minutes ago is silent.
    const head = headFrom({
      revocations: { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [] } },
    });
    const stale = servedFrom(head, {
      index: { ok: true, url: "https://example.invalid/index", status: 200, body: "{\"old\":true}\n", error: null },
    });
    const args = { head, headClock: HEAD_CLOCK, served: stale, arming: { armed: false }, signerWorkflowPresent: true };

    const queued = serve39({ ...args, now: minutesAgo(HEAD_CLOCK, 5) });
    assertEqual(queued.status, "green", `a deploy five minutes behind paged: ${codesOf(queued)}`);

    const within = serve39({ ...args, now: minutesAgo(HEAD_CLOCK, 29) });
    assertEqual(within.status, "green", `a deploy 29 minutes behind paged: ${codesOf(within)}`);

    const over = serve39({ ...args, now: minutesAgo(HEAD_CLOCK, 31) });
    assertEqual(codesOf(over), "SERVE_39_DOCUMENT_DRIFT", "a split view between `signed` and the deployment");
  });

  await test("a `signed` head dated after the run's clock excuses no drift on Pages, before the latch or after it", () => {
    // A negative wait is inside any window, so SERVE-39's plain `withinGrace`
    // excused a split view until the date the head's committer clock wrote.
    // Measured before the repair, with the head's time read the way check.mjs
    // reads it (`git log -1 --format=%cI` of a real commit): a head dated
    // 2027-02-01 was green at 2026-09-22 with Pages serving another index, and
    // green again with the latch closed and another withdrawal list — both
    // until 29 minutes after its date. SERVE-85 and A7 had each added the
    // bound by hand; it is `withinGrace`'s own now, so this is its test too.
    const FUTURE = "2027-02-01T00:00:00Z";
    const head = headFrom({
      revocations: { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [] } },
    });
    const staleIndex = servedFrom(head, {
      index: { ok: true, url: "https://example.invalid/index", status: 200, body: "{\"old\":true}\n", error: null },
    });
    const args = { head, headClock: FUTURE, served: staleIndex, arming: { armed: false }, signerWorkflowPresent: true };
    assertEqual(codesOf(serve39({ ...args, now: "2026-09-22T00:00:00Z" })), "SERVE_39_DOCUMENT_DRIFT",
      "a `signed` head dated 132 days after the run's clock excused Pages serving another index");
    assertEqual(serve39({ ...args, now: minutesAgo(FUTURE, -29) }).status, "green",
      "a head dated 29 minutes after the run's clock paged; that is skew inside the grace");
    assertEqual(codesOf(serve39({ ...args, now: minutesAgo(FUTURE, -31) })), "SERVE_39_DOCUMENT_DRIFT",
      "a head dated 31 minutes after the run's clock excused a split view");

    const otherList = servedFrom(head, {
      revocations: { ok: true, url: "https://example.invalid/revocations", status: 200, body: "{\"unsigned\":true}\n", error: null },
    });
    const armed = { ...args, served: otherList, arming: { armed: true, latch_commit: "c".repeat(40) } };
    assertEqual(codesOf(serve39({ ...armed, now: "2026-09-22T00:00:00Z" })), "SERVE_39_DISARMING",
      "after the latch, a head dated 132 days ahead excused Pages serving armed clients another list");
    assertEqual(serve39({ ...armed, now: minutesAgo(FUTURE, -29) }).status, "green",
      "after the latch, skew inside the grace paged");
  });

  await test("a withdrawal list that VERIFIES on Pages before the flag is early arming, with no grace at all", () => {
    // Every shipped 0.2.x daemon arms itself on the first list it can verify
    // and blocks installs seven days after its last accepted one. Arming is
    // one-way in the field, so there is nothing to wait thirty minutes for:
    // the clients that fetched in the last fifteen minutes have already armed.
    const signedList = signRevocations(
      { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [] } },
      { signer: signerFor(), issuedAt: new Date(HEAD_CLOCK) },
    );
    const head = headFrom({ revocations: signedList });
    const v = serve39({
      head,
      headClock: HEAD_CLOCK,
      served: servedFrom(head),
      arming: { armed: false },
      signerWorkflowPresent: true,
      now: HEAD_CLOCK,
    });
    assertEqual(codesOf(v), "SERVE_39_EARLY_ARMING", "a verifiable list before the flag was served and not reported");
    assert(v.findings[0].message.includes(KEY_A), "the alarm has to name the key that would have armed a client");
  });

  await test("an unsigned list after a flag that was then DELETED still fails: the latch is history", () => {
    // Reading the current tree would let a revert of the flag commit put an
    // unsigned list back in front of clients that have already armed. They do
    // not disarm — they block installs a week later — and the person who
    // reverted sees a green build. `armingState` reads the history, and this
    // is the test that says so from the check's side.
    const t = makeTree("flag-reverted");
    t.write("policy/pages-withdrawal-list.json", { schema: "astra.registry.pages-withdrawal-list/1", armed_at: HEAD_CLOCK });
    t.commit("arm Pages", { at: "2026-09-19T10:00:00Z" });
    fs.rmSync(path.join(t.dir, "policy/pages-withdrawal-list.json"));
    t.commit("revert the flag", { at: "2026-09-19T10:30:00Z" });

    const arming = armingState({ root: t.dir, sourceCommit: t.head() });
    assertEqual(arming.armed, true, "a deleted flag disarmed the latch; clients in the field do not disarm");

    const head = headFrom({
      revocations: signRevocations(
        { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [] } },
        { signer: signerFor(), issuedAt: new Date(HEAD_CLOCK) },
      ),
    });
    const unsigned = servedFrom(head, {
      revocations: {
        ok: true,
        url: "https://example.invalid/revocations",
        status: 200,
        body: stableStringify({ signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [] } }),
        error: null,
      },
    });
    const v = serve39({
      head, headClock: HEAD_CLOCK, served: unsigned, arming, signerWorkflowPresent: true,
      now: minutesAgo(HEAD_CLOCK, 31),
    });
    assertEqual(codesOf(v), "SERVE_39_DISARMING", "an unsigned list in front of armed clients was accepted");
  });

  await test("Pages that cannot be read at all is reported, not skipped", () => {
    const head = headFrom({
      revocations: { signatures: [], signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [] } },
    });
    const down = servedFrom(head, {
      index: { ok: false, url: "https://example.invalid/index", status: 404, body: null, error: "HTTP 404" },
    });
    const v = serve39({
      head, headClock: HEAD_CLOCK, served: down, arming: { armed: false }, signerWorkflowPresent: true,
      now: minutesAgo(HEAD_CLOCK, 31),
    });
    assertEqual(codesOf(v), "SERVE_39_PAGES_UNREACHABLE", "a 404 read as `nothing differs`");
  });

  // ── SERVE-39's catalogue-host half, SERVE-52 and INV-40 (RC-R2-3 (i)) ──────
  console.log("\nSERVE-39 on the catalogue host, and SERVE-52's and INV-40's named paths");

  const HOST_LIST_EXPIRES = "2026-09-26T12:00:00Z";
  const hostHead = () => headFrom({
    revocations: {
      signatures: [],
      signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [], issued_at: HEAD_CLOCK, expires_at: HOST_LIST_EXPIRES },
    },
  });
  const hostDown = (name) => ({ ok: false, url: `${HOST_BASE}${SIGNED_FILES[name]}`, status: null, body: null, error: "getaddrinfo ENOTFOUND" });

  await test("a catalogue host copy held back 31 minutes fails, and at 29 it does not", () => {
    // RC-R2-3's "a deliberately stale fixture host fails", for each of the four
    // documents, the withdrawal list included: the host has no latch.
    const head = hostHead();
    for (const name of Object.keys(SIGNED_FILES)) {
      const stale = servedFrom(head, { [name]: { ok: true, url: `${HOST_BASE}${SIGNED_FILES[name]}`, status: 200, body: "{\"old\":true}\n", error: null } });
      const args = { head, headClock: HEAD_CLOCK, served: stale };
      const within = serve39Host({ ...args, now: minutesAgo(HEAD_CLOCK, 29) });
      assertEqual(within.status, "green", `${name} 29 minutes behind on the host paged: ${codesOf(within)}`);
      const over = serve39Host({ ...args, now: minutesAgo(HEAD_CLOCK, 31) });
      assertEqual(codesOf(over), "SERVE_39_HOST_DRIFT", `${name} 31 minutes behind on the host is a split view`);
    }
    const same = serve39Host({ head, headClock: HEAD_CLOCK, served: servedFrom(head), now: minutesAgo(HEAD_CLOCK, 600) });
    assertEqual(same.status, "green", `a host serving signed's four documents byte for byte paged: ${codesOf(same)}`);
  });

  await test("a host ahead of `signed` by a catalogue that main explains is, once the switch is on, the mirror's delay for an hour, and nothing else is", () => {
    // ROLL-65 (h). `signed`'s head is a day old, so its own 30 minutes are long over.
    const at = (serial, minutesOld, signer = signerFor(), plugins = []) =>
      signIndex({ signed: { schema: INDEX_SCHEMA, serial, plugins } }, { signer, issuedAt: new Date(Date.parse(HEAD_CLOCK) - minutesOld * 60000) });
    const head = headFrom({ index: at(7, 1440), revocations: hostHead().documents.revocations });
    const judge = (doc, { served = {}, ...over } = {}) => codesOf(serve39Host({
      head, headClock: minutesAgo(HEAD_CLOCK, -1440), now: HEAD_CLOCK, mayBeAhead: true, mainIndexSerialNow: 8,
      served: servedFrom(head, { index: { ok: true, url: "u", status: 200, body: stableStringify(doc), error: null }, ...served }), ...over,
    }));
    const stranger = { key_id: KEY_A, privateKey: generateKeyPairSync("ed25519").privateKey };
    const DRIFT = "SERVE_39_HOST_DRIFT";
    for (const [what, doc, want] of [
      ["a higher serial, 59 minutes old", at(8, 59), ""],
      ["a higher serial, 61 minutes old", at(8, 61), DRIFT],
      ["the same serial, signed again", at(7, 5), ""],
      ["the same serial, issued earlier", at(7, 2000), DRIFT],
      ["the same serial, signed again with other content", at(7, 5, signerFor(), [{ id: "dice-roller" }]), DRIFT],
      ["a serial main has not reached", at(9, 5), DRIFT],
      ["a lower serial, however fresh", at(6, 5), DRIFT],
      ["a higher serial nobody trusted signed", at(8, 5, stranger), DRIFT],
      ["a higher serial from two hours ahead", at(8, -120), DRIFT],
    ]) assertEqual(judge(doc), want, what);
    // The signature is asked of the trust.json the host itself serves; without one there is nothing to ask.
    assert(judge(at(8, 5), { served: { trust: { ok: false, url: "u", status: 503, body: null, error: "HTTP 503" } } }).includes(DRIFT), "a host with no trust.json was believed");
    assertEqual(judge(at(8, 5), { mainIndexSerialNow: null }), DRIFT, "main could not be read, and a higher serial was believed");
    // Until step S5 the hosts copy what sign.yml signed, so nothing is ahead:
    // the default is off, for one host and through the call the check makes.
    assertEqual(HOST_MAY_BE_AHEAD, false, "turned on by the change that schedules the mirror, not before");
    for (const doc of [at(8, 5), at(7, 5)]) {
      assertEqual(judge(doc, { mayBeAhead: undefined }), DRIFT, "a host with a newer catalogue was excused before step S5");
    }
    const all = (o) => codesOf(serve39Hosts({
      hosts: [HOST], head, headClock: minutesAgo(HEAD_CLOCK, -1440), now: HEAD_CLOCK, mainIndexSerialNow: 8,
      servedByHost: { [HOST]: servedFrom(head, { index: { ok: true, url: "u", status: 200, body: stableStringify(at(8, 5)), error: null } }) }, ...o,
    }));
    assertEqual(`${all({})} ${all({ mayBeAhead: true })}`, `${DRIFT} `, "the switch does not reach a host through serve39Hosts");
  });

  // ── SERVE-30's «Two signers»: the service signs the list with its own key ───
  {
    const other = generateKeyPairSync("ed25519");
    const otherPub = other.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64");
    const otherSigner = { key_id: "astra-index-test-s", privateKey: other.privateKey, public_key: otherPub };
    const two = trustDelegating();
    two.signed.index_keys.push({ key_id: otherSigner.key_id, public_key: otherPub });
    const entry = (value) => ({
      action: "disable", advisory_url: "https://example.invalid/a", id: "ASTRA-2026-0001", kind: "id", reason: "A fixture.",
      severity: "high", value,
    });
    const list = (over = {}) => ({ schema: REVOCATIONS_SCHEMA, serial: 7, revocations: [entry("a-one"), entry("b-two")], ...over });
    const signList = (signer, { over, at = HEAD_CLOCK } = {}) => signRevocations(list(over), { signer, issuedAt: new Date(at), ttlDays: 7 });
    const head = headFrom({ trust: two, revocations: signList(signerFor()) });
    const got = (doc) => ({
      ok: true, url: `${HOST_BASE}${SIGNED_FILES.revocations}`, status: 200, error: null, body: typeof doc === "string" ? doc : stableStringify(doc),
    });
    const judge = (doc, { now = minutesAgo(HEAD_CLOCK, 600), h = head, overrides = {}, host, main = list(), mainSerialNow = main?.serial ?? null } = {}) =>
      serve39Host({
        ...(host ? { host } : {}), head: h, headClock: HEAD_CLOCK, served: servedFrom(h, { revocations: got(doc), ...overrides }),
        mainList: main, mainSerialNow, now,
      });
    const later = minutesAgo(HEAD_CLOCK, 60);

    await test("the host's list signed by the service's own key, with signed's serial and entries, is not a split view", () => {
      for (const host of CATALOGUE_HOSTS) {
        const v = judge(signList(otherSigner, { at: later }), { host });
        assertEqual(codesOf(v), "", `${host}: the other signer's copy of the same list paged`);
        assert(v.notes.some((n) => n.includes("two signers")), `${host}: the run does not say that it accepted another signature`);
      }
      const reordered = signList(otherSigner, { at: later, over: { revocations: [entry("b-two"), entry("a-one")] } });
      assertEqual(codesOf(judge(reordered)), "", "the order of the entries was read as a difference");
      assertEqual(codesOf(judge(signList(otherSigner))), "", "a list issued at the same second as signed's was refused");
      // The service re-signs on its own timer, so CI's next re-sign makes the host's copy the older one.
      const before = (minutes) => signList(otherSigner, { at: minutesAgo(HEAD_CLOCK, -minutes) });
      const at31 = minutesAgo(HEAD_CLOCK, 31);
      assertEqual(codesOf(judge(before(12 * 60), { now: at31 })), "", "a copy 12.5 hours old, issued before signed's, paged");
      assertEqual(codesOf(judge(before(13 * 60), { now: at31 })), "SERVE_39_HOST_DRIFT", "a copy 13.5 hours old and older than signed's is a stopped signer");
    });

    await test("a serial signed has not reached is judged against main, and never believed", () => {
      const next = { serial: 8, revocations: [entry("a-one"), entry("b-two"), entry("c")] };
      const main = list(next);
      const ahead = judge(signList(otherSigner, { at: later, over: next }), { main });
      assertEqual(codesOf(ahead), "", "the host has main's list before signed does: SERVE-85 pages for signed, not this");
      assert(ahead.notes.some((n) => n.includes("ahead of")), "and the run does not say that the host is ahead");
      // The review's case: an empty list at a serial nobody published read as the registry being behind.
      const empty = signList(otherSigner, { at: later, over: { serial: 9999, revocations: [] } });
      for (const now of [minutesAgo(later, 10), minutesAgo(later, 40)]) {
        assertEqual(codesOf(judge(empty, { now })), "SERVE_39_HOST_DRIFT", "an empty list at serial 9999 was believed");
      }
      const wrong = signList(otherSigner, { at: later, over: { serial: 8, revocations: [] } });
      assertEqual(codesOf(judge(wrong, { main })), "SERVE_39_HOST_DRIFT", "main's serial with other entries was believed");
      // An advisory merged after this run's checkout.
      const newer = signList(otherSigner, { at: later, over: next });
      assertEqual(codesOf(judge(newer, { mainSerialNow: 8 })), "", "main moved while the run read, and the host paged for it");
      assertEqual(codesOf(judge(newer, { mainSerialNow: 7 })), "SERVE_39_HOST_DRIFT", "a serial main never reached was put down to a race");
      assertEqual(codesOf(judge(newer, { mainSerialNow: null })), "SERVE_39_HOST_DRIFT", "an unreadable main was taken as a race");
      // Two advisories minutes apart: signed 7, the host 8, main 9.
      const third = { ...list({ serial: 9, revocations: [...next.revocations, entry("d")] }), changedAt: minutesAgo(later, 10) };
      assertEqual(codesOf(judge(newer, { main: third, now: minutesAgo(later, 39) })), "", "the service had 29 minutes for the second advisory, and paged");
      assertEqual(codesOf(judge(newer, { main: third, now: minutesAgo(later, 41) })), "SERVE_39_HOST_DRIFT", "the service stayed on the first advisory");
      assertEqual(codesOf(judge(newer, { main: { ...third, changedAt: null }, now: minutesAgo(later, 39) })), "SERVE_39_HOST_DRIFT", "an undated main gave grace");
      // A run whose checkout is older than signed's head: both have left serial 6.
      const left = list({ serial: 6, revocations: [entry("a-one")] });
      assertEqual(codesOf(judge(signList(otherSigner, { at: later, over: left }), { main: left })), "SERVE_39_HOST_DRIFT", "main's list below signed's serial was taken");
      assertEqual(codesOf(judge(signList(otherSigner, { at: later }), { main: null })), "", "a main that does not build is SERVE-85's subject: signed's own list still answers");
    });

    await test("a list a client would refuse is not the other signer's copy", () => {
      const at = later;
      const windowed = (w) => headFrom({
        trust: { ...two, signed: { ...two.signed, index_keys: [two.signed.index_keys[0], { ...two.signed.index_keys[1], ...w }] } },
        revocations: signList(signerFor()),
      });
      const now = minutesAgo(HEAD_CLOCK, 600);
      const good = signList(otherSigner, { at });
      assertEqual(codesOf(judge(good, { h: windowed({ not_before: now, not_after: now }), now })), "", "a window that contains now was refused");
      for (const w of [{ not_before: minutesAgo(now, 1) }, { not_after: minutesAgo(now, -1) }, { not_before: "soon" }, { not_after: "later" }]) {
        assertEqual(codesOf(judge(good, { h: windowed(w), now })), "SERVE_39_HOST_DRIFT", `a key outside its window was used: ${JSON.stringify(w)}`);
      }
      const signRaw = (signed) => signEnvelope({ domain: REVOCATIONS_SCHEMA, signed, signers: [otherSigner] });
      const raw = (over) => signRaw({ ...good.signed, ...over });
      const text = stableStringify(good);
      const cases = [
        ["issued in 2099", raw({ issued_at: "2099-01-01T00:00:00Z", expires_at: "2099-01-05T00:00:00Z" }), "in the future"],
        ["good for a hundred years", raw({ expires_at: "2126-01-01T00:00:00Z" }), "more than 7 days"],
        ["issued in a bare year", raw({ issued_at: "2026" }), "not a time"],
        ["a member named twice", text.replace('"serial": 7', '"serial": 7, "serial": 7'), "names a member twice"],
        ["a number nothing canonicalises", '{"signatures":[],"signed":{"serial":1.5}}', "could not be verified"],
        ["the registry's own key, other bytes", signList(signerFor(), { at }), "other than those that signed"],
        ["a body too deep to walk", `{"signatures":[],"signed":${"[".repeat(6000)}${"]".repeat(6000)}}`, "could not be verified"],
      ];
      for (const [what, doc, why] of cases) {
        const v = judge(doc, { now });
        assertEqual(codesOf(v), "SERVE_39_HOST_DRIFT", `${what} was accepted`);
        assert(v.findings[0].message.includes(why), `${what}: the finding does not say why: ${v.findings[0].message}`);
      }
      // A planned rotation: signed's copy carries both registry keys, and an old copy under the second is still an old copy.
      const rotating = headFrom({ trust: two, revocations: signRevocations(list(), { signers: [signerFor(), otherSigner], issuedAt: new Date(HEAD_CLOCK), ttlDays: 7 }) });
      assertEqual(codesOf(judge(good, { h: rotating, now })), "SERVE_39_HOST_DRIFT", "a copy under the registry's second key passed for the service's");
    });

    await test("every other list the host could serve is still a split view, and says why", () => {
      const forged = signList(otherSigner, { at: later });
      forged.signed.revocations = [entry("a-one")];
      const oneKey = trustDelegating();
      const cases = [
        ["an entry dropped at the same serial", signList(otherSigner, { at: later, over: { revocations: [entry("a-one")] } }), "other entries"],
        ["an entry added at the same serial", signList(otherSigner, { at: later, over: { revocations: [entry("a-one"), entry("b-two"), entry("c")] } }), "other entries"],
        ["an entry's action changed", signList(otherSigner, { at: later, over: { revocations: [entry("a-one"), { ...entry("b-two"), action: "warn" }] } }), "other entries"],
        ["an entry repeated in place of another", signList(otherSigner, { at: later, over: { revocations: [entry("a-one"), entry("a-one")] } }), "other entries"],
        ["a lower serial", signList(otherSigner, { at: later, over: { serial: 6 } }), "its serial is 6"],
        ["a higher serial", signList(otherSigner, { at: later, over: { serial: 8 } }), "its serial is 8"],
        ["issued before signed's, days ago", signList(otherSigner, { at: minutesAgo(HEAD_CLOCK, -2 * 24 * 60) }), "signer has stopped"],
        ["entries changed after signing", forged, "no key that the host's trust.json delegates"],
        ["not JSON", "<html>", "not JSON"],
      ];
      for (const [what, doc, why] of cases) {
        const v = judge(doc);
        assertEqual(codesOf(v), "SERVE_39_HOST_DRIFT", `${what} was accepted`);
        assert(v.findings[0].message.includes(why), `${what}: the finding does not say why: ${v.findings[0].message}`);
      }
      const undelegated = headFrom({ trust: oneKey, revocations: signList(signerFor()) });
      assertEqual(codesOf(judge(signList(otherSigner, { at: later }), { h: undelegated })), "SERVE_39_HOST_DRIFT",
        "a list signed by a key the host's trust.json does not delegate was accepted");
      // The key is taken from what the host serves, not from `signed`: a host still on the older trust.json serves its clients a list they cannot verify.
      const stale = { trust: { ok: true, url: `${HOST_BASE}${SIGNED_FILES.trust}`, status: 200, error: null, body: stableStringify(oneKey) } };
      assertEqual(codesOf(judge(signList(otherSigner, { at: later }), { overrides: stale })), "SERVE_39_HOST_DRIFT,SERVE_39_HOST_DRIFT",
        "the host's stale trust.json and the list its clients cannot verify are two findings");
    });

    await test("only the withdrawal list may be the other signer's; and an expired one is TRUST-38's breach whoever signed it", () => {
      // A good list at the catalogue's address: every condition of the rule holds, and the document is the wrong one.
      const atIndex = { index: { ...got(signList(otherSigner, { at: later })), url: `${HOST_BASE}${SIGNED_FILES.index}` } };
      assertEqual(codesOf(serve39Host({ head, headClock: HEAD_CLOCK, served: servedFrom(head, atIndex), now: minutesAgo(HEAD_CLOCK, 600) })),
        "SERVE_39_HOST_DRIFT", "another document was let through by the list's rule");
      const afterSigneds = minutesAgo(HEAD_CLOCK, 7 * 24 * 60 + 1);
      assertEqual(codesOf(judge(signList(otherSigner, { at: later }), { now: afterSigneds })), "",
        "signed's copy expired and the host serves the other signer's, still in date: that is the correct answer");
      const bothExpired = minutesAgo(later, 7 * 24 * 60 + 1);
      assertEqual(codesOf(judge(signList(otherSigner, { at: later }), { now: bothExpired })), "SERVE_39_HOST_EXPIRED_LIST",
        "a list past its own expires_at is a breach under either key");
      assertEqual(codesOf(judge("<html>", { now: afterSigneds })), "SERVE_39_HOST_DRIFT",
        "once signed's list expired, anything at all from the host read as green");
      const noTrust = otherSignersList({ body: stableStringify(signList(otherSigner)), signedDoc: head.documents.revocations, trust: null, now: later });
      assert(noTrust.why?.includes("could not be verified under the host's own trust.json"), `a host with no readable trust.json has no key to verify with: ${JSON.stringify(noTrust)}`);
      // signed has moved on, and the host kept a copy that has since expired: no grace, whatever signed holds.
      const old = signList(signerFor(), { at: minutesAgo(HEAD_CLOCK, -7 * 24 * 60) });
      assertEqual(codesOf(judge(old, { now: minutesAgo(HEAD_CLOCK, 5) })), "SERVE_39_HOST_EXPIRED_LIST", "an expired copy had signed's 30 minutes of grace");
    });
  }

  await test("a catalogue host that cannot be read, or that redirects, is reported, not skipped", () => {
    const head = hostHead();
    const down = serve39Host({ head, headClock: HEAD_CLOCK, served: servedFrom(head, { index: hostDown("index") }), now: minutesAgo(HEAD_CLOCK, 5) });
    assertEqual(codesOf(down), "SERVE_39_HOST_UNREACHABLE", "an unreachable host has no grace: a client reading now gets nothing");
    const moved = servedFrom(head, { trust: { ok: false, url: `${HOST_BASE}${SIGNED_FILES.trust}`, status: 302, body: null, error: "HTTP 302" } });
    assertEqual(codesOf(serve39Host({ head, headClock: HEAD_CLOCK, served: moved, now: minutesAgo(HEAD_CLOCK, 5) })),
      "SERVE_39_HOST_REDIRECT", "a 3xx is the host sending a reader somewhere else (INV-26), not a document");
    const none = serve39Host({ head: { present: false, reason: "no signed", sha: null, bytes: {}, documents: {} }, headClock: null, served: servedFrom(head), now: HEAD_CLOCK });
    assertEqual(codesOf(none), "SERVE_39_NO_SIGNED_BRANCH", "no signed branch is a finding here, not a wait");
  });

  await test("an expired withdrawal list the host still serves is TRUST-38's breach, and not serving it is correct", () => {
    const head = hostHead();
    const after = minutesAgo(HOST_LIST_EXPIRES, 1);
    const serving = serve39Host({ head, headClock: HEAD_CLOCK, served: servedFrom(head), now: after });
    assertEqual(codesOf(serving), "SERVE_39_HOST_EXPIRED_LIST", "the host served signed's list past its expires_at");
    const gone = servedFrom(head, { revocations: { ok: false, url: `${HOST_BASE}${SIGNED_FILES.revocations}`, status: 404, body: null, error: "HTTP 404" } });
    assertEqual(serve39Host({ head, headClock: HEAD_CLOCK, served: gone, now: after }).status, "green",
      "an expired list the host does not serve is what TRUST-38 asks for");
    const before = serve39Host({ head, headClock: HEAD_CLOCK, served: gone, now: minutesAgo(HOST_LIST_EXPIRES, -60) });
    assertEqual(codesOf(before), "SERVE_39_HOST_UNREACHABLE", "a list not yet expired that the host does not serve is an outage");
  });

  // ── SERVE-39 on an armed host (INV-30; SERVE-108; SERVE-109; Table 5-N;
  //    since contract 6.0.0, registry plan ops #582; review of PR #467
  //    applied here, mirroring ops #583's fixes to the same gaps) ───────────
  console.log("\nSERVE-39 on an armed host: index.json compared through served.json's witness");

  const sha256 = (s) => createHash("sha256").update(String(s), "utf8").digest("hex");
  const armedHead = () => headFrom({
    revocations: {
      signatures: [],
      signed: { schema: REVOCATIONS_SCHEMA, serial: 2, revocations: [], issued_at: HEAD_CLOCK, expires_at: HOST_LIST_EXPIRES },
    },
    index: { signed: { schema: "x", serial: 42 } },
  });
  const ARMED_BODY = { schema: "astra.plugins.error/1", error: "unauthenticated", message: "a catalogue ticket is required" };
  const armedIndexGot = (overrides = {}) => ({
    ok: false, url: `${HOST_BASE}${SIGNED_FILES.index}`, status: 422,
    body: JSON.stringify(ARMED_BODY), error: "HTTP 422", age: null,
    cacheControl: "private, no-cache, no-store",
    ...overrides,
  });
  // The witness's own clock (`at`, and `fetchWitness`'s `readAt`) is read
  // against the real wall clock (point 1), never against HEAD_CLOCK — so
  // fixtures that probe it are built from `Date.now()`, in seconds.
  // `toISOString()` always carries milliseconds; WITNESS_AT_RE (point 4)
  // does not, so every fixture built here is truncated to whole seconds —
  // exactly what a §0.7 time looks like, and what HEAD_CLOCK already is.
  const secondsFromNow = (s) => new Date(Date.now() + s * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const witnessDoc = (head, overrides = {}) => ({
    schema: "astra.plugins.served/1",
    index: { serial: 42, sha256: sha256(head.bytes.index) },
    stats: null,
    at: secondsFromNow(0),
    ...overrides,
  });
  const witnessFetchImpl = (responses) => {
    const calls = [];
    let i = 0;
    const impl = async (url) => {
      calls.push(url);
      const r = responses[Math.min(i, responses.length - 1)];
      i++;
      if (typeof r === "number") return { status: r, headers: new Map(), text: async () => "" };
      return { status: 200, headers: new Map(), text: async () => (typeof r === "string" ? r : JSON.stringify(r)) };
    };
    impl.calls = calls;
    return impl;
  };
  const noSleep = async () => {};

  await test("isArmedGateRefusal matches INV-30's exact shape, and nothing looser (mirrors ops #583)", () => {
    const armed = { ok: false, status: 422, body: JSON.stringify(ARMED_BODY), cacheControl: "private, no-cache, no-store" };
    assert(isArmedGateRefusal(armed), "the exact armed shape was not recognised");
    assert(isArmedGateRefusal({ ...armed, status: 401 }), "any 4xx is the armed state, not only 422 (point 6)");
    assert(!isArmedGateRefusal({ ...armed, status: 503 }), "503 is Table 5-A's unavailable status, a 5xx the gate itself could not judge, never the armed state (mirrors ops #583's 400-499 range exactly)");
    assert(!isArmedGateRefusal({ ...armed, status: 500 }), "a 5xx is not the armed state");
    assert(!isArmedGateRefusal({ ...armed, status: 399 }), "a non-4xx status is not the armed state");
    assert(!isArmedGateRefusal({ ...armed, cacheControl: "private, no-cache" }), "no-store missing must not read as armed");
    assert(!isArmedGateRefusal({ ...armed, cacheControl: null }), "an absent Cache-Control must not read as armed");
    assert(!isArmedGateRefusal({ ...armed, body: JSON.stringify({ ...ARMED_BODY, error: "other" }) }), "a different error must not read as armed");
    assert(!isArmedGateRefusal({ ...armed, body: JSON.stringify({ error: "unauthenticated", message: "x" }) }), "a refusal body with no schema member must not read as armed");
    assert(!isArmedGateRefusal({ ...armed, body: JSON.stringify({ schema: ARMED_BODY.schema, error: "unauthenticated" }) }), "a refusal body with no string message must not read as armed");
    assert(!isArmedGateRefusal({ ...armed, body: "not json" }), "a 4xx with an unparseable body must not read as armed");
    assert(!isArmedGateRefusal({ ok: true, status: 200, body: "{}", cacheControl: "no-store" }), "a 200 is not a refusal at all");
    // Table 5-A: a gated document keeps "no edge copy" — a CDN's own cached
    // copy of the refusal is evidence about the edge, never the origin's gate.
    assert(!isArmedGateRefusal({ ...armed, age: "5" }), "an Age over zero is a CDN cache hit, not the armed state");
    assert(isArmedGateRefusal({ ...armed, age: "0" }), "Age: 0 is not itself a cache hit");
    assert(!isArmedGateRefusal({ ...armed, cfCacheStatus: "HIT" }), "Cloudflare's cf-cache-status: HIT is a CDN cache hit");
    assert(!isArmedGateRefusal({ ...armed, cache: "HIT" }), "gcore's Cache: HIT is a CDN cache hit");
    assert(!isArmedGateRefusal({ ...armed, xCache: "Hit from cloudfront" }), "x-cache naming a hit is a CDN cache hit");
    // registry.knice.tech is served direct from the RU box with no CDN in
    // front of it (DEC-18) — an Age header there answers a different
    // question (or none at all), and is never evidence of a stale edge copy
    // of a gated document the way it is on the CDN-fronted primary host.
    assert(isArmedGateRefusal({ ...armed, age: "5" }, RU_HOST), "an RU refusal carrying Age: 5 is still armed: the RU host has no CDN to have cached it (point 4)");
    assert(isArmedGateRefusal({ ...armed, cfCacheStatus: "HIT" }, RU_HOST), "a cf-cache-status on the RU host proves nothing either: it never sits behind Cloudflare");
  });

  await test("fetchWitness uses redirect: manual, gives ok:false on a 302 or 404, and keeps a 200's body byte-identical", async () => {
    let seenInit = null;
    const ok = await fetchWitness({
      host: HOST,
      fetchImpl: async (url, init) => { seenInit = init; return { status: 200, headers: new Map(), text: async () => "{\"exact\":true}\n" }; },
    });
    assertEqual(ok.ok, true, "a 200 must read as ok");
    assertEqual(ok.url, `${HOST_BASE}${SERVED_JSON_PATH}`, "fetchWitness asked the wrong path");
    assertEqual(ok.body, "{\"exact\":true}\n", "fetchWitness must not transform the body it read");
    assertEqual(seenInit?.redirect, "manual", "fetchWitness must not let fetch follow a redirect itself");

    const redirected = await fetchWitness({ host: HOST, fetchImpl: async () => ({ status: 302, headers: new Map(), text: async () => "" }) });
    assertEqual(redirected.ok, false, "a 302 must not read as ok");
    const missing = await fetchWitness({ host: HOST, fetchImpl: async () => ({ status: 404, headers: new Map(), text: async () => "" }) });
    assertEqual(missing.ok, false, "a 404 must not read as ok");
    const down = await fetchWitness({ host: HOST, fetchImpl: async () => { throw new Error("getaddrinfo ENOTFOUND"); } });
    assertEqual(down.ok, false, "a network failure must not throw");
  });

  await test("the armed-host literals are SERVE-109's and the ops prober's (point 7)", () => {
    assertEqual(WITNESS_REREAD_MS, 60_000, "SERVE-109's 60 s reread");
    assertEqual(WITNESS_GRACE_MINUTES, 15, "SERVE-109's 15-minute staleness bound");
    assertEqual(WITNESS_FORWARD_SKEW_MS, 60_000, "the forward clock-skew bound (point 1)");
    assertEqual(SERVED_JSON_PATH, "registry/v1/served.json", "SERVE-109's witness path");
    assertEqual(STATS_PATH, "stats/v1/stats.json", "the stats document's own path (point 3)");
  });

  await test("a fresh, matching served.json witness passes the armed comparison with no reread", async () => {
    const head = armedHead();
    const v = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([witnessDoc(head)]), sleepImpl: noSleep });
    assertEqual(v.problem, null, `a matching witness failed: ${JSON.stringify(v.problem)}`);
    assertEqual(v.rereadAttempted, false, "a passing witness must not be re-read");
  });

  await test("a witness naming a different hash or serial than signed's index.json is a mismatch, read again once outside grace", async () => {
    const head = armedHead();
    const badHash = witnessDoc(head, { index: { serial: 42, sha256: "0".repeat(64) } });
    const badSerial = witnessDoc(head, { index: { serial: 99, sha256: sha256(head.bytes.index) } });
    let slept = null;
    const hash = await armedWitnessVerdict({
      host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([badHash, badHash]),
      sleepImpl: async (ms) => { slept = ms; },
    });
    assertEqual(hash.problem?.kind, "mismatch", `a mismatched hash did not read as a mismatch: ${JSON.stringify(hash.problem)}`);
    assert(/index\.sha256/.test(hash.problem.message), `a mismatched hash passed: ${hash.problem.message}`);
    assertEqual(hash.rereadAttempted, true, "a mismatch outside grace must be read again once");
    assertEqual(slept, WITNESS_REREAD_MS, "the reread must wait SERVE-109's 60 s");
    const serial = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([badSerial, badSerial]), sleepImpl: noSleep });
    assert(/index\.serial/.test(serial.problem?.message ?? ""), `a mismatched serial passed: ${JSON.stringify(serial.problem)}`);
  });

  await test("a mismatch is read only once while signed's own head is still within grace (point 5)", async () => {
    const head = armedHead();
    const badHash = witnessDoc(head, { index: { serial: 42, sha256: "0".repeat(64) } });
    const impl = witnessFetchImpl([badHash, badHash]);
    const v = await armedWitnessVerdict({
      host: HOST, head, excused: true, fetchImpl: impl,
      sleepImpl: async () => { throw new Error("a mismatch inside grace must not sleep for a reread"); },
    });
    assertEqual(v.problem?.kind, "mismatch", `a mismatch inside grace was not read as a mismatch: ${JSON.stringify(v.problem)}`);
    assertEqual(v.rereadAttempted, false, "a mismatch inside grace must not be re-read");
    assertEqual(impl.calls.length, 1, "a mismatch inside grace must fetch served.json only once");
  });

  await test("a malformed witness is read again once, and the reread is final: a third queued response is never fetched (point 7)", async () => {
    const head = armedHead();
    const impl = witnessFetchImpl(["not json", "not json", witnessDoc(head)]);
    const v = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: impl, sleepImpl: noSleep });
    assertEqual(v.problem?.kind, "malformed", `a witness read as garbage twice should still fail: ${JSON.stringify(v.problem)}`);
    assertEqual(v.rereadAttempted, true, "a malformed witness must be re-read once");
    assertEqual(impl.calls.length, 2, "a third, queued-but-unneeded fetch must never be made: the reread is final");
  });

  await test("a malformed witness is read again regardless of grace, and stays an immediate failure (point 5)", async () => {
    const head = armedHead();
    const impl = witnessFetchImpl(["not json", "not json"]);
    const v = await armedWitnessVerdict({ host: HOST, head, excused: true, fetchImpl: impl, sleepImpl: noSleep });
    assertEqual(v.problem?.kind, "malformed", "a malformed witness must fail even while signed's head is within grace");
    assertEqual(v.rereadAttempted, true, "a malformed witness is read again regardless of excused");
    assertEqual(impl.calls.length, 2, "the reread happened");
  });

  await test("a witness is read again once after a bad first read, and the second, good read is final", async () => {
    const head = armedHead();
    const bad = witnessDoc(head, { index: { serial: 42, sha256: "0".repeat(64) } });
    const good = witnessDoc(head);
    let slept = null;
    const v = await armedWitnessVerdict({
      host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([bad, good]),
      sleepImpl: async (ms) => { slept = ms; },
    });
    assertEqual(v.problem, null, `the second, good read was not taken as final: ${JSON.stringify(v.problem)}`);
    assertEqual(slept, WITNESS_REREAD_MS, "the reread must wait SERVE-109's 60 s");
    assertEqual(v.rereadAttempted, true, "a reread that fixed the problem must still say it happened");
  });

  await test("a witness written more than 15 minutes before the read fails, and at 14 minutes it does not (point 1)", async () => {
    const head = armedHead();
    const within = await armedWitnessVerdict({
      host: HOST, head, excused: false,
      fetchImpl: witnessFetchImpl([witnessDoc(head, { at: secondsFromNow(-(WITNESS_GRACE_MINUTES - 1) * 60) })]),
      sleepImpl: noSleep,
    });
    assertEqual(within.problem, null, `${WITNESS_GRACE_MINUTES - 1} minutes old paged: ${JSON.stringify(within.problem)}`);
    const doc16 = witnessDoc(head, { at: secondsFromNow(-(WITNESS_GRACE_MINUTES + 1) * 60) });
    const over = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([doc16, doc16]), sleepImpl: noSleep });
    assertEqual(over.problem?.kind, "malformed", `${WITNESS_GRACE_MINUTES + 1} minutes old must fail: ${JSON.stringify(over.problem)}`);
    assert(new RegExp(`${WITNESS_GRACE_MINUTES}-minute`).test(over.problem.message), `${WITNESS_GRACE_MINUTES + 1} minutes old did not name the bound: ${over.problem.message}`);
  });

  await test("a witness ahead of its own read by more than 60 s fails; 10 s ahead does not (point 1)", async () => {
    const head = armedHead();
    const within = await armedWitnessVerdict({
      host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([witnessDoc(head, { at: secondsFromNow(10) })]), sleepImpl: noSleep,
    });
    assertEqual(within.problem, null, `10 s ahead paged: ${JSON.stringify(within.problem)}`);
    const future = witnessDoc(head, { at: secondsFromNow(90) });
    const over = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([future, future]), sleepImpl: noSleep });
    assertEqual(over.problem?.kind, "malformed", `90 s ahead must fail: ${JSON.stringify(over.problem)}`);
    assert(/clock-skew/.test(over.problem.message), `a future \`at\` did not name the clock-skew bound: ${over.problem.message}`);
  });

  await test("a served.json that is missing, unreadable or the wrong schema fails the armed comparison", async () => {
    const head = armedHead();
    const missing = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([404, 404]), sleepImpl: noSleep });
    assert(missing.problem?.kind === "malformed" && /could not be read/.test(missing.problem.message), `a missing served.json passed: ${JSON.stringify(missing.problem)}`);
    const garbage = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl(["not json", "not json"]), sleepImpl: noSleep });
    assert(garbage.problem?.kind === "malformed" && /readable JSON/.test(garbage.problem.message), `garbage bytes passed: ${JSON.stringify(garbage.problem)}`);
    const wrongSchema = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([{ schema: "x" }, { schema: "x" }]), sleepImpl: noSleep });
    assert(wrongSchema.problem?.kind === "malformed" && /schema/.test(wrongSchema.problem.message), `the wrong schema passed: ${JSON.stringify(wrongSchema.problem)}`);
  });

  await test("a missing stats member, a bad hex value, or a zone-less `at` fails the armed comparison (point 4)", async () => {
    const head = armedHead();
    const { stats, ...noStats } = witnessDoc(head);
    const missingStats = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([noStats, noStats]), sleepImpl: noSleep });
    assert(missingStats.problem?.kind === "malformed" && /stats/.test(missingStats.problem.message), `a missing stats member passed: ${JSON.stringify(missingStats.problem)}`);

    const badHex = witnessDoc(head, { index: { serial: 42, sha256: "not-64-hex" } });
    const v2 = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([badHex, badHex]), sleepImpl: noSleep });
    assertEqual(v2.problem?.kind, "malformed", `a bad hex value should fail as malformed, never as a content mismatch: ${JSON.stringify(v2.problem)}`);

    const zoneless = witnessDoc(head, { at: "2026-09-19T12:00:00" });
    const v3 = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([zoneless, zoneless]), sleepImpl: noSleep });
    assert(v3.problem?.kind === "malformed" && /§0\.7 time/.test(v3.problem.message), `a zone-less \`at\` passed: ${JSON.stringify(v3.problem)}`);
  });

  await test("a serial that is not a non-negative integer fails as malformed, never as a content mismatch (point 5)", async () => {
    const head = armedHead();
    const notInteger = witnessDoc(head, { index: { serial: 42.5, sha256: sha256(head.bytes.index) } });
    const v1 = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([notInteger, notInteger]), sleepImpl: noSleep });
    assertEqual(v1.problem?.kind, "malformed", `a non-integer serial should be malformed: ${JSON.stringify(v1.problem)}`);
    const negative = witnessDoc(head, { index: { serial: -1, sha256: sha256(head.bytes.index) } });
    const v2 = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([negative, negative]), sleepImpl: noSleep });
    assertEqual(v2.problem?.kind, "malformed", `a negative serial should be malformed: ${JSON.stringify(v2.problem)}`);
  });

  await test("an `at` the regex admits but names no real instant — T24:00:00Z, a rolled-over Feb 30 — fails the round trip (point 3)", async () => {
    const head = armedHead();
    const hour24 = witnessDoc(head, { at: "2026-01-01T24:00:00Z" });
    const v1 = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([hour24, hour24]), sleepImpl: noSleep });
    assert(v1.problem?.kind === "malformed" && /real instant/.test(v1.problem.message), `T24:00:00Z passed: ${JSON.stringify(v1.problem)}`);
    const feb30 = witnessDoc(head, { at: "2026-02-30T12:00:00Z" });
    const v2 = await armedWitnessVerdict({ host: HOST, head, excused: false, fetchImpl: witnessFetchImpl([feb30, feb30]), sleepImpl: noSleep });
    assert(v2.problem?.kind === "malformed" && /real instant/.test(v2.problem.message), `a rolled-over Feb 30 passed: ${JSON.stringify(v2.problem)}`);
  });

  await test("serve39Host reads an armed index.json through its already-resolved witness, not as an unreachable document", () => {
    const head = armedHead();
    const armedPass = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { index: armedIndexGot(), witness: { problem: null, fetched: {}, rereadAttempted: false } }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(armedPass.status, "green", `an armed host whose witness checks out paged: ${codesOf(armedPass)}`);
    assert(armedPass.notes.some((n) => n.includes("is armed")), "the armed state left no note for the operator");

    const armedFail = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, {
        index: armedIndexGot(),
        witness: { problem: { kind: "malformed", message: "could not be read (no answer)" }, fetched: {}, rereadAttempted: true },
      }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(codesOf(armedFail), "SERVE_39_HOST_WITNESS_FAILS", "a malformed witness must redden the job");

    const armedNoWitness = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { index: armedIndexGot() }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(codesOf(armedNoWitness), "SERVE_39_HOST_WITNESS_FAILS", "an armed index with no witness resolved at all must fail closed");
  });

  await test("a witness mismatch is a note inside signed's own grace, and a failure once that grace has passed (point 5)", () => {
    const head = armedHead();
    const served = servedFrom(head, {
      index: armedIndexGot(),
      witness: { problem: { kind: "mismatch", message: "names index.sha256 0000... not signed's" }, fetched: {}, rereadAttempted: false },
    });
    const within = serve39Host({ head, headClock: HEAD_CLOCK, served, now: minutesAgo(HEAD_CLOCK, 29) });
    assertEqual(within.status, "green", `a mismatch inside grace must be a note, not a finding: ${codesOf(within)}`);
    assert(within.notes.some((n) => n.includes("index.sha256")), "the mismatch note is missing");
    const over = serve39Host({ head, headClock: HEAD_CLOCK, served, now: minutesAgo(HEAD_CLOCK, 31) });
    assertEqual(codesOf(over), "SERVE_39_HOST_WITNESS_FAILS", "a mismatch must redden the job once signed's own grace has passed");
  });

  await test("a refusal that is not exactly INV-30's armed shape is a failure, as today", () => {
    const head = armedHead();
    const missingNoStore = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { index: armedIndexGot({ cacheControl: "private, no-cache" }) }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(codesOf(missingNoStore), "SERVE_39_HOST_UNREACHABLE", "a 4xx without Cache-Control: no-store must not be read as the armed state");

    const otherError = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { index: armedIndexGot({ body: JSON.stringify({ ...ARMED_BODY, error: "something_else" }) }) }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(codesOf(otherError), "SERVE_39_HOST_UNREACHABLE", "a 4xx naming another error must not be read as the armed state");

    const noSchema = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { index: armedIndexGot({ body: JSON.stringify({ error: "unauthenticated", message: "x" }) }) }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(codesOf(noSchema), "SERVE_39_HOST_UNREACHABLE", "a refusal body with no schema member must not be read as armed (point 7)");

    const cdnHit = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { index: armedIndexGot({ age: "42" }) }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(codesOf(cdnHit), "SERVE_39_HOST_UNREACHABLE", "a CDN cache hit must not be read as the origin's own gate (point 7)");
  });

  await test("an RU refusal carrying Age: 5 is still armed: registry.knice.tech has no CDN to have cached it (point 4)", () => {
    const head = armedHead();
    const ruCdnHit = serve39Host({
      host: RU_HOST, head, headClock: HEAD_CLOCK,
      served: servedFrom(head, {
        index: armedIndexGot({ url: `https://${RU_HOST}/${SIGNED_FILES.index}`, age: "5" }),
        witness: { problem: null, fetched: {}, rereadAttempted: false },
      }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(ruCdnHit.status, "green", `an RU host's Age: 5 refusal was wrongly read as a CDN hit: ${codesOf(ruCdnHit)}`);
  });

  await test("trust.json, revocations.json and root.json are never gated, so a 4xx on one is still a failure (OD-6)", () => {
    const head = armedHead();
    for (const name of ["trust", "revocations", "root"]) {
      const v = serve39Host({
        head, headClock: HEAD_CLOCK,
        served: servedFrom(head, { [name]: armedIndexGot({ url: `${HOST_BASE}${SIGNED_FILES[name]}` }) }),
        now: minutesAgo(HEAD_CLOCK, 2),
      });
      assertEqual(codesOf(v), "SERVE_39_HOST_UNREACHABLE", `${name} took the armed exception OD-6 forbids it from taking`);
    }
  });

  await test("stats/v1/stats.json: a 200 or an armed refusal is silent; a claimed-but-malformed refusal fails; everything else not serving it is only a note (point 1)", () => {
    const head = armedHead();
    const ok200 = serve39Host({ head, headClock: HEAD_CLOCK, served: servedFrom(head), now: minutesAgo(HEAD_CLOCK, 2) });
    assertEqual(ok200.status, "green", `a 200 on stats.json paged: ${codesOf(ok200)}`);
    assert(!ok200.notes.some((n) => n.includes(STATS_PATH)), "a 200 on stats.json must be silent, not even a note");

    const armedStats = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { stats: armedIndexGot({ url: `${HOST_BASE}${STATS_PATH}` }) }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(armedStats.status, "green", `an armed refusal on stats.json paged: ${codesOf(armedStats)}`);
    assert(!armedStats.notes.some((n) => n.includes(STATS_PATH)), "an armed refusal on stats.json must be silent, not even a note");

    // SERVE-109 allows a host with no stats document at all — a 404 (never
    // served), a 500 (down) and a transport failure are all simply that, and
    // none of them may fail the job; each is a note, not a finding.
    const notServing = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { stats: { ok: false, url: `${HOST_BASE}${STATS_PATH}`, status: 404, body: null, error: "HTTP 404" } }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(notServing.status, "green", `a 404 on stats.json (a host with no stats document) must not fail: ${codesOf(notServing)}`);
    assert(notServing.notes.some((n) => n.includes(STATS_PATH)), "a host not serving stats.json at all should still leave a note");

    const down500 = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { stats: { ok: false, url: `${HOST_BASE}${STATS_PATH}`, status: 500, body: null, error: "HTTP 500" } }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(down500.status, "green", `a 500 on stats.json must be a note, not a failure (SERVE-109 allows a host with no stats): ${codesOf(down500)}`);
    assert(down500.notes.some((n) => n.includes(STATS_PATH)), "a 500 on stats.json should still leave a note");

    const transportFailure = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { stats: { ok: false, url: `${HOST_BASE}${STATS_PATH}`, status: null, body: null, error: "getaddrinfo ENOTFOUND" } }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(transportFailure.status, "green", `a transport failure on stats.json must be a note, not a failure: ${codesOf(transportFailure)}`);

    // But a 4xx body that CLAIMS unauthenticated and gets the shape wrong is
    // a fault, not a silent absence: the gate cannot be told apart from a
    // real refusal, so it is reported exactly as an unreadable document.
    const noStoreMissing = serve39Host({
      head, headClock: HEAD_CLOCK,
      served: servedFrom(head, { stats: armedIndexGot({ url: `${HOST_BASE}${STATS_PATH}`, cacheControl: "private, no-cache" }) }),
      now: minutesAgo(HEAD_CLOCK, 2),
    });
    assertEqual(codesOf(noStoreMissing), "SERVE_39_HOST_UNREACHABLE", "an unauthenticated stats.json refusal missing no-store must fail, not just note");
  });

  await test("fetchHost also fetches stats/v1/stats.json, but only reads served.json when index.json shows INV-30's armed shape", async () => {
    const seen = [];
    const normalFetch = async (url) => { seen.push(url); return { status: 200, headers: new Map(), text: async () => "{}" }; };
    const head = armedHead();
    const served = await fetchHost({ host: HOST, fetchImpl: normalFetch, head, headClock: HEAD_CLOCK, now: HEAD_CLOCK });
    assert(!seen.some((u) => u.includes(SERVED_JSON_PATH)), "an unarmed host (every index.json read a 200) must not be read for served.json");
    assert(seen.some((u) => u.includes(STATS_PATH)), "stats/v1/stats.json must be fetched even when the host is unarmed (point 3)");
    assertEqual(seen.length, Object.keys(SIGNED_FILES).length + 1, "an unarmed host must fetch exactly the four signed documents plus stats.json");
    assertEqual(served.stats.ok, true, "a 200 on stats.json must read as ok");
  });

  await test("fetchHost resolves an armed host's witness itself, so served.witness is ready before serve39Host ever runs", async () => {
    const head = armedHead();
    const byPath = { [SERVED_JSON_PATH]: JSON.stringify(witnessDoc(head)) };
    for (const name of ["revocations", "trust", "root"]) byPath[SIGNED_FILES[name]] = head.bytes[name];
    const fetchImpl = async (url) => {
      const p = new URL(url).pathname.slice(1);
      if (p === SIGNED_FILES.index) {
        return { status: 422, headers: new Map([["cache-control", "private, no-cache, no-store"]]), text: async () => JSON.stringify(ARMED_BODY) };
      }
      return { status: 200, headers: new Map(), text: async () => byPath[p] ?? "{}" };
    };
    const served = await fetchHost({ host: HOST, fetchImpl, head, headClock: HEAD_CLOCK, now: minutesAgo(HEAD_CLOCK, 2) });
    assert(served.witness, "fetchHost did not resolve a witness for an armed host");
    assertEqual(served.witness.problem, null, `a matching witness failed inside fetchHost: ${JSON.stringify(served.witness.problem)}`);
  });

  await test("fetchHost: a mismatched witness within signed's own grace is read only once (point 2)", async () => {
    const head = armedHead();
    const badWitness = witnessDoc(head, { index: { serial: 42, sha256: "0".repeat(64) } });
    const witnessCalls = [];
    const fetchImpl = async (url) => {
      const p = new URL(url).pathname.slice(1);
      if (p === SIGNED_FILES.index) {
        return { status: 422, headers: new Map([["cache-control", "private, no-cache, no-store"]]), text: async () => JSON.stringify(ARMED_BODY) };
      }
      if (p === SERVED_JSON_PATH) {
        witnessCalls.push(url);
        return { status: 200, headers: new Map(), text: async () => JSON.stringify(badWitness) };
      }
      return { status: 200, headers: new Map(), text: async () => "{}" };
    };
    // `now` 2 minutes after HEAD_CLOCK is well inside SERVE-39's 30-minute
    // grace, so this mismatch must be read as a note, once, with no reread.
    const served = await fetchHost({ host: HOST, fetchImpl, head, headClock: HEAD_CLOCK, now: minutesAgo(HEAD_CLOCK, 2) });
    assertEqual(served.witness.problem?.kind, "mismatch", `expected a mismatch: ${JSON.stringify(served.witness.problem)}`);
    assertEqual(served.witness.rereadAttempted, false, "a mismatch within signed's own grace must not be re-read");
    assertEqual(witnessCalls.length, 1, "exactly one served.json fetch");
  });

  await test("fetchHosts threads head, headClock and now to every host, and gives each its own witness — host, excused and the clock are all load-bearing (point 2)", async () => {
    const head = armedHead();
    const goodWitness = witnessDoc(head);
    const badWitness = witnessDoc(head, { index: { serial: 42, sha256: "0".repeat(64) } });
    const witnessCallsByHost = { [HOST]: [], [RU_HOST]: [] };
    const fetchImpl = async (url) => {
      const u = new URL(url);
      const p = u.pathname.slice(1);
      if (p === SIGNED_FILES.index) {
        return { status: 422, headers: new Map([["cache-control", "private, no-cache, no-store"]]), text: async () => JSON.stringify(ARMED_BODY) };
      }
      if (p === SERVED_JSON_PATH) {
        witnessCallsByHost[u.hostname]?.push(url);
        // Each host's own witness: HOST's matches signed exactly, RU's does
        // not — so a bug that fetches the wrong host's served.json (or none
        // at all) shows up as the wrong host carrying the wrong verdict.
        const doc = u.hostname === RU_HOST ? badWitness : goodWitness;
        return { status: 200, headers: new Map(), text: async () => JSON.stringify(doc) };
      }
      return { status: 200, headers: new Map(), text: async () => "{}" };
    };
    // 2 minutes after HEAD_CLOCK is inside SERVE-39's 30-minute grace, so
    // RU's mismatch must be read as a note, once — not reread, and not
    // promoted to a finding — exactly like fetchHost's own grace case above.
    const byHost = await fetchHosts({ hosts: [HOST, RU_HOST], fetchImpl, head, headClock: HEAD_CLOCK, now: minutesAgo(HEAD_CLOCK, 2) });
    assertEqual(byHost[HOST].witness.problem, null, `${HOST}'s witness should match: ${JSON.stringify(byHost[HOST].witness.problem)}`);
    assertEqual(byHost[RU_HOST].witness.problem?.kind, "mismatch", `${RU_HOST}'s witness should mismatch: ${JSON.stringify(byHost[RU_HOST].witness.problem)}`);
    assert(witnessCallsByHost[RU_HOST].every((u) => new URL(u).hostname === RU_HOST), "a witness fetch meant for the RU host must go to the RU host's own URL");
    // Each of these, on its own, would otherwise leave this test green for
    // the wrong reason: fetchHosts dropping headClock or now (excused
    // silently becomes false, so RU's mismatch is wrongly re-read), or
    // fetchHost hard-coding `host: HOST` for the witness fetch (RU's own
    // served.json is never asked for at all).
    assertEqual(witnessCallsByHost[RU_HOST].length, 1, "a mismatch within signed's own grace must be read only once, for the RU host specifically (point 2's four mutations)");
  });

  await test("a body-read failure on a 200 propagates to the outer catch, giving ok:false, never a quiet false pass or a crash (point 2)", async () => {
    const head = armedHead();
    const relBy = {};
    for (const [name, rel] of Object.entries(SIGNED_FILES)) relBy[rel] = name;
    const throwing = async (url) => {
      const p = new URL(url).pathname.slice(1);
      if (p === SIGNED_FILES.index) return { status: 200, headers: new Map(), text: async () => { throw new Error("stream reset"); } };
      return { status: 200, headers: new Map(), text: async () => (relBy[p] ? head.bytes[relBy[p]] : "{}") };
    };
    const served = await fetchHost({ host: HOST, fetchImpl: throwing, head, headClock: HEAD_CLOCK, now: HEAD_CLOCK });
    assertEqual(served.index.ok, false, "a body-read failure on a 200 must not read as ok:true");
    assertEqual(served.index.status, null, "it must reach the outer catch, which knows no HTTP status");

    const within = serve39Host({ head, headClock: HEAD_CLOCK, served: servedFrom(head, { index: served.index }), now: minutesAgo(HEAD_CLOCK, 29) });
    assertEqual(codesOf(within), "SERVE_39_HOST_UNREACHABLE", "a body-read failure inside grace must still be reported, not swallowed as a quiet note");
    const over = serve39Host({ head, headClock: HEAD_CLOCK, served: servedFrom(head, { index: served.index }), now: minutesAgo(HEAD_CLOCK, 31) });
    assertEqual(codesOf(over), "SERVE_39_HOST_UNREACHABLE", "a body-read failure past grace must not crash reading .length off a null body");
  });

  // ── DEC-18: a second catalogue host, registry.knice.tech ───────────────────
  console.log("\nDEC-18: both catalogue hosts, each reported on its own");

  await test("CATALOGUE_HOSTS is both hosts DEC-18 means by \"the catalogue host\"", () => {
    assertEqual(CATALOGUE_HOSTS.join(","), [HOST, RU_HOST].join(","),
      "DEC-18 names registry.minice.ai and, from 2026-10-15, registry.knice.tech, and nothing else");
  });

  await test("serve39Hosts runs the unchanged byte-equality rule over each host, and reports them separately", () => {
    const head = hostHead();
    const ruStale = { ok: true, url: `https://${RU_HOST}/${SIGNED_FILES.index}`, status: 200, body: "{\"old\":true}\n", error: null };
    const servedByHost = {
      [HOST]: servedFrom(head),
      [RU_HOST]: servedFrom(head, { index: ruStale }),
    };
    const v = serve39Hosts({ head, headClock: HEAD_CLOCK, servedByHost, now: minutesAgo(HEAD_CLOCK, 31) });
    assertEqual(codesOf(v), "SERVE_39_HOST_DRIFT_RU",
      "the primary host served signed's bytes and the RU host drifted, so only the RU-suffixed code fired");
    assert(v.notes.some((n) => n.startsWith(HOST)), "the primary host's own note is missing");
    assert(v.notes.some((n) => n.startsWith(RU_HOST)), "the RU host's own note is missing");

    // Swap which host drifts: the primary host's code is unsuffixed, exactly
    // as it was before DEC-18 added a second host (byte-equality rule kept).
    const swapped = serve39Hosts({
      head, headClock: HEAD_CLOCK,
      servedByHost: { [HOST]: servedFrom(head, { index: ruStale }), [RU_HOST]: servedFrom(head) },
      now: minutesAgo(HEAD_CLOCK, 31),
    });
    assertEqual(codesOf(swapped), "SERVE_39_HOST_DRIFT", "the primary host's code gained a suffix it never had before");

    // Neither host drifting is green over both, and "no signed branch" is one
    // finding, not one per host.
    const clean = serve39Hosts({ head, headClock: HEAD_CLOCK, servedByHost: { [HOST]: servedFrom(head), [RU_HOST]: servedFrom(head) }, now: minutesAgo(HEAD_CLOCK, 600) });
    assertEqual(clean.status, "green", `both hosts serving signed's bytes paged: ${codesOf(clean)}`);
    const noBranch = serve39Hosts({ head: { present: false, reason: "no signed", sha: null, bytes: {}, documents: {} }, headClock: null, servedByHost: {}, now: HEAD_CLOCK });
    assertEqual(codesOf(noBranch), "SERVE_39_NO_SIGNED_BRANCH", "no signed branch is one finding over both hosts, not two");
  });

  await test("fetchHost takes a host, and reads Age/Cache-Control off a 200", async () => {
    const seen = [];
    const fetchImpl = async (url) => {
      seen.push(url);
      return {
        status: 200,
        headers: new Map([["age", "300"], ["cache-control", "public, max-age=120"]]),
        text: async () => "{}",
      };
    };
    const served = await fetchHost({ host: RU_HOST, fetchImpl });
    assert(seen.every((u) => new URL(u).hostname === RU_HOST), "fetchHost asked a host other than the one it was given");
    assertEqual(served.index.age, "300", "the Age header was not read");
    assertEqual(served.index.cacheControl, "public, max-age=120", "the Cache-Control header was not read");
    const both = await fetchHosts({ hosts: [HOST, RU_HOST], fetchImpl });
    assert(HOST in both && RU_HOST in both, "fetchHosts did not cover every host it was given");
  });

  // ── DEC-18: a CDN's cache MUST NOT keep a copy past the origin's max-age ───
  console.log("\nDEC-18: Age vs max-age, a warning until AGE_OVER_MAX_AGE_IS_FATAL promotes it");

  const ageServed = (age, cacheControl) => ({
    index: { ok: true, url: `${HOST_BASE}${SIGNED_FILES.index}`, status: 200, body: "x", error: null, age, cacheControl },
  });

  await test("an Age past max-age plus the 30s grace is a warning today, and promotable by one constant", () => {
    assertEqual(AGE_OVER_MAX_AGE_IS_FATAL, false, "flip this on only by editing host-vs-signed.mjs, not by a test override");
    const within = hostAgeVerdict({ host: HOST, served: ageServed(100, "max-age=90") });
    assertEqual(within.status, "green", "Age 100s against max-age 90s is inside the 30s grace");
    const over = hostAgeVerdict({ host: HOST, served: ageServed(1264, "max-age=300") });
    assertEqual(over.status, "green", "a warning-level finding must not fail the job while AGE_OVER_MAX_AGE_IS_FATAL is false");
    assert(over.notes.some((n) => n.includes("WARN") && n.includes("SERVE_39_HOST_AGE_OVER_MAX_AGE")),
      "the over-grace case left no named, grep-able trace for the promotion constant to find");
  });

  await test("Age or max-age that cannot be read is a note, not a finding: a direct-served host may send neither", () => {
    const noHeaders = hostAgeVerdict({ host: RU_HOST, served: ageServed(null, null) });
    assertEqual(noHeaders.status, "green", "an absent Age/max-age on a direct-served host paged");
    assert(noHeaders.notes.some((n) => n.includes("no readable Age/max-age")), "the reason nothing was compared is missing");
    const unreached = hostAgeVerdict({ host: HOST, served: { index: { ok: false, url: "x", status: 404, body: null, error: "HTTP 404" } } });
    assertEqual(unreached.status, "green", "a host serve39Host already reports unreachable must not ALSO get an age finding");
  });

  await test("hostAgeVerdicts covers every catalogue host, each reported on its own", () => {
    const v = hostAgeVerdicts({
      hosts: [HOST, RU_HOST],
      servedByHost: { [HOST]: ageServed(1264, "max-age=300"), [RU_HOST]: ageServed(50, "max-age=60") },
    });
    assertEqual(v.status, "green", "the over-grace host's warning must not redden the merged verdict either");
    assert(v.notes.some((n) => n.includes(HOST)) && v.notes.some((n) => n.includes(RU_HOST)), "one of the two hosts left no note");
  });

  // The path probes, through a `fetchImpl` answering from a fixture map: the
  // base is never a fixture's, because the base is exactly what M-12 fixes.
  const fixtureHost = (servedPaths) => {
    const asked = [];
    const fetchImpl = async (url, init) => {
      asked.push({ url, init });
      const u = new URL(url);
      const p = u.pathname.slice(1);
      if (servedPaths[p]) return { status: servedPaths[p], ok: servedPaths[p] < 300, headers: new Map(), text: async () => "x" };
      return { status: 404, ok: false, headers: new Map(), text: async () => "" };
    };
    return { asked, fetchImpl };
  };

  await test("SERVE-52's list holds eleven or more distinct names, and a real artifact's name at four prefixes", () => {
    assert(new Set(EXTRA_PATHS).size === EXTRA_PATHS.length, "EXTRA_PATHS repeats a name");
    assert(EXTRA_PATHS.length >= EXTRA_PATHS_FLOOR && EXTRA_PATHS_FLOOR >= 11,
      `EXTRA_PATHS holds ${EXTRA_PATHS.length} names and the plan's floor is eleven`);
    assert(EXTRA_PATHS.filter((p) => p.startsWith("registry/v1/")).length >= 5, "SERVE-52's half of the list is thin");
    assert(EXTRA_PATHS.filter((p) => p.endsWith(".astraplugin")).length >= 4, "INV-40's half of the list is thin");
    const index = { signed: { plugins: [
      { id: "b", releases: [{ artifacts: { "linux-x64": { filename: "b-1.0.0-linux-x64.astraplugin" } } }] },
      { id: "a", releases: [{ artifacts: { "linux-x64": { filename: "../evil.astraplugin" }, "windows-x64": { filename: "a-1.0.0-windows-x64.astraplugin" } } }] },
    ] } };
    assertEqual(artifactNameFrom(index), "a-1.0.0-windows-x64.astraplugin",
      "the first plain bundle name, sorted; a name with a slash is the catalogue's text and is never a path here");
    const paths = probePaths(artifactNameFrom(index));
    for (const prefix of ["", "plugins/", "download/", "releases/"]) {
      assert(paths.includes(`${prefix}a-1.0.0-windows-x64.astraplugin`), `the artifact name is not probed under /${prefix}`);
    }
    assertEqual(probePaths("../evil.astraplugin").length, EXTRA_PATHS.length, "a traversal name was added to the probes");
    assertEqual(artifactNameFrom({ signed: { plugins: [] } }), null, "an empty catalogue yields a name");
  });

  await test("a fixture host serving registry/v1/extra.json, or an .astraplugin, fails naming the path", async () => {
    const paths = probePaths("a-1.0.0-linux-x64.astraplugin");
    const clean = fixtureHost({});
    const ok = await probeExtraPaths({ paths, fetchImpl: clean.fetchImpl });
    assertEqual(extraPathVerdict({ probes: ok }).status, "green", "a host serving none of the names paged");
    assertEqual(clean.asked.length, paths.length, "not every name was asked");
    assert(clean.asked.every((a) => new URL(a.url).hostname === HOST && a.init.redirect === "manual"),
      "a probe went somewhere other than the catalogue host, or followed a redirect");

    const extra = await probeExtraPaths({ paths, fetchImpl: fixtureHost({ "registry/v1/extra.json": 200 }).fetchImpl });
    const v1 = extraPathVerdict({ probes: extra });
    assertEqual(codesOf(v1), "SERVE_52_HOST_SERVES_EXTRA", "an extra document under registry/v1/ went unseen");
    assert(v1.findings[0].message.includes("registry/v1/extra.json"), "the finding does not name the path");

    const bundle = await probeExtraPaths({ paths, fetchImpl: fixtureHost({ "download/a-1.0.0-linux-x64.astraplugin": 200 }).fetchImpl });
    assertEqual(codesOf(extraPathVerdict({ probes: bundle })), "INV_40_HOST_SERVES_ARTIFACT", "a mirrored bundle went unseen");
    const pointed = await probeExtraPaths({ paths, fetchImpl: fixtureHost({ "plugin.astraplugin": 302 }).fetchImpl });
    assertEqual(codesOf(extraPathVerdict({ probes: pointed })), "INV_40_HOST_SERVES_ARTIFACT",
      "a redirect to a bundle is the host pointing at it, and INV-40 says serve or mirror");
  });

  await test("the path list refuses every target but registry.minice.ai through the CDN", async () => {
    // Watched failing by deleting the base check in probeExtraPaths: this
    // call then sends all seventeen names to the fixture origin.
    const origin = fixtureHost({});
    for (const base of ["http://127.0.0.1:8080/", "https://203.0.113.7/", "https://registry.minice.ai.evil.invalid/", "http://registry.minice.ai/"]) {
      let refused = null;
      try {
        await probeExtraPaths({ paths: EXTRA_PATHS, base, fetchImpl: origin.fetchImpl });
      } catch (e) {
        refused = e;
      }
      assert(refused && /M-12/.test(refused.message), `the list ran against ${base}`);
    }
    assertEqual(origin.asked.length, 0, `${origin.asked.length} probe(s) reached a refused target before the refusal`);
    let steered = null;
    try {
      await probeExtraPaths({ paths: ["//127.0.0.1/x.astraplugin"], fetchImpl: origin.fetchImpl });
    } catch (e) {
      steered = e;
    }
    assert(steered && /refusing/.test(steered.message), "a path that resolves to another host was sent");
    assertEqual(origin.asked.length, 0, "a steered path reached the fixture");
  });

  // ── SERVE-90 ───────────────────────────────────────────────────────────────
  console.log("\nSERVE-90: every `signed` commit shown to be a signer run's");

  const NOW = "2026-09-19T12:00:00Z";
  const commitOf = ({ sha, minutesOld = 10, run = "77", source = "b".repeat(40) }) => ({
    sha,
    committed_at: new Date(Date.parse(NOW) - minutesOld * 60000).toISOString(),
    trailers: {
      "Source-Commit": source,
      Run: `https://github.com/${REPO}/actions/runs/${run}`,
      Signer: "sign.yml",
    },
  });
  const ancestry = { reachableFromMain: () => true, descendsFrom: () => true };

  await test("a hand-pushed commit that copied a real run's trailers fails: the receipt names the other commit", () => {
    // RC-R1-5's first canary. Everything about the forged commit is real — the
    // trailers are a working run's, the documents can be lifted from the
    // branch's own history — and the one thing the forger cannot produce is an
    // artifact named after a commit they made after the run finished.
    //
    // ── what this check does NOT hold, stated because it looks as if it does ──
    //
    // The artifact lists below are built by calling `receiptName`, the same
    // function `provenance` calls, so the SPELLING of the receipt is not under
    // test here and cannot be: measured 2026-09-22, `signed-commit-${sha}` was
    // renamed to `signed_commit_${sha}` in tools/served-set/provenance.mjs and
    // every check in this module stayed green, because both sides moved
    // together. What IS under test is the relationship the name states — a
    // receipt that names the OTHER commit is refused — and that is real: the
    // honest commit passes and the forged one fails on the same run's
    // artifacts.
    //
    // The spelling is a coupling to `.github/workflows/sign.yml`, which is what
    // uploads the receipt, and it IS enforced — by `the receipt sign.yml
    // uploads is the artifact SERVE-90 looks for` in bot/tests/workflows.test.mjs,
    // run by bot-tests.yml and ingest.yml. Re-measured under the same rename on
    // 2026-09-22: that suite goes red with "sign.yml uploads the receipt under a
    // name provenance.mjs does not look for". So this is a BOUNDARY of
    // tools/selftest.mjs and not an unenforced coupling, and the honest repair
    // is this pointer rather than a second copy of the assertion here: a
    // spelling pinned in this file would be pinned to a literal in this file,
    // not to the workflow that has to agree with it, which is the shape of the
    // problem and not a fix for it.
    const real = "1".repeat(40);
    const forged = "2".repeat(40);
    const runs = new Map([["77", signerRun({ artifacts: [receiptName(real)] })]]);

    const honest = provenance({ commits: [commitOf({ sha: real })], repo: REPO, runs, now: NOW, ...ancestry });
    assertEqual(honest.status, "green", `an honest commit was refused: ${codesOf(honest)}`);

    const v = provenance({ commits: [commitOf({ sha: forged })], repo: REPO, runs, now: NOW, ...ancestry });
    assertEqual(codesOf(v), "SERVE_90_NO_RECEIPT", "a commit citing somebody else's run was accepted");
  });

  await test("two `signed` commits citing one run fails, even when the older is outside the 7-day window", () => {
    // The duplicate check is over the WHOLE branch and the others are over the
    // window, and that difference is the check: a forged commit's cheapest
    // disguise is a run URL copied off a commit old enough that nothing
    // re-examines it.
    //
    // **`7 * 1440 + 60` is a literal, and the +60 is the whole point.** This
    // age used to read `(PROVENANCE_WINDOW_DAYS + 3) * 1440`, so the old commit
    // followed the constant and stayed outside whatever the window happened to
    // be. Measured 2026-09-22: PROVENANCE_WINDOW_DAYS moved 7 → 1 and this
    // check stayed green at the full suite, because a fixture computed from the
    // constant under test cannot test the constant — it proved the duplicate
    // index is wider than the window and said nothing about the window being
    // seven days.
    //
    // An hour PAST seven days pins the window's upper edge here: widen it and
    // the old commit comes into scope, `hexes` grows to two and the assertion
    // below fails by name. The lower edge is pinned in `the head is checked
    // however old it is…` further down, whose fixture puts a commit an hour
    // INSIDE seven days and requires it to be examined. It has to be pinned
    // there and not here, and the pointer is the reason: the fresh commit below
    // is `commits[0]`, and the head is in scope whatever the window says, so
    // narrowing is a thing THIS fixture is structurally unable to see.
    const old = commitOf({ sha: "3".repeat(40), minutesOld: 7 * 1440 + 60, run: "99" });
    const fresh = commitOf({ sha: "4".repeat(40), minutesOld: 5, run: "99" });
    const runs = new Map([["99", signerRun({ artifacts: [receiptName(fresh.sha), receiptName(old.sha)] })]]);
    const v = provenance({ commits: [fresh, old], repo: REPO, runs, now: NOW, ...ancestry });
    assert(codesOf(v).includes("SERVE_90_RUN_CITED_TWICE"),
      `one run made two commits and nothing said so: ${codesOf(v)}`);
    assertEqual(v.hexes.join(","), fresh.sha,
      "the older commit was EXAMINED, so the duplicate above was found inside the window and this check no longer " +
      "says anything about the case it is named for: a run URL copied off a commit nothing re-examines");
  });

  await test("a run of another workflow, another branch or an event the signer never runs on is refused", () => {
    const sha = "5".repeat(40);
    const commits = [commitOf({ sha })];
    for (const [what, run] of [
      ["another workflow", signerRun({ path: ".github/workflows/build-index.yml", artifacts: [receiptName(sha)] })],
      ["another branch", signerRun({ head_branch: "wip", artifacts: [receiptName(sha)] })],
      ["a pull request", signerRun({ event: "pull_request", artifacts: [receiptName(sha)] })],
      ["a run that is gone", { ok: false, error: "HTTP 404" }],
    ]) {
      const v = provenance({ commits, repo: REPO, runs: new Map([["77", run]]), now: NOW, ...ancestry });
      assertEqual(codesOf(v), "SERVE_90_RUN_NOT_A_SIGNER_RUN", `${what} was accepted as a signer run`);
    }
  });

  await test("a Source-Commit the run could not have read, or that `main` cannot reach, is refused", () => {
    // The Source-Commit is deliberately NOT the run's own head here: the rule
    // is "equal to, or a descendant of", and a fixture where the two are equal
    // passes through the equality half and never reaches the predicate under
    // test. It did, in the first draft, and the test was green with
    // `descendsFrom` returning false.
    const sha = "6".repeat(40);
    const commits = [commitOf({ sha, source: "c".repeat(40) })];
    const runs = new Map([["77", signerRun({ artifacts: [receiptName(sha)] })]]);

    const notDescendant = provenance({
      commits, repo: REPO, runs, now: NOW,
      reachableFromMain: () => true,
      descendsFrom: () => false,
    });
    assertEqual(codesOf(notDescendant), "SERVE_90_SOURCE_COMMIT_NOT_DESCENDANT",
      "a tree the run could not have read was accepted as the tree it signed");

    const offMain = provenance({
      commits, repo: REPO, runs, now: NOW,
      reachableFromMain: () => false,
      descendsFrom: () => true,
    });
    assertEqual(codesOf(offMain), "SERVE_90_SOURCE_COMMIT_UNREACHABLE",
      "bytes signed over a tree that is not in public history were accepted");

    // And a Source-Commit that is not a commit id at all, which no run could
    // have read. Every fixture here answers the two ancestry questions with a
    // constant, so the 40-hex rule is the only thing between this commit and a
    // pass: measured 2026-09-22, deleting it from provenance.mjs left all 317
    // checks green. (In production `git merge-base` would refuse the string and
    // the commit would fail as NOT_DESCENDANT — refused, for the wrong reason.)
    for (const [what, source] of [["missing", undefined], ["a branch name", "main"], ["an abbreviated sha", "c".repeat(12)]]) {
      const odd = commitOf({ sha });
      if (source === undefined) delete odd.trailers["Source-Commit"];
      else odd.trailers["Source-Commit"] = source;
      const v = provenance({ commits: [odd], repo: REPO, runs, now: NOW, ...ancestry });
      assertEqual(codesOf(v), "SERVE_90_SOURCE_COMMIT_UNREACHABLE", `a Source-Commit that is ${what} was accepted`);
      assert(v.findings[0].message.includes("no 40-hex `Source-Commit`"), `${what}: refused for another reason: ${v.findings[0].message}`);
    }
  });

  await test("a mirror run may write `signed`, on its own two events, with the same receipt, and may name an older commit", () => {
    // Contract ROLL-65. The mirror names the newest commit of main its list
    // covers, which can be older than the run's checkout, so the rule "the run
    // could have read it" is the signer's alone; every other proof is asked of
    // the mirror as of the signer.
    const sha = "1".repeat(40);
    const mirrorRun = (o = {}) => signerRun({ path: ".github/workflows/mirror-signed.yml", artifacts: [receiptName(sha)], ...o });
    const ask = (run, facts = {}) => codesOf(provenance({
      commits: [commitOf({ sha, source: "c".repeat(40) })], repo: REPO, runs: new Map([["77", run]]), now: NOW,
      reachableFromMain: () => true, descendsFrom: () => false, ...facts,
    }));
    assertEqual(ask(mirrorRun()), "", "a commit the mirror made was refused");
    assertEqual(ask(mirrorRun({ event: "workflow_dispatch" })), "", "a dispatched mirror run was refused");
    assertEqual(ask(mirrorRun({ event: "push" })), "SERVE_90_RUN_NOT_A_SIGNER_RUN", "the mirror does not run on a push, and one was accepted");
    assertEqual(ask(mirrorRun({ head_branch: "side" })), "SERVE_90_RUN_NOT_A_SIGNER_RUN", "a mirror run off main was accepted");
    assertEqual(ask(mirrorRun({ artifacts: [] })), "SERVE_90_NO_RECEIPT", "a mirror run without the receipt was accepted");
    assertEqual(ask(mirrorRun(), { reachableFromMain: () => false }), "SERVE_90_SOURCE_COMMIT_UNREACHABLE",
      "a mirrored set computed from a commit off main was accepted");
    assertEqual(ask(mirrorRun({ path: ".github/workflows/mirror-signed.yml.yml" })), "SERVE_90_RUN_NOT_A_SIGNER_RUN", "a third workflow was accepted");
    // The signer is still held to what its run could have read.
    assertEqual(ask(signerRun({ artifacts: [receiptName(sha)] })), "SERVE_90_SOURCE_COMMIT_NOT_DESCENDANT",
      "the signer's Source-Commit is no longer held to its run");
  });

  await test("the head is checked however old it is, and older commits fall out of the 7-day window", () => {
    // Artifacts expire, so a receipt for last year's commit is gone and a
    // check demanding one would be permanently red about history nobody can
    // re-attest. The head is the exception because the head is what is served.
    //
    // **The two ages an hour either side of seven days are the check.** This
    // fixture used to be a 400-day head and a 500-day second commit, which is
    // outside every window from one day to three hundred and ninety-nine, so it
    // told the two apart at no particular value. Measured 2026-09-22:
    // PROVENANCE_WINDOW_DAYS moved 7 → 1 and NOTHING in the whole 25-module
    // suite went red. The window was pinned only from above — widening it to
    // 600 did red this check, because the 500-day commit came into scope — and
    // narrowing was silent. Narrowing is the direction that costs coverage:
    // SERVE-90 would quietly stop examining every `signed` commit between one
    // and seven days old while this transcript stayed green.
    //
    // Now an hour INSIDE seven days must be examined and an hour OUTSIDE must
    // not, so the window cannot move a day in either direction without this
    // failing. This is the lower edge that `two signed commits citing one run…`
    // above points at; that check holds the upper edge and cannot hold this one,
    // because its fresh commit is the head and a head is never out of scope.
    const head = commitOf({ sha: "7".repeat(40), minutesOld: 400 * 1440, run: "70" });
    const justInside = commitOf({ sha: "8".repeat(40), minutesOld: 7 * 1440 - 60, run: "71" });
    const justOutside = commitOf({ sha: "e".repeat(40), minutesOld: 7 * 1440 + 60, run: "72" });
    const runs = new Map([
      // No receipt: the head is checked however old it is, so this is the one
      // finding the verdict may carry.
      ["70", signerRun({ artifacts: [] })],
      // In scope and in order, so all this commit contributes is its presence.
      ["71", signerRun({ artifacts: [receiptName(justInside.sha)] })],
      // Out of scope and broken, so a window wide enough to reach it says so
      // with a second SERVE_90_NO_RECEIPT rather than passing quietly.
      ["72", signerRun({ artifacts: [] })],
    ]);
    const v = provenance({ commits: [head, justInside, justOutside], repo: REPO, runs, now: NOW, ...ancestry });
    assertEqual(codesOf(v), "SERVE_90_NO_RECEIPT",
      "the head's receipt was not required, or a commit outside the window was asked for one");
    assertEqual(v.hexes.join(","), [head.sha, justInside.sha].join(","),
      "the window examined the wrong set. It is the head whatever its age, plus every commit younger than seven " +
      "days: an hour inside is in, an hour outside is out, and a window that is not seven days gets one of those wrong");
  });

  await test("a run URL in another repository proves nothing, and a missing one is not a pass", () => {
    assertEqual(parseRunUrl("https://github.com/o/r/actions/runs/12")?.run_id, "12", "a plain run URL");
    assertEqual(parseRunUrl("https://evil.example/o/r/actions/runs/12"), null, "a run URL off github.com");
    // Everything about this commit is in order EXCEPT the repository its run
    // URL names: the receipt is there, the run is a signer run, the ancestry
    // holds. Written any other way the test passes for another reason — the
    // first draft put no run in the table at all, so deleting the repository
    // check left the commit failing on "the run could not be read", the code
    // came out identical, and the guard was covered by nothing. Watched
    // failing by deleting the check: green, 220 passed.
    const sha = "9".repeat(40);
    const foreign = commitOf({ sha, source: "c".repeat(40) });
    foreign.trailers.Run = "https://github.com/someone/else/actions/runs/77";
    const runs = new Map([["77", signerRun({ artifacts: [receiptName(sha)] })]]);
    const v = provenance({ commits: [foreign], repo: REPO, runs, now: NOW, ...ancestry });
    assertEqual(codesOf(v), "SERVE_90_RUN_NOT_A_SIGNER_RUN", "a fork's run was accepted as this repository's");
    assert(v.findings[0].message.includes("someone/else"),
      `the refusal has to name the repository that is not ours: ${v.findings[0].message}`);

    const bare = { sha, committed_at: NOW, trailers: {} };
    const none = provenance({ commits: [bare], repo: REPO, runs: new Map(), now: NOW, ...ancestry });
    assertEqual(codesOf(none), "SERVE_90_NO_RUN_TRAILER", "a commit that says nothing was read as saying it is fine");
  });

  await test("the trailers are read off a real commit, not only off a fixture object", () => {
    // Everything above hands `provenance` objects. This is the one test that
    // asks git, because a parse that is never run against a real commit
    // message is a parse that can be wrong in exactly one way — silently, by
    // returning no trailers, which reads as `SERVE_90_NO_RUN_TRAILER` about
    // every honest commit and gets switched off.
    const t = makeTree("trailers");
    t.write("registry/v1/revocations.json", { signed: {} });
    execFileSync("git", ["-C", t.dir, "add", "-A"], { stdio: "ignore", env: fixtureEnv(t.dir) });
    execFileSync(
      "git",
      ["-C", t.dir, "commit", "-qm", "signed: the withdrawal list\n\nSource-Commit: " + "b".repeat(40) +
        "\nRun: https://github.com/" + REPO + "/actions/runs/4242\nSigner: sign.yml"],
      { stdio: "ignore", env: { ...fixtureEnv(t.dir), GIT_AUTHOR_DATE: NOW, GIT_COMMITTER_DATE: NOW } },
    );
    const [commit] = signedCommits({ root: t.dir, ref: "HEAD" });
    assertEqual(commit.trailers["Source-Commit"], "b".repeat(40), "Source-Commit did not survive the parse");
    assertEqual(parseRunUrl(commit.trailers.Run)?.run_id, "4242", "the run URL did not survive the parse");
    assertEqual(trailersOf("Run: x\nRun: y").Run, "y", "the last occurrence wins; trailers live at the end");
  });

  // ── the one verdict ────────────────────────────────────────────────────────
  console.log("\nthe one alarm the two comparisons send");

  await test("a comparison that did not report is red, never silent", () => {
    // The failure: `main-vs-signed` crashes before writing its outputs, the
    // alert job reads two empty strings, and an empty string is
    // indistinguishable from "nothing to report" unless somebody decided
    // otherwise. This is that decision.
    const { verdict: v } = composeVerdict({
      check: "served-set",
      jobs: [
        { name: "main-vs-signed", result: "failure", status: "", codes: "", hexes: "" },
        { name: "served-vs-signed", result: "success", status: "green", codes: "", hexes: "" },
      ],
      run: null,
    });
    assertEqual(v.status, "red", "a job that never reported was read as a job with nothing to say");
    assert(v.codes.includes(SILENT_JOB_CODE("main-vs-signed")), `the silent job has to be named: ${v.codes}`);
  });

  await test("a finding the channel would refuse still gets an alarm out", () => {
    // The worst outcome is not a lost detail: it is an unsendable verdict, a
    // red alert job, and no heartbeat — because the alarm step fails before
    // the heartbeat step runs, so the receiver's path goes down with the
    // channel's for a reason that is nobody's fault but this file's.
    const { verdict: v } = composeVerdict({
      check: "served-set",
      jobs: [
        { name: "main-vs-signed", result: "success", status: "red", codes: "SERVE_85_SERIAL_DRIFT not-a-code", hexes: "zz" },
        { name: "served-vs-signed", result: "success", status: "green", codes: "", hexes: "" },
      ],
      run: null,
    });
    assertEqual(v.status, "red", "a red comparison went out green");
    assert(v.codes.includes("SERVE_85_SERIAL_DRIFT"), "the real finding was dropped with the bad one");
    assert(v.codes.includes(UNRENDERABLE_CODE), "the dropped finding left no trace in the message");
    assertEqual(v.hexes, undefined, "a hex the channel refuses was passed through");
  });

  await test("two green comparisons are one green verdict the drill would not send", () => {
    const { verdict: v, problems } = composeVerdict({
      check: "served-set",
      jobs: [
        { name: "main-vs-signed", result: "success", status: "green", codes: "", hexes: "" },
        { name: "served-vs-signed", result: "success", status: "green", codes: "", hexes: "" },
      ],
      run: "https://github.com/mihailinl/astra-registry/actions/runs/12",
    });
    assertEqual(problems.join("; "), "", "the channel refused a verdict this file built");
    assertEqual(v.status, "green", "two green comparisons paged");
    assertEqual(v.codes, undefined, "a green verdict carried codes");
  });

  await test("every composer caps a list where the channel does: as many as it will send, and not one more", () => {
    // Three files write `MAX_ELEMENTS = 40` and none imports another:
    // bot/lib/alert-verdict.mjs, which REFUSES a verdict whose list is longer,
    // and the two composers that cut their lists to fit it,
    // tools/served-set/compose.mjs and tools/coverage-verdict.mjs. Measured
    // 2026-09-22: each composer's 40 moved to 41 and to 39, and all 317 checks
    // stayed green all four times. Too high and a real alarm is refused by the
    // channel and replaced by its fallback, every code in it lost; too low and
    // the fortieth finding is dropped from a message that had room for it.
    //
    // The channel's cap is READ from the channel — the longest list
    // verdictProblems accepts — rather than written here, so this compares the
    // composers with the file they have to agree with and not with a third copy.
    const codes = (n) => Array.from({ length: n }, (_, i) => `E_CAP_PROBE_${i}`);
    const hexes = (n) => Array.from({ length: n }, (_, i) => i.toString(16).padStart(40, "0"));
    let cap = 0;
    while (cap < 1000 && verdictProblems({ schema: VERDICT_SCHEMA, check: "served-set", status: "red", codes: codes(cap + 1) }).length === 0) {
      cap++;
    }
    assert(cap > 0 && cap < 1000, `the channel's list cap could not be read: it accepted ${cap}`);
    const many = cap * 2 + 5;

    const { verdict: served, problems } = composeVerdict({
      check: "served-set",
      jobs: [{ name: "main-vs-signed", result: "success", status: "red", codes: codes(many).join(" "), hexes: hexes(many).join(" ") }],
      run: null,
    });
    assertEqual(problems.join("; "), "",
      "tools/served-set/compose.mjs built a verdict the channel refuses, so what pages is the fallback and every real code is lost");
    assertEqual(served.codes?.length, cap, `tools/served-set/compose.mjs sends a different number of codes than the channel's ${cap}`);
    assertEqual(served.hexes?.length, cap, `tools/served-set/compose.mjs sends a different number of hexes than the channel's ${cap}`);

    const { verdict: coverage } = composeCoverage(
      { lines: [{ rule: "cap-probe", status: "red", codes: codes(many), ids: [], hexes: hexes(many) }], bad: [] },
      { rules: [{ name: "cap-probe", owner: "selftest", script: "none" }], run: null },
    );
    assertEqual(coverage.codes?.length, cap, `tools/coverage-verdict.mjs sends a different number of codes than the channel's ${cap}`);
    assertEqual(coverage.hexes?.length, cap, `tools/coverage-verdict.mjs sends a different number of hexes than the channel's ${cap}`);
  });

  // ── ROLL-45's runway ───────────────────────────────────────────────────────
  console.log("\nROLL-45: how much runway trust.json has left");

  // Its own clock, named apart from the SERVE-90 section's `NOW` above: these
  // fixtures measure months and that one measures minutes, and a shared
  // constant between two sections with different units is a constant somebody
  // eventually moves for one of them.
  const RUNWAY_NOW = "2026-09-19T12:00:00Z";
  const plusDays = (n) => new Date(Date.parse(RUNWAY_NOW) + n * 86400000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const trustExpiring = (when, keys = [{ key_id: "astra-index-2026a" }]) =>
    ({ signed: { schema: TRUST_SCHEMA, serial: 2, issued_at: "2026-08-19T11:00:49Z", expires_at: when, index_keys: keys } });

  await test("89 days of runway pages and 91 does not, so the ceremony is the alarm and not the outage", () => {
    // The whole value of this row is WHEN it fires. Renewal is a hand-run root
    // ceremony with a dress rehearsal in front of it (ROLL-45 fixes the
    // rehearsal at 2027-05-01 and the ceremony at 2027-06-15 for an expiry of
    // 2027-08-19), so an alarm that first speaks the week the document expires
    // is an alarm about an outage. Both sides of the boundary, because a
    // threshold asserted from one side is satisfied by a check that fires
    // always or never.
    //
    // **89 and 91 are literals, and that is the repair.** They used to read
    // `plusDays(RUNWAY_DAYS - 1)` and `plusDays(RUNWAY_DAYS + 1)`, so both
    // fixtures followed the constant wherever it went and the two numbers in
    // this check's own name were decorative. Measured 2026-09-22: RUNWAY_DAYS
    // moved 90 → 30 in tools/served-set/runway.mjs and this check stayed green.
    // The only thing that went red was the sibling below, whose `plusDays(30)`
    // happened to collide with the new value — so the threshold in ROLL-45's
    // name was pinned, in the whole suite, by an accident in another check's
    // fixture.
    //
    // Written as literals the two assertions bracket the threshold: 89 must
    // alarm, so RUNWAY_DAYS > 89, and 91 must not, so RUNWAY_DAYS <= 91. The
    // assertEqual closes the one day of slack a two-sided bracket leaves — not
    // as a restatement of the constant but because ROLL-45's runbook table
    // quotes 90 to an operator scheduling a root ceremony, and a reader of that
    // table is entitled to have the code agree with it to the day.
    assertEqual(RUNWAY_DAYS, 90,
      "ROLL-45's runway is 90 days and this check's name says 89 and 91 about it; the runbook quotes 90 too, so " +
      "moving the constant is moving a date somebody has already put in a calendar");

    const near = runwayVerdict({ documents: [{ where: "main", doc: trustExpiring(plusDays(89)) }], now: RUNWAY_NOW });
    assertEqual(near.status, "red", "89 days of runway did not alarm");
    assertEqual(codesOf(near), "ROLL_45_TRUST_EXPIRES_SOON", "the wrong code reached the channel");

    const far = runwayVerdict({ documents: [{ where: "main", doc: trustExpiring(plusDays(91)) }], now: RUNWAY_NOW });
    assertEqual(far.status, "green", "91 days of runway alarmed, which is the shape of an alarm nobody reads");
    assert(far.notes.join(" ").includes("days out"), "a green runway says nothing about how long is left");

    // And the document this repository actually carries, at the same clock the
    // job will use. A fixture-only threshold is a threshold nothing measures.
    const real = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, SIGNED_FILES.trust), "utf8"));
    const live = runwayVerdict({ documents: [{ where: `main:${SIGNED_FILES.trust}`, doc: real }], now: new Date().toISOString() });
    assertEqual(live.status, "green",
      `registry/v1/trust.json is inside ROLL-45's ${RUNWAY_DAYS}-day runway NOW: ${live.findings.map((f) => f.message).join("; ")}`);
  });

  await test("an index key's not_after is the same ceremony under another name, and is watched too", () => {
    // ROLL-45's renewal batches a `not_after` for `astra-index-2026a`, which
    // the key does not carry today. Without this the requirement's own commit
    // would silently narrow what is watched: the envelope would still say
    // 2027-08-19 while the key signing every catalogue under it went dead
    // months earlier, and nothing would have said so.
    //
    // The `plusDays(30)` below is a key comfortably inside a 90-day runway and
    // nothing more. Until 2026-09-22 it was also, by accident, the only thing
    // in the whole suite that pinned RUNWAY_DAYS — the check above computed
    // both its fixtures from the constant, so moving 90 to 30 reddened this
    // row and not the one named for the number. That is fixed above, where it
    // belongs; do not read 30 here as a threshold, and do not rewrite it as
    // an expression of RUNWAY_DAYS, which is how the check above came to be
    // unable to see its own constant move.
    const doc = trustExpiring(plusDays(400), [{ key_id: "astra-index-2026a", not_after: plusDays(30) }]);
    const v = runwayVerdict({ documents: [{ where: "main", doc }], now: RUNWAY_NOW });
    assertEqual(v.status, "red", "a key that lapses in 30 days passed because the envelope was far from expiry");
    assertEqual(codesOf(v), "ROLL_45_INDEX_KEY_EXPIRES_SOON", "the finding did not name the key's own window");
    assert(v.findings[0].message.includes("astra-index-2026a"), "the operator is not told which key");
  });

  await test("an expiry nothing can read is the fault, and an empty set is never a clean bill of health", () => {
    for (const [what, doc] of [
      ["no expires_at", trustExpiring(undefined)],
      ["a date that is not an instant", trustExpiring("soon")],
      ["no signed member", { signatures: [] }],
      // The fourth expiry this rule reads, and until 2026-09-22 the only one no
      // fixture carried: an index key's own `not_after`. The sibling check above
      // asks only a READABLE one. Measured that day, dropping the unreadable
      // branch from runway.mjs left all 317 checks green — a key whose lapse
      // date nobody can parse went unwatched while the envelope said 400 days.
      ["an index key's not_after that is not an instant",
        trustExpiring(plusDays(400), [{ key_id: "astra-index-2026a", not_after: "soon" }])],
    ]) {
      const v = runwayVerdict({ documents: [{ where: "main", doc }], now: RUNWAY_NOW });
      assertEqual(v.status, "red", `${what} was read as a healthy runway`);
      assertEqual(codesOf(v), "ROLL_45_TRUST_UNREADABLE", `${what} reported the wrong code`);
    }
    // The floor ROLL-44 asks every set-enumerating check for: this rule is a
    // loop, and a loop over nothing is green.
    const empty = runwayVerdict({ documents: [], now: RUNWAY_NOW });
    assertEqual(empty.status, "red", "no trust document at all was reported as nothing to report");
    assertEqual(codesOf(empty), "ROLL_45_NO_TRUST_DOCUMENT", "an empty population reported the wrong code");
  });

  await test("every comparison job in served-set.yml is named to the alarm, wired to it, and one check.mjs can run", () => {
    // The third job is the reason this exists. `compose.mjs` reports a job
    // named in `ASTRA_SERVED_SET_JOBS` with no variables as one that did not
    // report, which is red — but the converse is silent: a job added to the
    // workflow and forgotten in that list, or in the alert job's `needs`,
    // contributes nothing to the verdict, and the alarm goes out GREEN while
    // one comparison is red in a tab nobody has open. Line-oriented, the way
    // bot/tests/workflows.test.mjs reads workflows, because this repository
    // has no YAML parser and this rule must run when a lockfile is being
    // argued about.
    const src = fs.readFileSync(path.join(REPO_ROOT, ".github/workflows/served-set.yml"), "utf8");
    const lines = src.split("\n");
    const at = lines.findIndex((l) => /^jobs:\s*$/.test(l));
    assert(at >= 0, "served-set.yml has no `jobs:` key, so every assertion below would be about an empty list");
    const jobNames = [];
    for (let i = at + 1; i < lines.length; i++) {
      if (/^\S/.test(lines[i])) break;
      const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(lines[i]);
      if (m) jobNames.push(m[1]);
    }
    // "Broken, not smaller" is a claim about the workflow's SIZE, and until
    // 2026-09-22 it was held by the literal 3, against a workflow of four
    // jobs: three comparisons and the alert. Measured that day: deleting the trust-runway job from served-set.yml consistently
    // (the job, its `needs` entry, its ASTRA_SERVED_SET_JOBS word and its four
    // mappings) left three jobs, satisfied `>= 3`, and all 317 checks stayed
    // green while ROLL-45's alarm stopped running; so did adding a job to
    // check.mjs's JOBS that no workflow runs. The size the workflow must not
    // fall below is the set of comparisons tools/served-set/check.mjs can run,
    // and that is what it is now held to, in both directions, below.
    const runnable = Object.keys(JOBS).sort();
    assert(runnable.length >= 1, "tools/served-set/check.mjs's JOBS names no comparison, so there is nothing to hold the workflow to");
    assert(jobNames.length > runnable.length,
      `the walk found ${jobNames.length} job(s) in served-set.yml, fewer than check.mjs's ${runnable.length} comparisons and ` +
      "the alert; it is broken, or the workflow is smaller than what it has to run");

    const declared = /ASTRA_SERVED_SET_JOBS:\s*(.+)/.exec(src)?.[1].trim().split(/\s+/) ?? [];
    // R4 (2026-10-29): the alert job's two secret-less neighbours, which move
    // its once-per-state memory, compare nothing.
    const comparisons = jobNames.filter((n) => !["alert", "alert-state", "alert-save"].includes(n));
    assertEqual(comparisons.slice().sort().join(" "), declared.slice().sort().join(" "),
      "the jobs in served-set.yml and the jobs ASTRA_SERVED_SET_JOBS names are not the same set, so a comparison " +
      "either pages for nothing or reports into nothing");
    assertEqual(comparisons.slice().sort().join(" "), runnable.join(" "),
      "the comparisons served-set.yml runs are not the comparisons tools/served-set/check.mjs can run: one that " +
      "check.mjs knows and no job runs is an alarm that is never raised, and nothing else would say so");

    const needs = /^\s+needs:\s*\[(.+)\]\s*$/m.exec(src)?.[1].split(",").map((s) => s.trim()) ?? [];
    for (const name of declared) {
      assert(needs.includes(name), `the alert job does not wait for ${name}, so its result may not be read at all`);
      assert(Object.keys(JOBS).includes(name),
        `served-set.yml names a job \`${name}\` that tools/served-set/check.mjs cannot run`);
      const stem = name.toUpperCase().replaceAll("-", "_");
      for (const part of ["RESULT", "STATUS", "CODES", "HEXES"]) {
        assert(src.includes(`${stem}_${part}:`), `the alert job maps no ${stem}_${part}, so ${name} reports nothing`);
      }
    }

    // And the mapping the workflow writes is the one compose.mjs reads: the
    // two agree on the env-var spelling here rather than at 3 a.m.
    const env = { ASTRA_SERVED_SET_JOBS: declared.join(" ") };
    for (const name of declared) {
      const stem = name.toUpperCase().replaceAll("-", "_");
      env[`${stem}_RESULT`] = "success";
      env[`${stem}_STATUS`] = "green";
    }
    const jobs = jobsFromEnv(env);
    assertEqual(jobs.length, declared.length, "compose.mjs read a different number of jobs than the workflow declares");
    assertEqual(jobs.filter((j) => j.status === "green").length, declared.length,
      "compose.mjs could not find a status for every job the workflow declares; the env-var spellings differ");
  });
}
