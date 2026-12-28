// The mirror of the signed set (contract ROLL-65): what it takes from a
// catalogue host, what it refuses, and the commit it makes.
//
// Every case runs `mirror()` whole, over a real git repository, the committed
// TEST keys, a fetch that answers from a map and a sleep that only counts. So
// a refusal here is the refusal the workflow would make, five tries included,
// and "commits nothing" is read off branch `signed` and not off a flag.
//
// The bad sets are each one change away from the good one the first test
// commits, and the change is made where it is named: after the witness when
// the witness is meant to disagree, before it when the host is meant to be
// serving a wrong document consistently. A witness is easy for a broken
// service to get right about the wrong bytes, so most of these cases are the
// second kind.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";

import { signIndex } from "../../bot/sign-index.mjs";
import { REVOCATIONS_SCHEMA, TRUST_SCHEMA, signEnvelope } from "../../bot/lib/sign.mjs";
import { buildCatalogue } from "../build-index.mjs";
import { catalogueStringify, stableStringify } from "../lib/canonical.mjs";
import { REPO_ROOT } from "../lib/sources.mjs";
import { fixtureEnv } from "../lib/git-env.mjs";
import { DECIDE_CODES, OLDEST_CLIENTS_KEY_ID } from "../served-set/mirror/decide.mjs";
import { FETCH_CODES } from "../served-set/mirror/fetch.mjs";
import { JUDGED_AGAIN, MIRROR_TRAILER, SIGNER_POLLS, TRIES, mirror, report, signerPublishingLookup } from "../served-set/mirror/run.mjs";
import { newestSite } from "../served-set/mirror/site.mjs";
import { CATALOGUE_HOSTS, SERVED_JSON_PATH } from "../served-set/catalogue-host.mjs";
import { signRevocations } from "../sign-revocations.mjs";
import { prepareDocuments, writePrepared } from "../signer/prepare.mjs";
import { buildSignedCommit, commitMessage, testRootKeys } from "../signer/run.mjs";
import { SIGNED_FILES, fetchSignedHead, headAssetFiles, readPrepared, serialsAt } from "../signer/signed.mjs";
import { trailersOf } from "../signer/trailers.mjs";
import { loadTestRoot } from "../testkeys/regenerate.mjs";
import { test, assert, assertEqual, tmp } from "./harness.mjs";

const NOW = "2026-09-20T12:00:00Z";
const sha256 = (b) => crypto.createHash("sha256").update(b).digest("hex");
const ago = (minutes) => new Date(Date.parse(NOW) - minutes * 60_000);
const at = (date) => date.toISOString().replace(".000Z", "Z");
const DAY = 24 * 60;

const [FIRST, SECOND] = CATALOGUE_HOSTS;
const SERVICE_KEY_ID = "TEST-ONLY-service-key";
const keyOf = (id) => loadTestRoot(id);
const signer = (key_id, testKey) => ({ key_id, privateKey: keyOf(testKey).privateKey });
/** The registry's key under its published id, the service's, and one nobody delegated. */
const OLDEST = signer(OLDEST_CLIENTS_KEY_ID, "TEST-ONLY-DO-NOT-TRUST-index-2026a");
const SERVICE = signer(SERVICE_KEY_ID, "TEST-ONLY-DO-NOT-TRUST-index-2026b");
const STRANGER = signer(SERVICE_KEY_ID, "TEST-ONLY-DO-NOT-TRUST-stranger");
const ROOT_KEYS = testRootKeys();

const trustDoc = (over = {}, signerId = "TEST-ONLY-DO-NOT-TRUST-root-a") => signEnvelope({
  domain: TRUST_SCHEMA,
  signed: {
    schema: TRUST_SCHEMA, serial: 3, issued_at: "2026-09-01T00:00:00Z", expires_at: "2027-09-01T00:00:00Z",
    index_keys: [
      { key_id: OLDEST.key_id, public_key: keyOf("TEST-ONLY-DO-NOT-TRUST-index-2026a").publicKeyB64 },
      { key_id: SERVICE.key_id, public_key: keyOf("TEST-ONLY-DO-NOT-TRUST-index-2026b").publicKeyB64 },
    ],
    ...over,
  },
  signers: [signer(signerId, signerId)],
});
const TRUST = Buffer.from(stableStringify(trustDoc()));
/** The same keys at the next serial: a ceremony that only renews. */
const NEWER_TRUST = Buffer.from(stableStringify(trustDoc({ serial: 4 })));
const rootDoc = (over = {}, ids = ROOT_KEYS.map((k) => k.key_id)) => Buffer.from(stableStringify({
  schema: "astra.registry.root/1", status: "provisioned",
  roots: ids.map((key_id) => {
    const { publicKeyB64: public_key } = keyOf(key_id);
    return { key_id, public_key, fingerprint_sha256: sha256(Buffer.from(public_key, "base64")) };
  }),
  ...over,
}));
const ROOT = rootDoc();

const listing = (id) => ({
  schema: "astra.registry.plugin/1", id, name: id.replace(/-/g, " "),
  summary: "A listing that exists so the catalogue is not empty.", license: "MIT", icon: "icon.png",
  source: { kind: "github", repo: `someone/${id}` }, added_at: "2026-08-10",
});
const release = (id) => ({
  schema: "astra.registry.version/1", id, version: "1.0.0", published_at: "2026-08-10T00:00:00Z",
  release: { kind: "github_release", repo: `someone/${id}`, tag: "v1.0.0" }, protocol: 1, capabilities: ["tools"],
  artifacts: { "linux-x64": {
    url: `https://github.com/someone/${id}/releases/download/v1.0.0/${id}-1.0.0-linux-x64.astraplugin`,
    filename: `${id}-1.0.0-linux-x64.astraplugin`, sha256: "a".repeat(64), size: 1234,
  } },
});
const entry = (value) => ({
  kind: "id", value, id: "ASTRA-2026-0001", severity: "high", action: "block_install",
  reason: "A fixture advisory, long enough to be a sentence a user can act on.",
});

/** The withdrawal list as one signer or two publish it. */
const listBy = (signers, { serial = 1, revocations = [], issuedAt = ago(5) } = {}) =>
  Buffer.from(stableStringify(signRevocations({ signed: { schema: REVOCATIONS_SCHEMA, serial, revocations } }, { signers, issuedAt })));

const reserialised = (bytes) => Buffer.from(JSON.stringify(JSON.parse(bytes)));

/**
 * One repository for every case: `main` with a listing at `one`, a second at
 * `two`, a commit after it that touches no listing (`three`), and a commit on
 * a branch that never merged (`side`). `origin` is the repository itself.
 */
function makeWorld() {
  const dir = path.join(tmp, "mirror");
  fs.mkdirSync(dir, { recursive: true });
  const git = (...a) =>
    execFileSync("git", ["-C", dir, ...a], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(dir) }).trimEnd();
  git("init", "-q", "-b", "main");
  git("config", "user.email", "mirror-fixture@example.invalid");
  git("config", "user.name", "mirror fixture");
  git("config", "commit.gpgsign", "false");
  git("remote", "add", "origin", dir);
  const write = (rel, bytes) => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), bytes);
  };
  const commit = (message) => { git("add", "-A"); git("commit", "-qm", message); return git("rev-parse", "HEAD"); };
  const add = (id) => {
    write(`plugins/${id}/plugin.json`, stableStringify(listing(id)));
    write(`plugins/${id}/versions/1.0.0.json`, stableStringify(release(id)));
    write(`plugins/${id}/icon.png`, Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.from(`the icon of ${id}`)]));
  };
  const built = () => {
    const sha = git("rev-parse", "HEAD");
    return { sha, ...buildCatalogue({ root: dir, serial: serialsAt({ root: dir, sha }).index }) };
  };
  write(SIGNED_FILES.trust, TRUST);
  write(SIGNED_FILES.root, ROOT);
  add("dice-roller");
  commit("a first listing");
  const one = built();
  add("second-plugin");
  commit("a second listing");
  const two = built();
  write("docs/note.md", "nothing a catalogue is made from\n");
  const three = commit("a commit no document is made from");
  // A withdrawal nobody has signed into a list yet: DEC-9 gives the list
  // serial 2 from here on, and still 1 at `three`.
  git("checkout", "-q", "-b", "withdrawn", three);
  write("tools/revocations/ASTRA-2026-0001.json", stableStringify({
    id: "ASTRA-2026-0001", published: "2026-09-10", severity: "high", action: "block_install",
    reason: "A fixture advisory, long enough to be a sentence a user can act on.", entries: [{ kind: "id", value: "dice-roller" }],
  }));
  commit("a withdrawal");
  write("docs/after.md", "main went on\n");
  const withdrawn = commit("a commit after the withdrawal");
  const late = built();
  write(SIGNED_FILES.trust, stableStringify(trustDoc({ serial: 4, index_keys: trustDoc().signed.index_keys.slice(0, 1) })));
  const unkeyed = commit("and a trust.json without the service's key");
  git("checkout", "-q", "-b", "side", three);
  write("docs/side.md", "never merged\n");
  const side = commit("a commit main never took");
  // What a root ceremony leaves on main: a trust.json no host serves yet. Kept
  // on branches of their own; `world.main` is what moves `main` onto one.
  const ceremony = (name, trust, root = ROOT) => {
    git("checkout", "-q", "-b", name, three);
    write(SIGNED_FILES.trust, trust);
    write(SIGNED_FILES.root, root);
    return commit(`a trust.json: ${name}`);
  };
  const newer = ceremony("newer", NEWER_TRUST);
  const dropped = ceremony("dropped", stableStringify(trustDoc({ serial: 4, index_keys: trustDoc().signed.index_keys.slice(0, 1) })));
  const successor = ceremony("successor", stableStringify(trustDoc({ serial: 4, index_keys: trustDoc().signed.index_keys.slice(1) })));
  const lapsed = ceremony("lapsed", stableStringify(trustDoc({ serial: 4, expires_at: "2026-09-19T00:00:00Z" })));
  const rootless = ceremony("rootless", stableStringify(trustDoc({ serial: 4 }, "TEST-ONLY-DO-NOT-TRUST-stranger")));
  const otherTrust = ceremony("other-trust", stableStringify(trustDoc({ serial: 4, schema: "astra.registry.trust/2" })));
  // And what somebody could do to root.json, which nothing signs.
  const foreignRoot = ceremony("foreign-root", NEWER_TRUST, rootDoc({}, [...ROOT_KEYS.map((k) => k.key_id), "TEST-ONLY-DO-NOT-TRUST-stranger"]));
  const otherRoot = ceremony("other-root", NEWER_TRUST, rootDoc({ schema: "astra.registry.root/2" }));
  const emptyRoot = ceremony("empty-root", NEWER_TRUST, rootDoc({}, []));
  // The first step of a rotation: a key is compiled in, and the file does not have it yet.
  const olderRoot = ceremony("older-root", NEWER_TRUST, rootDoc({}, ROOT_KEYS.slice(0, 1).map((k) => k.key_id)));
  git("checkout", "-q", "main");

  const world = { dir, git, commits: {
    one: one.sha, two: two.sha, three, withdrawn, unkeyed, side, newer, dropped, successor, lapsed, rootless, otherTrust,
    foreignRoot, otherRoot, emptyRoot, olderRoot,
  } };
  world.main = (name) => git("update-ref", "refs/heads/main", world.commits[name]);
  /** A whole set as a host serves it: the documents and assets, before any witness. */
  world.set = ({ of = "two", by = [SERVICE], issuedAt = ago(10), list = listBy([OLDEST], { issuedAt: ago(5) }), source, trust = TRUST, change = () => {}, ttlDays } = {}) => {
    const { doc: built, assets, sha } = { one, two, late }[of];
    const doc = structuredClone(built);
    change(doc.signed);
    return {
      documents: {
        index: Buffer.from(catalogueStringify(signIndex(doc, { signers: by, issuedAt, ttlDays }))),
        revocations: list, trust, root: ROOT,
      },
      assets: new Map(assets),
      source_commit: source ?? sha,
      index_source_commit: source ?? sha,
    };
  };
  /** Put a set at `signed`'s head, as a run of the signer at `source` left it: a branch of one commit, or on top of `parent`. */
  world.signed = (set, { source = world.commits.two, parent = null } = {}) => {
    const files = { ...Object.fromEntries(Object.entries(SIGNED_FILES).map(([n, rel]) => [rel, set.documents[n]])), ...Object.fromEntries(set.assets) };
    const message = commitMessage({
      documents: {}, serials: { index: 0, revocations: 0 }, alerts: [],
      source_commit: source, index_source_commit: set.index_source_commit,
    }, "https://github.com/someone/registry/actions/runs/1");
    const sha = buildSignedCommit({ root: dir, files, parent, message });
    git("update-ref", "refs/heads/signed", sha);
    return sha;
  };
  world.head = () => git("rev-parse", "refs/heads/signed");
  return world;
}

/** The witness SERVE-109 has the service write beside a set. */
const witnessOf = (set, over = {}) => {
  const named = (bytes) => ({ serial: JSON.parse(bytes).signed.serial, sha256: sha256(bytes) });
  const d = set.documents;
  return {
    schema: "astra.plugins.served/1", index: named(d.index), stats: null, trust: named(d.trust), revocations: named(d.revocations),
    root: { sha256: sha256(d.root) }, source_commit: set.source_commit, index_source_commit: set.index_source_commit,
    at: at(ago(2)), ...over,
  };
};

/** What one host answers, by path. `after` edits it once the witness is written: that is a host caught mid-switch. */
function hostOf(set, { witness = {}, without = [], after = {} } = {}) {
  const w = witnessOf(set, witness);
  for (const m of without) delete w[m];
  const answers = new Map([
    [SERVED_JSON_PATH, Buffer.from(JSON.stringify(w))],
    ...Object.entries(SIGNED_FILES).map(([name, rel]) => [rel, set.documents[name]]),
    ...set.assets,
  ]);
  for (const [rel, body] of Object.entries(after)) answers.set(rel, body);
  return answers;
}

/**
 * Run the mirror against `hosts`: a map from host to answers, or a function of
 * the try's number returning one. A body is bytes, a Response maker, or null
 * for a 404. The signer is not publishing unless the case says so.
 */
async function ask(world, hosts, over = {}) {
  const slept = [];
  const asked = [];
  const said = [];
  const fetchImpl = async (url) => {
    const u = new URL(url);
    asked.push(`${u.hostname}${u.pathname}`);
    const byHost = typeof hosts === "function" ? hosts(slept.filter((ms) => ms === 60_000).length + 1) : hosts;
    const body = byHost[u.hostname]?.get(u.pathname.slice(1)) ?? null;
    if (typeof body === "function") return body();
    return body === null ? new Response("not here", { status: 404 }) : new Response(body, { status: 200 });
  };
  const decided = await mirror({
    root: world.dir, rootKeys: ROOT_KEYS, fetchImpl, clock: () => new Date(NOW), signerPublishing: async () => null, runUrl: RUN_URL,
    sleep: async (ms) => { slept.push(ms); }, log: (l) => said.push(l), ...over,
  });
  return { decided, slept, asked, said: said.join("\n") };
}
const RUN_URL = "https://github.com/someone/registry/actions/runs/2";
const both = (answers) => ({ [FIRST]: answers, [SECOND]: answers });

export async function run() {
  console.log("\nthe mirror of the signed set (ROLL-65)");
  const world = makeWorld();

  await test("a complete set is committed byte for byte on the first try, on top of the head, and names its run and its commits", async () => {
    const before = world.signed(world.set({ of: "one", issuedAt: ago(DAY), list: listBy([OLDEST], { issuedAt: ago(DAY) }) }));
    const set = world.set({ by: [SERVICE], list: listBy([OLDEST, SERVICE]) });
    const { decided, slept, asked } = await ask(world, both(hostOf(set)));
    assertEqual(decided.action, "committed", `the good set was not mirrored: ${decided.why}`);
    assertEqual(slept.length, 0, "a good set was waited for");
    assert(asked.every((u) => u.startsWith(FIRST)), "the second host was asked although the first gave a complete set");
    const { sha } = decided;
    assertEqual(world.head(), sha, "the commit was not pushed");
    assertEqual(world.git("rev-parse", `${sha}^`), before, "the commit is not on top of the head it was judged against");

    const head = fetchSignedHead({ root: world.dir, rootKeys: ROOT_KEYS });
    assertEqual(head.verified, true, `the head it made does not verify: ${head.verify_problems.join("; ")}`);
    for (const name of Object.keys(SIGNED_FILES)) assertEqual(head.bytes[name], set.documents[name].toString("utf8"), `${name} is not the host's bytes`);
    const files = headAssetFiles({ root: world.dir, sha });
    assertEqual(Object.keys(files).sort().join(), [...set.assets.keys()].sort().join(), "the assets are not exactly the ones the catalogue names");
    assert(set.assets.size === 2 && Object.entries(files).every(([rel, b]) => b.equals(set.assets.get(rel))), "an asset is not the host's bytes");

    const { signed: _subject, ...trailers } = trailersOf(world.git("log", "-1", "--format=%B", sha));
    // Main's tip, although the witness says `two`: the list covers everything up to it.
    assertEqual(JSON.stringify(trailers), JSON.stringify({
      "Source-Commit": world.commits.three, Run: RUN_URL, Signer: MIRROR_TRAILER,
      "Index-Source-Commit": world.commits.two, "Built-From": world.commits.two,
    }), "the trailers");
    assertEqual(MIRROR_TRAILER, "mirror-signed.yml", "the trailer is the workflow's file name");

    const again = await ask(world, both(hostOf(set)));
    assertEqual(again.decided.action, "unchanged", `the same set again: ${again.decided.why}`);
    assertEqual(world.head(), sha, "a set that is already at the head was committed again");
  });

  await test("a signer run at work is waited for, and after five minutes the mirror goes on", async () => {
    const before = () => world.signed(world.set({ of: "one", issuedAt: ago(DAY) }));
    const set = hostOf(world.set());
    const start = before();
    let left = 3;
    const seen = [];
    const waited = await ask(world, both(set), { signerPublishing: async () => { seen.push(world.head()); return left-- > 0 ? "sign.yml is publishing" : null; } });
    assertEqual(waited.decided.action, "committed", `after the signer was done: ${waited.decided.why}`);
    assertEqual(waited.slept.join(), "30000,30000,30000", "the waits");
    assert(seen.length === 4 && seen.every((h) => h === start), "the branch moved while the signer was publishing");

    before();
    const long = await ask(world, both(set), { signerPublishing: async () => "sign.yml is publishing" });
    assertEqual(long.decided.action, "committed", `a signer that never ends stopped the mirror: ${long.decided.why}`);
    assertEqual(long.slept.length, SIGNER_POLLS, "polls");
    assertEqual(long.slept.reduce((n, ms) => n + ms, 0), 300_000, "five minutes in all");
    assert(long.said.includes("5 minutes are up"), `the log does not say that it stopped waiting: ${long.said}`);
    // Not knowing is not the same as nobody being there, and is waited for alike.
    before();
    const blind = await ask(world, both(set), { signerPublishing: async () => { throw new Error("HTTP 502"); } });
    assertEqual(`${blind.decided.action} ${blind.slept.length}`, `committed ${SIGNER_POLLS}`, "an answer nobody could read");

    // A set that needs no commit needs no turn either.
    world.signed(world.set());
    const idle = await ask(world, both(set), { signerPublishing: async () => { throw new Error("asked"); } });
    assertEqual(`${idle.decided.action} ${idle.slept.length}`, "unchanged 0", `a set already at the head waited for the signer: ${idle.decided.why}`);
  });

  /** The Actions API over one run of sign.yml, whose jobs `jobs()` lists now. */
  const actions = (jobs, { status = 200, run = "in_progress" } = {}) => {
    const asked = [];
    const lookup = signerPublishingLookup({ repo: "someone/registry", token: "t", fetchImpl: async (url) => {
      const u = new URL(url);
      asked.push(u.pathname + u.search);
      const body = u.pathname.endsWith("/jobs") ? { jobs: jobs() }
        : { workflow_runs: [{ id: 8, status: "completed" }, ...(run ? [{ id: 9, status: run }] : [])] };
      return new Response(JSON.stringify(body), { status });
    } });
    return { asked, lookup };
  };
  const jobsOf = (statuses) => Object.entries(statuses).map(([name, status]) => ({ name, status }));

  await test("a run of sign.yml is waited for from the start of `prepare` to the end of `publish`, and not before or after", async () => {
    const RUN9 = "sign.yml run 9 is between its prepare and its publish";
    const first = actions(() => jobsOf({ prepare: "in_progress" }));
    assertEqual(await first.lookup(), RUN9, "prepare in progress");
    assertEqual(first.asked.join(" "),
      "/repos/someone/registry/actions/workflows/sign.yml/runs?per_page=100 /repos/someone/registry/actions/runs/9/jobs?per_page=100",
      "what it asks: the jobs of the runs that are not over");
    for (const [what, statuses, run, want] of [
      // Between the two jobs the run itself reads `queued` or `waiting` again.
      ["prepare done, publish not listed yet", { prepare: "completed" }, "queued", RUN9],
      ["publish waiting for a runner", { prepare: "completed", publish: "queued" }, "queued", RUN9],
      ["publish waiting at its environment", { prepare: "completed", publish: "waiting" }, "waiting", RUN9],
      ["publish in progress", { prepare: "completed", publish: "in_progress" }, "in_progress", RUN9],
      ["publish done and the jobs after it running", { prepare: "completed", publish: "completed", pages: "in_progress" }, "in_progress", null],
      // Some run is open nearly all the time, and one stuck in a queue would stop the mirror.
      ["a run that waits for its first runner", { prepare: "queued" }, "queued", null],
      ["a run that waits in its concurrency group", {}, "pending", null],
      ["no run that is not over", { prepare: "in_progress" }, null, null],
    ]) assertEqual(await actions(() => jobsOf(statuses), { run }).lookup(), want, what);
    for (const bad of [actions(() => [], { status: 403 }), actions(() => null)]) {
      let threw = false;
      try { await bad.lookup(); } catch { threw = true; }
      assert(threw, "an answer that lists nothing read as a signer that is not there");
    }
    // The API names a job by its `name:`, or by its key when it has none.
    const yml = fs.readFileSync(path.join(REPO_ROOT, ".github", "workflows", "sign.yml"), "utf8");
    for (const job of ["prepare", "publish"]) {
      const body = new RegExp(`^  ${job}:\\n([\\s\\S]*?)(?=^  \\S|(?![\\s\\S]))`, "m").exec(yml)?.[1];
      assert(body && !/^    name:/m.test(body), `sign.yml has no job the API would list as ${job}`);
    }
  });

  await test("a push of the mirror between the signer's prepare and its publish would drop a withdrawal, and the wait is what prevents it", async () => {
    // The two halves of sign.yml, as they are: prepare.mjs writes down the head
    // it judged against, and `readPrepared` in the publish job refuses the
    // whole artifact when that head has moved.
    const artifact = path.join(tmp, "mirror-prepared");
    const sourceCommit = world.commits.withdrawn;
    const prepare = async () => {
      const head = fetchSignedHead({ root: world.dir, rootKeys: ROOT_KEYS });
      const { list, ...gate } = await prepareDocuments({ root: world.dir, sourceCommit, head });
      writePrepared(artifact, { sourceCommit, gate, list, headSha: head.sha });
    };
    const publish = () => readPrepared(artifact, { sourceCommit, headSha: world.head() }).list;
    const old = world.set({ of: "one", issuedAt: ago(DAY), list: listBy([OLDEST], { issuedAt: ago(DAY) }) });
    const hosts = both(hostOf(world.set({ list: listBy([SERVICE]) })));
    // `prepare` builds from its checkout, which is the run's own commit.
    world.git("checkout", "-q", "--detach", sourceCommit);
    world.main("withdrawn");
    try {
      world.signed(old);
      await prepare();
      const rushed = await ask(world, hosts);
      assertEqual(rushed.decided.action, "committed", `with nobody to wait for: ${rushed.decided.why}`);
      const lost = publish();
      assert(!lost.ok && /it was judged against/.test(lost.failures[0]), `the signer took an artifact made for another head: ${lost.failures[0] ?? "ok"}`);

      const head = world.signed(old);
      await prepare();
      const steps = [
        { prepare: "in_progress" }, { prepare: "completed" }, { prepare: "completed", publish: "waiting" },
        { prepare: "completed", publish: "in_progress" }, { prepare: "completed", publish: "completed" },
      ];
      let list = null;
      const { decided } = await ask(world, hosts, {
        signerPublishing: actions(() => jobsOf(steps[0])).lookup,
        sleep: async () => {
          steps.shift();
          if (steps.length > 1) return;
          list = publish();
          const signed = listBy([OLDEST], { serial: 2, revocations: [entry("dice-roller")], issuedAt: ago(1) });
          world.signed({ ...old, documents: { ...old.documents, revocations: signed } }, { source: sourceCommit, parent: head });
        },
      });
      assert(list?.ok, `the mirror's push came first: ${list?.failures[0]}`);
      assertEqual(list.candidate.signed.revocations.length, 1, "the withdrawal in the signer's list");
      assertEqual(decided.action, "committed", `after the signer: ${decided.why}`);
      assertEqual(decided.documents.revocations.serial, 2, "the mirror put the old list back");
    } finally {
      world.main("three");
      world.git("checkout", "-q", "main");
    }
  });

  await test("a head that moves between judging and pushing is judged again, three times and no more", async () => {
    // The signer re-signs the head's own list while the mirror waits. What was
    // judged was a commit on top of a head that is gone.
    const start = () => world.signed(world.set({ of: "one", issuedAt: ago(DAY), list: listBy([OLDEST], { issuedAt: ago(DAY) }) }));
    const resigned = (n) => world.set({ of: "one", issuedAt: ago(DAY), list: listBy([OLDEST], { issuedAt: ago(DAY - n) }) });
    const host = both(hostOf(world.set({ list: listBy([SERVICE]) })));
    start();
    let turns = 0;
    let latest = null;
    const once = await ask(world, host, { signerPublishing: async () => { if (++turns === 1) latest = world.signed(resigned(1)); return null; } });
    assertEqual(once.decided.action, "committed", `one move: ${once.decided.why}`);
    assertEqual(world.git("rev-parse", "refs/heads/signed^"), latest, "the commit is not on top of the head that won");
    assert(once.decided.files[SIGNED_FILES.revocations].equals(resigned(1).documents.revocations), "the signer's newer list was put back");

    start();
    turns = 0;
    const always = await ask(world, host, { signerPublishing: async () => { latest = world.signed(resigned(++turns)); return null; } });
    assertEqual(always.decided.code, DECIDE_CODES.moved, `a head that never stands still: ${always.decided.action}`);
    assertEqual(turns, JUDGED_AGAIN + 1, "how often it was judged");
    assertEqual(world.head(), latest, "the winner's commit is gone from `signed`");

    // What the new head already has is not put over it on the strength of the old one.
    start();
    const beaten = await ask(world, host, { signerPublishing: async () => { latest = world.signed(world.set({ by: [OLDEST], issuedAt: ago(1) })); return null; } });
    assertEqual(beaten.decided.action, "unchanged", `the signer was quicker with the same catalogue: ${beaten.decided.why}`);
    assertEqual(world.head(), latest, "its commit was replaced");
  });

  await test("a push that git refuses commits nothing over the winner", async () => {
    // The last moment there is: the head was read, it had not moved, and the
    // signer pushes before this push arrives. A hook is the one thing that
    // runs in between.
    world.signed(world.set({ of: "one", issuedAt: ago(DAY) }));
    const winner = world.signed(world.set({ of: "one", issuedAt: ago(60) }));
    world.signed(world.set({ of: "one", issuedAt: ago(DAY) }));
    const hook = path.join(world.dir, ".git", "hooks", "pre-push");
    fs.mkdirSync(path.dirname(hook), { recursive: true });
    fs.writeFileSync(hook, `#!/bin/sh\ngit update-ref refs/heads/signed ${winner}\nrm -f "$0"\n`, { mode: 0o755 });
    const { decided, said } = await ask(world, both(hostOf(world.set())));
    assert(!fs.existsSync(hook), "the hook did not run, so nothing was raced");
    assert(said.includes("moved while this run waited"), `the log: ${said}`);
    assertEqual(decided.action, "committed", `the second push: ${decided.why}`);
    assertEqual(world.git("rev-parse", "refs/heads/signed^"), winner, "the winner's commit is gone from `signed`");
  });

  await test("Source-Commit is the newest commit the list covers, not main's head, while a withdrawal waits to be signed", async () => {
    const start = (source) => world.signed(world.set({ of: "one", issuedAt: ago(DAY), list: listBy([OLDEST], { issuedAt: ago(DAY) }) }), { source });
    start();
    world.main("withdrawn");
    try {
      // The list, mirrored or kept, is still serial 1; the withdrawal on main makes 2.
      for (const list of [listBy([OLDEST]), listBy([SERVICE])]) {
        start();
        const { decided } = await ask(world, both(hostOf(world.set({ list }))));
        assertEqual(decided.action, "committed", `the catalogue waited for the list: ${decided.why}`);
        const source = trailersOf(world.git("log", "-1", "--format=%B", decided.sha))["Source-Commit"];
        assertEqual(source, world.commits.three, "the commit claims a withdrawal its list does not hold, or fewer than it does");
      }
      // The keys are the ones of the trust.json it is committed beside, not of
      // the one at main's tip, which delegates none that signed this catalogue.
      start();
      world.main("unkeyed");
      const beside = await ask(world, both(hostOf(world.set({ list: listBy([SERVICE]) }))));
      assertEqual(beside.decided.sourceCommit, world.commits.three, `judged by another commit's trust.json: ${beside.decided.why}`);
      world.main("withdrawn");
      // A catalogue already made from a commit after it has to wait for the list,
      const late = world.set({ of: "late", issuedAt: ago(1), list: listBy([SERVICE]) });
      start();
      const ahead = await ask(world, both(hostOf(late)));
      assertEqual(ahead.decided.code, DECIDE_CODES.source, `${ahead.decided.action}: ${ahead.decided.why}`);
      assert(/follows once the list does/.test(ahead.decided.why), ahead.decided.why);
      // and when the list holds the withdrawal, the commit is main's head again.
      late.documents.revocations = listBy([OLDEST], { serial: 2, revocations: [entry("dice-roller")], issuedAt: ago(1) });
      const whole = await ask(world, both(hostOf(late)));
      assertEqual(whole.decided.sourceCommit, world.commits.withdrawn, `with the withdrawal in the list: ${whole.decided.why}`);
    } finally {
      world.main("three");
    }
  });

  await test("a set that is not complete yet is read again from the beginning, and the third read can be the one", async () => {
    world.signed(world.set({ of: "one", issuedAt: ago(DAY) }));
    const set = world.set();
    const switching = hostOf(set, { after: { [SIGNED_FILES.index]: world.set({ of: "one" }).documents.index } });
    const { decided, slept } = await ask(world, (n) => both(n < 3 ? switching : hostOf(set)));
    assertEqual(decided.action, "committed", `the third read was not taken: ${decided.why}`);
    assertEqual(slept.join(), "60000,60000", "60 s between two reads");
  });

  await test("the second host is read when the first gives no complete set, and nothing in the set is the first's", async () => {
    world.signed(world.set({ of: "one", issuedAt: ago(DAY) }));
    const theirs = world.set({ issuedAt: ago(20), list: listBy([OLDEST], { issuedAt: ago(20) }) });
    const [lost] = theirs.assets.keys();
    const mine = world.set({ issuedAt: ago(3), list: listBy([OLDEST], { issuedAt: ago(3) }) });
    const { decided, slept, asked, said } = await ask(world, { [FIRST]: hostOf(theirs, { after: { [lost]: null } }), [SECOND]: hostOf(mine) });
    assertEqual(decided.action, "committed", `the second host's set was not taken: ${decided.why}`);
    assertEqual(slept.length, 0, "the second host waited for a second try");
    assert(said.includes(FETCH_CODES.asset) && said.includes(FIRST), `the log does not say what the first host lacked: ${said}`);
    for (const name of ["index", "revocations"]) {
      assert(decided.files[SIGNED_FILES[name]].equals(mine.documents[name]), `${name} is not the second host's`);
    }
    const wanted = [SERVED_JSON_PATH, ...Object.values(SIGNED_FILES), ...mine.assets.keys()];
    assertEqual(wanted.filter((rel) => !asked.includes(`${SECOND}/${rel}`)).join(), "", "read from the first host and used beside the second's");
    assert(world.git("log", "-1", "--format=%B", decided.sha).includes(`Mirrored from ${SECOND}`), "the commit does not name the host");
  });

  await test("a list without the oldest clients' signature is kept as it is while the catalogue moves; with it, the list moves too", async () => {
    const kept = listBy([OLDEST], { issuedAt: ago(DAY) });
    world.signed(world.set({ of: "one", issuedAt: ago(DAY), list: kept }));
    // The service's own copy, behind the head's in time and that is no matter: it is not the one committed.
    const services = await ask(world, both(hostOf(world.set({ list: listBy([SERVICE], { issuedAt: ago(DAY + 60) }) }))));
    assertEqual(services.decided.action, "committed", `the catalogue was held back by the list: ${services.decided.why}`);
    assertEqual(services.decided.moved.join(), "index", "what moved");
    assert(services.decided.files[SIGNED_FILES.revocations].equals(kept), "the list at the head was not kept byte for byte");
    assertEqual(services.decided.documents.revocations.decision, "kept", "the record's word for it");
    assertEqual(services.decided.notes.filter((n) => n.includes(OLDEST_CLIENTS_KEY_ID)).length, 1, "it is said once");
    // The same catalogue, and only a list that cannot move: nothing to commit, and still green.
    const idle = await ask(world, both(hostOf(world.set({ list: listBy([SERVICE]) }))));
    assertEqual(idle.decided.action, "unchanged", `a list that stays made a commit: ${idle.decided.moved ?? idle.decided.why}`);

    const dual = listBy([OLDEST, SERVICE], { issuedAt: ago(1) });
    const moved = await ask(world, both(hostOf(world.set({ list: dual }))));
    assertEqual(moved.decided.moved?.join(), "revocations", `the dual-signed list did not move: ${moved.decided.why}`);
    assert(moved.decided.files[SIGNED_FILES.revocations].equals(dual), "the list is not the host's bytes");
  });

  await test("a list that is not mirrored is compared with nothing: behind the head's, expired or signed by nobody, it holds nothing back", async () => {
    // It is the service's own and not the one committed, so what is wrong with
    // it is wrong for the host's clients and no reason to age the catalogue.
    const kept = listBy([OLDEST], { serial: 2, issuedAt: ago(DAY), revocations: [entry("dice-roller")] });
    world.main("withdrawn");
    try {
      for (const [what, theirs] of [
        ["a serial behind", listBy([SERVICE], { serial: 1 })],
        ["a serial main does not give", listBy([SERVICE], { serial: 40 })],
        ["expired", listBy([SERVICE], { serial: 2, issuedAt: ago(9 * DAY) })],
        ["signed by nobody we know", listBy([STRANGER], { serial: 2 })],
      ]) {
        world.signed(world.set({ of: "one", issuedAt: ago(DAY), list: kept }));
        const { decided } = await ask(world, both(hostOf(world.set({ list: theirs }))));
        assertEqual(decided.action, "committed", `${what}: ${decided.why}`);
        assertEqual(decided.moved.join(), "index", `${what}: what moved`);
        assert(decided.files[SIGNED_FILES.revocations].equals(kept), `${what}: the list at the head was not kept`);
      }
    } finally {
      world.main("three");
    }
  });

  await test("a catalogue of the head's serial issued no later is left as it is, green, and keeps its own commit and assets", async () => {
    // The signer and the service build the same catalogue from the same
    // commit, each at its own minute. Until the signer stops, either is right.
    const signers = world.set({ by: [OLDEST], issuedAt: ago(10) });
    for (const [what, theirs] of [
      ["issued earlier", world.set({ issuedAt: ago(30) })],
      ["issued in the same second", world.set({ issuedAt: ago(10) })],
      ["the signer's own, in another layout", { ...signers, documents: { ...signers.documents, index: reserialised(signers.documents.index) } }],
    ]) {
      const before = world.signed(signers);
      const { decided, slept } = await ask(world, both(hostOf({ ...theirs, index_source_commit: world.commits.one })));
      assertEqual(decided.action, "unchanged", `${what}: ${decided.why ?? decided.moved}`);
      assertEqual(`${decided.documents.index.decision} ${slept.length}`, "kept 0", `${what}: what is said about it`);
      assertEqual(world.head(), before, `${what}: \`signed\` moved`);
    }
    // A new list beside it commits the head's catalogue again, whole.
    world.signed(signers);
    const { decided } = await ask(world, both(hostOf(world.set({ issuedAt: ago(30), list: listBy([OLDEST, SERVICE], { issuedAt: ago(1) }) }))));
    assertEqual(decided.moved?.join(), "revocations", `the list alone: ${decided.why}`);
    assert(decided.files[SIGNED_FILES.index].equals(signers.documents.index), "the catalogue is not the head's");
    assertEqual(Object.keys(headAssetFiles({ root: world.dir, sha: decided.sha })).sort().join(), [...signers.assets.keys()].sort().join(), "its assets");
    assertEqual(trailersOf(world.git("log", "-1", "--format=%B", decided.sha))["Index-Source-Commit"], world.commits.two, "its commit");
  });

  await test("a head whose Source-Commit is newer than its list is not taken back: nothing moves until the list is signed again", async () => {
    // The signer carries an old list past a failed build, under that run's own
    // commit: the trailer says `withdrawn`, the list still covers `three`.
    world.main("withdrawn");
    try {
      const carried = { of: "one", issuedAt: ago(DAY), list: listBy([OLDEST], { issuedAt: ago(DAY) }) };
      const before = world.signed(world.set(carried), { source: world.commits.withdrawn });
      const { decided } = await ask(world, both(hostOf(world.set({ list: listBy([SERVICE]) }))));
      assertEqual(decided.code, DECIDE_CODES.source, `${decided.action}: ${decided.why}`);
      assert(/until the list is signed again/.test(decided.why), decided.why);
      assertEqual(world.head(), before, "`signed` moved");
      const idle = await ask(world, both(hostOf(world.set({ ...carried, list: listBy([SERVICE]) }))));
      assertEqual(idle.decided.action, "unchanged", `with nothing to move there is nothing to refuse: ${idle.decided.why ?? idle.decided.moved}`);
    } finally {
      world.main("three");
    }
  });

  await test("trust.json and root.json are main's, whatever the host serves, and the catalogue verifies under main's", async () => {
    // The day of a root ceremony: main has the new trust.json, and the host
    // goes on serving the old one until `signed` has the new. That commit is
    // this one, so a mirror that waited for the two to agree would wait for ever.
    const before = world.set({ of: "one", issuedAt: ago(DAY) });
    world.signed(before);
    world.main("newer");
    try {
      // The new trust.json alone, over a head that already has the host's catalogue.
      const alone = world.set();
      world.signed(alone);
      const only = await ask(world, both(hostOf(alone)));
      assertEqual(only.decided.moved?.join(), "trust", `a new trust.json alone made no commit: ${only.decided.action} ${only.decided.why}`);
      world.signed(before);
      const { decided } = await ask(world, both(hostOf(world.set())));
      assertEqual(decided.action, "committed", `the host's old trust.json stopped the run: ${decided.why}`);
      assertEqual(decided.moved.sort().join(), "index,trust", "what moved");
      assert(decided.files[SIGNED_FILES.trust].equals(NEWER_TRUST), "the trust.json committed is not main's");
      const head = fetchSignedHead({ root: world.dir, rootKeys: ROOT_KEYS });
      assertEqual(head.verified, true, `the set does not verify beside main's trust.json: ${head.verify_problems.join("; ")}`);
      // Whatever the host calls its trust.json and root.json, neither is taken.
      const odd = world.set({ trust: Buffer.from('{"signed":{"serial":9}}\n') });
      odd.documents.root = Buffer.from("{}\n");
      const same = await ask(world, both(hostOf(odd)));
      assertEqual(same.decided.action, "unchanged", `the host's own trust.json or root.json counted: ${same.decided.moved ?? same.decided.why}`);

      // And a trust.json on main that no client would follow stops the run, whatever the host serves.
      for (const [main, code, says] of [
        ["dropped", DECIDE_CODES.unverified, /index\.json is signed by no key main's trust\.json delegates/],
        // The service's catalogue verifies, and the list that would stay beside it does not (SERVE-95).
        ["successor", DECIDE_CODES.unverified, /revocations\.json does not verify against the trust\.json it would be committed beside/],
        ["lapsed", DECIDE_CODES.expired, /main's registry\/v1\/trust\.json: it expires at 2026-09-19/],
        ["rootless", DECIDE_CODES.unverified, /main's registry\/v1\/trust\.json: it is not signed by a root key/],
        ["otherTrust", DECIDE_CODES.main, /main's registry\/v1\/trust\.json: its schema is not astra\.registry\.trust\/1/],
        // root.json is unsigned, so it is held to its schema and to the compiled roots (SERVE-16).
        ["foreignRoot", DECIDE_CODES.main, /main's registry\/v1\/root\.json: .*publishes a root key this bot does not hold/],
        ["otherRoot", DECIDE_CODES.main, /main's registry\/v1\/root\.json: its schema is not astra\.registry\.root\/1/],
        ["emptyRoot", DECIDE_CODES.main, /main's registry\/v1\/root\.json: it names no root key/],
      ]) {
        const at = world.signed(before);
        world.main(main);
        const refused = await ask(world, both(hostOf(world.set())));
        assert(refused.decided.code === code && says.test(refused.decided.why), `main's ${main} trust.json: ${refused.decided.code ?? refused.decided.action}: ${refused.decided.why}`);
        assertEqual(world.head(), at, "`signed` moved");
      }
      world.signed(before);
      world.main("olderRoot");
      const rotating = await ask(world, both(hostOf(world.set())));
      assertEqual(rotating.decided.action, "committed", `the first step of a root rotation stopped the mirror: ${rotating.decided.why}`);
    } finally {
      world.main("three");
    }
  });

  // ── every way a set is refused ────────────────────────────────────────────
  const old = { of: "one", issuedAt: ago(DAY), list: listBy([OLDEST], { issuedAt: ago(DAY) }) };
  const good = () => world.set();
  const consistent = (change) => () => { const s = good(); change(s); return hostOf(s); };
  const list = (o, signers = [OLDEST]) => listBy(signers, o);
  const armed = () => new Response(JSON.stringify({ schema: "astra.plugins.error/1", error: "unauthenticated", message: "a ticket, please" }),
    { status: 401, headers: { "cache-control": "no-store" } });
  const [someAsset] = good().assets.keys();
  /** The good set with one document's text edited, as a host without a key can edit it: the signature still verifies. */
  const rewritten = (name, from, to, o = {}) => () => {
    const s = world.set(o);
    const text = s.documents[name].toString("utf8");
    const edited = text.replace(from, to);
    assert(edited !== text, `nothing in ${name} matches ${from}`);
    s.documents[name] = Buffer.from(edited);
    return hostOf(s);
  };
  const NUMBER = /writes a number as/;
  const CASES = [
    // The witness.
    ["a witness 16 minutes old", FETCH_CODES.witness, /16\.0 minutes before this read/, () => hostOf(good(), { witness: { at: at(ago(16)) } })],
    ["a witness from two minutes ahead", FETCH_CODES.witness, /120s ahead of this read/, () => hostOf(good(), { witness: { at: at(ago(-2)) } })],
    ["no witness", FETCH_CODES.witness, /served\.json could not be read \(HTTP 404\)/, () => hostOf(good(), { after: { [SERVED_JSON_PATH]: null } })],
    ["a witness as today's hosts write it", FETCH_CODES.partial,
      /not a complete set: trust, revocations, root, source_commit, index_source_commit missing or null/,
      () => hostOf(good(), { without: ["trust", "revocations", "root", "source_commit", "index_source_commit"] })],
    ...["trust", "revocations", "root", "source_commit", "index_source_commit"].flatMap((m) => {
      const says = new RegExp(`not a complete set: ${m} missing or null`);
      return [
        [`a witness whose ${m} is null`, FETCH_CODES.partial, says, () => hostOf(good(), { witness: { [m]: null } })],
        [`a witness without ${m}`, FETCH_CODES.partial, says, () => hostOf(good(), { without: [m] })],
      ];
    }),
    ["a witness whose commit is a branch name", FETCH_CODES.partial, /source_commit is not 40 lowercase hex/, () => hostOf(good(), { witness: { source_commit: "main" } })],
    // The bytes, against the witness and the catalogue.
    ...Object.entries(SIGNED_FILES).map(([name, rel]) => [
      `a ${name} that is not the witnessed bytes`, FETCH_CODES.document, new RegExp(`${name}\\.json is not the bytes`),
      () => hostOf(good(), { after: { [rel]: Buffer.from("{}\n") } }),
    ]),
    ["a serial the witness does not name", FETCH_CODES.document, /states serial 1, and .* names 9/,
      () => { const s = good(); return hostOf(s, { witness: { revocations: { serial: 9, sha256: sha256(s.documents.revocations) } } }); }],
    ["a catalogue behind a ticket", FETCH_CODES.document, /asks for a ticket \(INV-30\)/, () => hostOf(good(), { after: { [SIGNED_FILES.index]: armed } })],
    ["an asset that is missing", FETCH_CODES.asset, /could not be read \(HTTP 404\)/, () => hostOf(good(), { after: { [someAsset]: null } })],
    ["an asset one byte short", FETCH_CODES.asset, /bytes and its member says/, () => hostOf(good(), { after: { [someAsset]: good().assets.get(someAsset).subarray(1) } })],
    ["an asset one byte long", FETCH_CODES.asset, /more than \d+ bytes/, () => hostOf(good(), { after: { [someAsset]: Buffer.concat([good().assets.get(someAsset), Buffer.from("!")]) } })],
    ["an asset of the right size with other bytes", FETCH_CODES.asset, /does not digest to its name/,
      () => { const b = Buffer.from(good().assets.get(someAsset)); b[b.length - 1] ^= 1; return hostOf(good(), { after: { [someAsset]: b } }); }],
    // main.
    ["a catalogue's commit that is not on main", DECIDE_CODES.source, /index_source_commit [0-9a-f]{40} is not a commit on main/, consistent((s) => { s.index_source_commit = world.commits.side; })],
    ["a commit nobody has", DECIDE_CODES.source, /is not a commit on main/, consistent((s) => { s.index_source_commit = "f".repeat(40); })],
    ["a commit whose listings the catalogue was not counted from", DECIDE_CODES.catalogue, /count at the Source-Commit is/, consistent((s) => { s.index_source_commit = world.commits.one; })],
    // The signatures, the shape and the clock.
    ["a catalogue nobody trusted signed", DECIDE_CODES.unverified, /index\.json is signed by no key/, () => hostOf(world.set({ by: [STRANGER] }))],
    ["a list the oldest key signed, with a serial main gives nowhere", DECIDE_CODES.source, /no commit of main@[0-9a-f]{12} gives the withdrawal list serial 9/,
      () => hostOf(world.set({ list: list({ serial: 9 }) }))],
    ["a list the oldest key signed, that no client can read", DECIDE_CODES.malformed, /revocations\[0\] has the kind/,
      () => hostOf(world.set({ list: list({ revocations: [{ ...entry("x"), kind: "nothing" }] }) }))],
    ["an expired catalogue", DECIDE_CODES.expired, /index\.json expired at/, () => hostOf(world.set({ issuedAt: ago(31 * DAY) })), { ...old, issuedAt: ago(40 * DAY) }],
    ["an expired list", DECIDE_CODES.expired, /revocations\.json expired at/, () => hostOf(world.set({ list: list({ issuedAt: ago(8 * DAY) }) })), { ...old, list: listBy([OLDEST], { issuedAt: ago(10 * DAY) }) }],
    ["a catalogue from the future", DECIDE_CODES.malformed, /issued in the future/, () => hostOf(world.set({ issuedAt: ago(-5) }))],
    ["a catalogue the schema refuses", DECIDE_CODES.malformed, /does not validate against schema\/index-v1\.json/, () => {
      const s = good();
      const doc = JSON.parse(s.documents.index);
      delete doc.signed.plugins[0].name;
      s.documents.index = Buffer.from(catalogueStringify(signIndex(doc, { signers: [SERVICE], issuedAt: ago(10) })));
      return hostOf(s);
    }],
    // A client reads the bytes, and the signature is over the canonical form.
    ["a catalogue serial written 2.0", DECIDE_CODES.malformed, /index\.json writes a number as 2\.0,/, rewritten("index", /("serial": ?)2\b/, "$12.0")],
    ["a catalogue serial written 0.2e1", DECIDE_CODES.malformed, /index\.json writes a number as 0\.2e1,/, rewritten("index", /("serial": ?)2\b/, "$10.2e1")],
    ["an asset size written with a fraction", DECIDE_CODES.malformed, NUMBER, rewritten("index", /("icon": ?\{[^}]*"size": ?\d+)/, "$1.0")],
    ["a negative number beside what is signed", DECIDE_CODES.malformed, /writes a number as -1,/, rewritten("index", "{", '{"note": -1,')],
    ["a number past what is read exactly", DECIDE_CODES.malformed, /writes a number as 9007199254740993,/, rewritten("index", "{", '{"note": 9007199254740993,')],
    ["a list serial written 1.0", DECIDE_CODES.malformed, /revocations\.json writes a number as 1\.0,/, rewritten("revocations", /("serial": ?)1\b/, "$11.0")],
    ["a catalogue that names a member twice", DECIDE_CODES.malformed, /index\.json names a member twice/, rewritten("index", '"serial":', '"serial": 1, "serial":')],
    ["a string no client can hold", DECIDE_CODES.malformed, /index\.json: .* carries .*\(contract §0\.7\)/, rewritten("index", "{", '{"note": "\\ud800",')],
    ["a catalogue good for a day too long", DECIDE_CODES.malformed, /index\.json is good for more than its 30 days/, () => hostOf(world.set({ ttlDays: 31 }))],
    ["a list from the future", DECIDE_CODES.malformed, /revocations\.json was issued in the future/, () => hostOf(world.set({ list: list({ issuedAt: ago(-5) }) }))],
    ["a catalogue that would stay, signed by nobody we know", DECIDE_CODES.unverified, /index\.json is signed by no key/,
      () => hostOf(world.set({ by: [STRANGER], issuedAt: ago(30) })), {}],
    // The signer's own gate over somebody else's catalogue.
    ["other content under the head's serial", DECIDE_CODES.catalogue, /differs from `signed`'s head at the same serial 2 \(TRUST-28\)/,
      () => hostOf(world.set({ issuedAt: ago(1), change: (signed) => { signed.plugins[0].name = "another name than the one that was signed"; } })), {}],
    ["another record of a release that is already served", DECIDE_CODES.catalogue, /with another release record .*\(TRUST-51\)/,
      () => hostOf(world.set({ change: (signed) => {
        const { releases } = signed.plugins.find((p) => p.id === "dice-roller");
        releases[0].artifacts["linux-x64"].sha256 = "b".repeat(64);
      } }))],
    ["a trust.json on main older than the one served", DECIDE_CODES.unverified, /its serial 3 is below the 4 of the trust\.json/, () => hostOf(good()), { ...old, trust: NEWER_TRUST }],
    ["a list that names a member twice", DECIDE_CODES.malformed, /names a member twice/,
      () => hostOf(world.set({ list: Buffer.from(list({}).toString().replace('"serial":', '"serial": 1, "serial":')) }))],
    // Backwards.
    ["a lower catalogue serial", DECIDE_CODES.backwards, /index\.json is at serial \d, and `signed` holds \d/, () => hostOf(world.set({ of: "one", issuedAt: ago(1) })), {}],
    ["a higher serial that is not issued later", DECIDE_CODES.backwards, /serial 2\) was issued at .*, not after the serial 1 `signed` holds/,
      () => hostOf(good()), { of: "one", issuedAt: ago(10) }],
    ["the same serial from an older line of main", DECIDE_CODES.source, /neither equals nor descends/, () => hostOf(world.set({ issuedAt: ago(1) })), { source: "three" }],
    ["a lower list serial", DECIDE_CODES.backwards, /revocations\.json is at serial 1, and `signed` holds 2/, () => hostOf(good()), { ...old, list: list({ serial: 2, issuedAt: ago(DAY) }) }],
    ["the same list serial with a withdrawal gone", DECIDE_CODES.backwards, /drops 1 entry/, () => hostOf(good()),
      { ...old, list: list({ issuedAt: ago(DAY), revocations: [entry("dice-roller")] }) }],
  ];

  await test(`each of ${CASES.length} sets that is not the right one commits nothing, after five tries, and says why`, async () => {
    const wrong = [];
    for (const [what, code, says, answers, head = old] of CASES) {
      const before = world.signed(world.set({ ...head, ...(head.source ? { source: world.commits[head.source] } : {}) }));
      const { decided, slept } = await ask(world, both(answers()));
      if (decided.action !== "refuse") { wrong.push(`${what}: ${decided.action}`); continue; }
      if (decided.code !== code || !says.test(decided.why)) wrong.push(`${what}: refused as ${decided.code}: ${decided.why}`);
      if (slept.length !== TRIES - 1 || slept.some((ms) => ms !== 60_000)) wrong.push(`${what}: slept ${slept.join()}`);
      if (world.head() !== before) wrong.push(`${what}: \`signed\` moved`);
    }
    assertEqual(wrong.join("\n"), "", "a set was taken, or refused for another reason");
  });

  await test("the good set those cases are one change away from is taken over each of their heads", async () => {
    // Without this, a head no set could follow would pass every case above.
    for (const [what, , , , head = old] of CASES) {
      if (/older line|lower list serial|withdrawal gone|trust\.json on main older/.test(what)) continue;
      world.signed(world.set(head));
      const newer = world.set({ issuedAt: ago(0), list: list({ issuedAt: ago(0) }) });
      const { decided } = await ask(world, both(hostOf(newer)));
      assertEqual(decided.action, "committed", `over the head of "${what}": ${decided.why}`);
    }
  });

  await test("a catalogue over the size the oldest clients read is refused at one byte, not before", async () => {
    // SERVE-49, over the bytes the host signed, whatever its own ceiling is.
    const size = good().documents.index.length;
    world.signed(world.set(old));
    const over = await ask(world, both(hostOf(good())), { maxBytes: size - 1 });
    assertEqual(over.decided.code, DECIDE_CODES.catalogue, `${over.decided.action}: ${over.decided.why}`);
    const at = await ask(world, both(hostOf(good())), { maxBytes: size });
    assertEqual(at.decided.action, "committed", at.decided.why);
  });

  await test("both hosts incomplete, each in its own way, is one red run that names both", async () => {
    world.signed(world.set(old));
    const { decided, asked } = await ask(world, { [FIRST]: hostOf(good(), { witness: { at: at(ago(20)) } }), [SECOND]: new Map() });
    assertEqual(decided.action, "refuse", "a set was put together from two hosts that had none");
    assert(decided.why.includes(`${FIRST}: `) && decided.why.includes(`${SECOND}: `), `the reason: ${decided.why}`);
    assertEqual(asked.length, 2 * TRIES, "five reads of each witness, and nothing past an unusable one");
  });

  await test("a complete set that is refused is not passed over for the second host's", async () => {
    // The hosts are not two opinions to choose between: the second stands in
    // for a first that gives none. One that serves what does not verify is red.
    world.signed(world.set(old));
    const { decided, asked } = await ask(world, { [FIRST]: hostOf(world.set({ by: [STRANGER] })), [SECOND]: hostOf(good()) });
    assertEqual(decided.code, DECIDE_CODES.unverified, `${decided.action}: ${decided.why}`);
    assertEqual(asked.filter((u) => u.startsWith(SECOND)).length, 0, "the second host was asked");
  });

  await test("over a head that does not verify, the floor is its newest ancestor that does", async () => {
    // The branch only goes forward, so what a spoiled head was pushed over is still under it.
    const broken = world.set({ list: list({ serial: 7, issuedAt: ago(1) }, [STRANGER]) });
    const spoil = (floor) => world.signed(broken, { parent: world.signed(floor, { parent: world.signed(world.set(old)) }) });
    // `one` would be news to the oldest commit, and goes back from the newest that verifies.
    let before = spoil(good());
    const back = await ask(world, both(hostOf(world.set({ of: "one", issuedAt: ago(1) }))));
    assertEqual(back.decided.code, DECIDE_CODES.backwards, `an older set over a spoiled head: ${back.decided.action} ${back.decided.why}`);
    assertEqual(world.head(), before, "`signed` moved");

    // The set the floor holds, or a newer one, repairs the head, on top of it.
    for (const [what, set] of [["the floor's own set", good()], ["a newer set", world.set({ issuedAt: ago(1), list: list({ issuedAt: ago(1) }) })]]) {
      before = spoil(good());
      const { decided } = await ask(world, both(hostOf(set)));
      assertEqual(decided.action, "committed", `${what} did not repair the head: ${decided.why}`);
      assertEqual(world.git("rev-parse", `${decided.sha}^`), before, `${what}: not on top of the head`);
      assertEqual(fetchSignedHead({ root: world.dir, rootKeys: ROOT_KEYS }).verified, true, `${what}: the new head does not verify`);
      assert(headAssetFiles({ root: world.dir, sha: decided.sha })[someAsset], `${what}: its assets are gone`);
      assert(decided.notes.some((n) => /does not verify .* nothing may go back from/.test(n)), `${what}: the repair is not said`);
    }

    // No list is kept from there: the floor's can be older than a withdrawal signed since.
    before = spoil(good());
    const services = await ask(world, both(hostOf(world.set({ issuedAt: ago(1), list: list({}, [SERVICE]) }))));
    assertEqual(services.decided.code, DECIDE_CODES.unverified, `${services.decided.action}: ${services.decided.why}`);
    assertEqual(world.head(), before, "`signed` moved");

    before = world.signed(broken);
    const bare = await ask(world, both(hostOf(good())));
    assertEqual(bare.decided.code, DECIDE_CODES.noFloor, `with nothing verified under it: ${bare.decided.action} ${bare.decided.why}`);
    assertEqual(world.head(), before, "`signed` moved");
    world.git("update-ref", "-d", "refs/heads/signed");
    const none = await ask(world, both(hostOf(good())));
    assertEqual(none.decided.code, DECIDE_CODES.noHead, "the mirror made the first commit of the branch");
  });

  await test("a re-run of a run that already committed commits nothing, and is green while its commit is the head", async () => {
    // SERVE-90 finds a commit by its `Run:` trailer, and a re-run keeps the address.
    world.signed(world.set(old));
    const first = await ask(world, both(hostOf(good())));
    const newer = both(hostOf(world.set({ issuedAt: ago(1) })));
    const again = await ask(world, newer, { runAttempt: 2 });
    assertEqual(again.decided.action, "repeated", `a second commit of one run: ${again.decided.why}`);
    assertEqual(world.head(), first.decided.sha, "`signed` moved");
    assertEqual(again.asked.length, 0, "a host was asked for a set that could not be committed");

    // With another run's commit on top it can neither commit nor say that nothing is missing.
    const later = world.signed(world.set({ issuedAt: ago(5) }), { parent: first.decided.sha });
    const behind = await ask(world, newer, { runAttempt: 2 });
    assertEqual(behind.decided.code, DECIDE_CODES.repeated, `${behind.decided.action}: ${behind.decided.why}`);
    assertEqual(world.head(), later, "`signed` moved");

    // A first attempt that made nothing leaves the second everything to do.
    world.signed(world.set(old));
    const retried = await ask(world, both(hostOf(good())), { runAttempt: 2 });
    assertEqual(retried.decided.action, "committed", `a re-run after a failure: ${retried.decided.why}`);
  });

  await test("a run exits 0 only when `signed` is not behind the host, and its outputs name the commit it made", async () => {
    let outputs = 0;
    const told = (done) => {
      const file = path.join(tmp, `mirror-output-${++outputs}`);
      fs.writeFileSync(file, "");
      const kept = { file: process.env.GITHUB_OUTPUT, log: console.log, error: console.error };
      process.env.GITHUB_OUTPUT = file;
      const said = [];
      console.log = console.error = (l) => said.push(l);
      let status;
      try { status = report(done); } finally {
        console.log = kept.log; console.error = kept.error;
        if (kept.file === undefined) delete process.env.GITHUB_OUTPUT; else process.env.GITHUB_OUTPUT = kept.file;
      }
      return { answer: `${status} ${fs.readFileSync(file, "utf8")}`, said: said.join("\n") };
    };
    world.signed(world.set(old));
    const { decided } = await ask(world, both(hostOf(good())));
    assertEqual(told(decided).answer, `0 committed=true\nsigned_sha=${world.head()}\n`, "a commit");
    const again = (await ask(world, both(hostOf(good())))).decided;
    assertEqual(told(again).answer, "0 committed=false\nsigned_sha=\n", "a set that is already there");
    const rerun = (await ask(world, both(hostOf(good())), { runAttempt: 2 })).decided;
    assertEqual(told(rerun).answer, "0 committed=false\nsigned_sha=\n", "a re-run of the run that committed");
    const refused = (await ask(world, both(new Map()))).decided;
    const { answer, said } = told(refused);
    assertEqual(answer, "1 committed=false\nsigned_sha=\n", "a refusal");
    assert(said.startsWith(`::error::${FETCH_CODES.witness}: `), `the annotation: ${said}`);

    // There is nothing to aim a run at, and no run outside Actions.
    for (const [args, says] of [[["--host", "example.invalid"], "takes no argument"], [[], "runs in mirror-signed.yml alone"]]) {
      const env = Object.fromEntries(Object.entries(fixtureEnv(world.dir)).filter(([k]) => !k.startsWith("GITHUB_")));
      const r = spawnSync(process.execPath, [path.join(import.meta.dirname, "..", "served-set", "mirror", "run.mjs"), ...args], { encoding: "utf8", env });
      assert(r.status !== 0 && r.stderr.includes(says), `${args.join(" ") || "no environment"}: ${r.status} ${r.stderr}`);
    }
  });

  await test("the site a failed render falls back to is one a run on this repository's main uploaded", () => {
    const run = (o = {}) => ({ id: 5, head_branch: "main", repository_id: 1, head_repository_id: 1, ...o });
    const artifact = (id, created_at, workflow_run = run(), o = {}) => ({ id, name: "pages-site", expired: false, created_at, workflow_run, ...o });
    const best = artifact(2, "2026-09-02T00:00:00Z", run({ id: 9 }));
    assertEqual(newestSite([
      artifact(1, "2026-09-01T00:00:00Z"), best,
      // A fork's branch can be called main too, and its run is listed here.
      artifact(3, "2026-09-03T00:00:00Z", run({ head_repository_id: 2 })),
      artifact(4, "2026-09-04T00:00:00Z", run({ head_branch: "side" })),
      artifact(5, "2026-09-05T00:00:00Z", run(), { expired: true }),
      artifact(6, "2026-09-06T00:00:00Z", null),
      artifact(7, "2026-09-07T00:00:00Z", run(), { name: "pages-site-draft" }),
    ]), 9, "the run it takes the site from");
    assertEqual(newestSite([]), null, "no site at all");
  });
}
