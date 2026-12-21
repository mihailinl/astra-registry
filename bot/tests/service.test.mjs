// The service client and the bot token, against a server on 127.0.0.1.
//
//     node --test bot/tests/service.test.mjs
//
// Registry plan B-T2.5. `bot/lib/oidc.mjs` mints one token per call and masks
// it; `bot/lib/service.mjs` compiles in nine operations and decides what each
// answer means. Both land dark: no workflow calls either yet, and
// `plugins-ingest.yml`'s `claim` step still exits 1 naming this task.
//
// ── why a socket and not a recording `fetch` ────────────────────────────────
//
// Three of the rules under test are properties of HTTP itself and a function
// standing in for `fetch` cannot hold any of them:
//
//   * `redirect: "manual"` is a request option the RUNTIME honours. A stub that
//     returned `{status: 302}` would prove that this file's stub returns 302,
//     not that the fetch in `service.mjs` declines to follow it — and the whole
//     of BOT-20 is about a redirect not being followed to another host.
//   * `Retry-After` is a header, and "a stated wait is not an outage" (attack
//     m-1) turns on reading one off a real response.
//   * "the mask precedes first use" is a statement about ORDER between a line
//     written to a log and bytes leaving this process. A journal that both the
//     log and the server append to is the only way to compare them; with a
//     stub `fetch` the two events happen in the same function and the ordering
//     is the test's own arrangement rather than the code's.
//
// So the stub serves both ends: the Actions id-token endpoint at `/token` and
// the service under `/plugins/v1/`. `mintToken` runs for real against the
// first, which also means the `::add-mask::` line under test is the one the
// shipped code writes and not one the test arranged.
//
// ── the floors ─────────────────────────────────────────────────────────────
//
// The token-file comparison asserts what it FOUND before it asserts anything
// about what it found there (dev/couplings.md, "Adding a coupling", step 4): a
// filter that matched nothing would compare an empty compiled table with an
// empty expected one and pass. Nine operations and sixteen bodies, and both
// numbers are derived from the file rather than typed beside it.
//
// A third floor sits under the population itself. Comparing every member of
// sixteen bodies says nothing about the 85 published members that were in no
// body this client compiles, and the only reverse check was over the NAMES of
// bot bodies. "The population that comparison runs over" below states
// the boundary as a number, pairs the entries the file itself says render one
// fact twice, and refuses a condition published where nothing reads it.
//
// A fourth floor sits under the list of readers. An entry proven by one tool
// said nothing about a SECOND tool that started reading the same members, so
// the set of files that could is derived from the tree — and every one of them
// is either proven or excluded by name with a reason. Its floors are on the
// files the scan READ, because zero unproven readers is the healthy answer and
// a floor on what was found would fire on success.

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";

import {
  BOT_AUDIENCE,
  ENVIRONMENT,
  claimProblems,
  claimsReport,
  decodeClaims,
  mintProblems,
  mintToken,
} from "../lib/oidc.mjs";
import {
  API_BASE,
  BODIES,
  FROM_TOKEN_ONLY,
  MAX_ATTEMPTS,
  OPERATIONS,
  SHADOW_EXEMPT,
  ServiceRunFailure,
  WAKE_ACK_BODY,
  WAKE_HINT,
  W_SERVICE_UNREACHABLE,
  compiledRows,
  composeBody,
  conditionalProblems,
  createClient,
  operationProblems,
  operatorActResult,
  predicateHolds,
  splitGateItems,
  successProblems,
} from "../lib/service.mjs";
// The third kind of reader (contract 0.30.0): a tool in this repository that
// reads one entry's member table directly. Imported so the census below can
// PROVE the rule runs rather than record a name — see `TOOL_READERS`.
import {
  markerProblems as preflightMarkerProblems,
  splitTable as preflightSplitTable,
} from "../../tools/cutover-preflight.mjs";

const REPO = path.resolve(import.meta.dirname, "..", "..");
const TOKEN_FILE = path.join(REPO, "schema", "contract-tokens-v1.json");

// ───────────────────────────────────────────────────────────────────────────
// The stub
// ───────────────────────────────────────────────────────────────────────────

const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");

/** A token shaped like the runner's, with whatever claims a case needs. */
const fakeToken = (claims = {}) =>
  [
    b64u({ alg: "RS256", kid: "kid-1", typ: "JWT" }),
    b64u({
      iss: "https://token.actions.githubusercontent.com",
      aud: BOT_AUDIENCE,
      environment: ENVIRONMENT,
      job_workflow_ref: "mihailinl/astra-registry/.github/workflows/plugins-ingest.yml@refs/heads/main",
      ref: "refs/heads/main",
      event_name: "schedule",
      run_id: "17301999999",
      run_attempt: "1",
      jti: `jti-${Math.random().toString(16).slice(2)}`,
      ...claims,
    }),
    "not-a-signature",
  ].join(".");

/**
 * One server standing in for the Actions token endpoint and for the service.
 *
 * `plan(call, n)` decides what the service end answers; `n` is 1-based over
 * service calls only, so a case can make the first attempt fail and the second
 * succeed. The journal records the mask lines and the requests in one ordered
 * list, which is what "the mask precedes first use" is asserted against.
 */
function stub(plan, { tokenClaims = {} } = {}) {
  const journal = [];
  const calls = [];
  const tokens = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      if (req.url.startsWith("/token")) {
        const token = fakeToken(tokenClaims);
        tokens.push(token);
        journal.push({ kind: "mint", url: req.url });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ value: token, count: tokens.length }));
        return;
      }
      const call = {
        url: req.url,
        method: req.method,
        raw,
        authorization: req.headers.authorization ?? null,
        contentType: req.headers["content-type"] ?? null,
      };
      calls.push(call);
      journal.push({ kind: "request", url: call.url, authorization: call.authorization });
      const answer = plan(call, calls.length) ?? { status: 200, body: {} };
      const headers = { "Content-Type": "application/json", ...(answer.headers ?? {}) };
      res.writeHead(answer.status, headers);
      res.end(answer.raw ?? JSON.stringify(answer.body ?? {}));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const origin = `http://127.0.0.1:${server.address().port}`;
      resolve({
        origin,
        base: `${origin}/plugins/v1/`,
        env: {
          ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/token?api-version=2.0`,
          ACTIONS_ID_TOKEN_REQUEST_TOKEN: "the-runner-secret",
        },
        journal,
        calls,
        tokens,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

/** A `console`-shaped sink that appends to the stub's journal. */
const journalLog = (journal, errors = []) => ({
  log: (line) => journal.push({ kind: "log", line: String(line) }),
  error: (line) => {
    journal.push({ kind: "error", line: String(line) });
    errors.push(String(line));
  },
});

const ok = (body) => ({ status: 200, body });
const refusal = (error, message = "no", extra = {}, status = 503, headers = undefined) => ({
  status,
  headers,
  body: { schema: "astra.plugins.error/1", error, message, ...extra },
});

// ───────────────────────────────────────────────────────────────────────────
// The compiled tables against SCOPE-7's file
// ───────────────────────────────────────────────────────────────────────────

const tokenFile = JSON.parse(fs.readFileSync(TOKEN_FILE, "utf8"));

test("the compiled tables are internally consistent before anything compares them", () => {
  assert.deepEqual(operationProblems(), []);
  assert.equal(API_BASE, "https://api.minice.ai/plugins/v1/");
  assert.equal(BOT_AUDIENCE, "https://api.minice.ai/plugins/v1/bot");
  // The audience is a separate decision from the base and is compiled
  // separately (contract ID-34: "an opaque string that does not move if the
  // service API base moves"). It must not be DERIVED from the base here, or
  // the day the base moves the audience moves with it and no test can see it.
  assert.notEqual(BOT_AUDIENCE, `${API_BASE}bot`.replace("/bot", "bot"));
});

test("the ten workflow-keyed operations are the token file's, with a floor of 10", () => {
  const entries = tokenFile.entries.filter((e) => e.kind === "operation" && (e.emitter ?? []).includes("bot"));
  // Nine distinct operations, ten workflow-keyed rows, since contract 6.10.0
  // added `operator act result` (TRUST-48; BOT-93). Eight and nine before it.
  assert.ok(
    entries.length >= 9,
    `the token file holds ${entries.length} bot operations and there were 9 distinct ones at contract ` +
    `${tokenFile.contract_version}; a filter that matched nothing would compare two empty tables and pass`,
  );

  // Expanded the way BOT-91 keys them: an operation's `workflow` is part of it,
  // and "both (BOT-91)" is two rows. That expansion — not a list typed beside
  // it — is what makes the floor of 10 a count of something.
  const expected = [];
  for (const e of entries) {
    const w = String(e.workflow ?? "");
    const workflows = w.startsWith("both") ? ["ingest", "moderation"] : [w];
    for (const workflow of workflows) {
      expected.push({ workflow, name: e.name, method: e.method, path: e.path });
    }
  }
  expected.sort((a, b) => `${a.workflow} ${a.name}`.localeCompare(`${b.workflow} ${b.name}`));

  assert.ok(
    expected.length >= 10,
    `the token file expands to ${expected.length} workflow-keyed bot operations and the floor is 10. A floor and ` +
    "the thing it counts are two claims; if this ever fails, one of them is wrong and it is not automatically " +
    "the floor",
  );
  assert.deepEqual(compiledRows(), expected);
  assert.equal(compiledRows().length, expected.length);
});

test("the wake hint is the signer's and is in no bot workflow's table", () => {
  const entry = tokenFile.entries.find((e) => e.kind === "operation" && e.name === "wake hint");
  assert.ok(entry, "the token file records no wake hint");
  assert.equal(WAKE_HINT.method, entry.method);
  assert.equal(WAKE_HINT.path, entry.path);
  assert.equal(WAKE_HINT.token, false, "SERVE-94: the signer's wake hint carries no token");
  assert.equal((entry.emitter ?? []).includes("bot"), false, "the wake hint's emitter is the registry, not the bot");
  assert.deepEqual(compiledRows().filter((r) => r.name === "wake hint"), []);

  // §4.2 states the answer as literal bytes. The token file's wake-hint row
  // records `success_schema: null`, so the bytes are compared against the
  // SCHEMA entry — which records exactly one member — rather than against a
  // row that does not name them.
  const schema = tokenFile.entries.find((e) => e.kind === "schema" && e.name === "astra.plugins.wake-ack/1");
  assert.ok(schema, "the token file records no astra.plugins.wake-ack/1");
  assert.deepEqual(schema.members.map((m) => m.name), ["schema"]);
  assert.deepEqual(JSON.parse(WAKE_ACK_BODY), { schema: "astra.plugins.wake-ack/1" });
  assert.equal(WAKE_ACK_BODY, '{"schema":"astra.plugins.wake-ack/1"}');
});

test("every body's members and required flags are the token file's", () => {
  const recorded = new Map(
    tokenFile.entries.filter((e) => e.kind === "schema").map((e) => [e.name, e]),
  );
  assert.ok(recorded.size >= 40, `only ${recorded.size} schemas in the token file; this is a broken read`);

  // Requiredness is THREE-valued — `true`, `false`, `conditional` — and this
  // comparison used to map it through `m.required ? "" : "?"`, which cannot
  // tell `true` from `"conditional"` because both are truthy. Contract 0.28.0
  // narrowed four members to `conditional`, the module went on compiling all
  // four as `true`, and this suite stayed green (dev/couplings.md, entry 38).
  // The value is compared as itself now, and a paraphrase of it is not enough:
  // the `when` is compared with `deepEqual` too, because that is where the
  // condition a reader must evaluate actually lives.
  const render = (member, required) => `${member}=${JSON.stringify(required)}`;

  let compared = 0;
  let conditionals = 0;
  for (const [name, def] of Object.entries(BODIES)) {
    const entry = recorded.get(name);
    assert.ok(entry, `${name} is compiled into bot/lib/service.mjs and the token file does not record it`);
    assert.equal(entry.members_recorded, true, `${name}: the token file records no members`);
    // `schema` is dropped from both sides: §4.2 makes it universal and the
    // token file lists it only where the source states literal bytes.
    const mine = def.members.filter(([m]) => m !== "schema").map(([m, r]) => render(m, r));
    const theirs = entry.members
      .filter((m) => m.name !== "schema")
      .map((m) => render(m.name, m.required));
    assert.deepEqual(mine, theirs, `${name}: the compiled members are not the token file's`);

    for (const [member, required, when] of def.members) {
      const published = entry.members.find((m) => m.name === member);
      if (required === "conditional") {
        conditionals += 1;
        assert.deepEqual(
          when, published.when,
          `${name}: \`${member}\` is conditional and the compiled \`when\` is not the file's. The readme makes a ` +
          "`conditional` that states no `when`, or one a reader cannot evaluate, a malformed file",
        );
        assert.doesNotThrow(
          () => conditionalProblems(name, {}, [[member, required, when]]),
          `${name}: \`${member}\`'s compiled \`when\` is one this reader cannot evaluate, and the readme makes ` +
          "that a file to refuse rather than a member to read as unconditioned",
        );
      } else {
        assert.equal(
          when, undefined,
          `${name}: \`${member}\` is ${JSON.stringify(required)} and carries a machine-readable \`when\`. Only a ` +
          "`conditional` member does; the file's prose `when` on a `false` member is not one of these",
        );
      }
    }
    compared += 1;
  }
  assert.ok(compared >= 16, `only ${compared} bodies compared; the client compiles 16`);
  assert.ok(
    conditionals >= 1,
    `no member of any compiled body is \`conditional\` in the token file, so the three-valued comparison above ` +
    `distinguished nothing. At contract 0.28.0 there were four — \`bot-result/1\`'s \`state\` and \`wait\`, ` +
    `\`bot-service-decision-result/1\`'s \`commit\` and \`refusal_code\` — and this file reads ` +
    `${tokenFile.contract_version}`,
  );

  // And the other direction, so a body added to §4.2 cannot stay unknown here.
  const botBodies = [...recorded.keys()].filter((n) => /^astra\.plugins\.bot-[a-z-]+\/1$/.test(n));
  assert.ok(botBodies.length >= 14, `only ${botBodies.length} bot bodies in the token file; broken read`);
  assert.deepEqual(botBodies.filter((n) => !BODIES[n]), [], "a §4.2 bot body the client does not compile");
});

// ───────────────────────────────────────────────────────────────────────────
// The population that comparison runs over, and the members outside it
// ───────────────────────────────────────────────────────────────────────────
//
// The comparison above reaches a member IFF its entry is a `schema` AND its
// name is a key of `BODIES`. Measured on contract 0.29.0: the file holds 42
// entries that carry members and 150 members between them; sixteen entries are
// compiled and 63 of their members are compared; 85 published members sat
// outside every comparison in this suite. Its own reverse check is name-level
// and scoped to a bot-body pattern — it catches a §4.2 body nobody compiled,
// and says nothing about a MEMBER of anything (dev/couplings.md, entry 50).
//
// ── the repair that was measured and refused ───────────────────────────────
//
// Compiling the other 25 bodies into `bot/lib/service.mjs` would close the
// arithmetic and nothing else. This module compiles the bodies the bot
// COMPOSES AND READS; a table for `astra.registry.publisher/1` would be a
// second, unused statement of that schema, kept by hand, reached by no call,
// and free to go wrong in exactly the silence this entry is about.
//
// Comparing the strays' full member LISTS against `schema/*.json` was measured
// and refused too, because `members_recorded: true` says the contract RECORDS
// a list, never that the list is the body. Four of the nine registry bodies
// that have a JSON Schema match its properties exactly and five do not, on
// purpose: each entry's `source` says which — "B.4, an exact member list"
// against "B.4, the members other parties read" — `queue-v1.json` spells the
// difference out in its own description ("B.4's sentence for the queue entry
// fixes what OTHER PARTIES READ, not the whole member set"), and
// `astra.registry.version/1` publishes `artifacts.<platform>.sha256`, which is
// a path into a member and not a property name at all. That comparison would
// be red on `main` today over five entries that are right, which is the worst
// kind of canary: one whose red a reader learns to discount.
//
// ── what is asserted instead ───────────────────────────────────────────────
//
// Three assertions, over the three things that can go wrong here in silence.
//
// **The boundary is a number.** 83 members over 25 entries are outside every
// comparison this suite makes, and that is stated as an equality rather than a
// floor, so the next member published into this file with no reader has to be
// looked at by somebody rather than joining a total nobody watches.
//
// **Where the file itself says one fact is rendered twice, the two renderings
// are compared.** That is the `carried_by` pointer, and it is the whole of
// what makes the third assertion true of `list:notice_status` rather than
// merely loud about it.
//
// **A member outside the comparison may carry no condition.** `true` and
// `false` are claims a reader of this repository never has to evaluate;
// `conditional` is a rule somebody must RUN, and a rule published where
// nothing runs it is gap 38 one axis over — a condition that can go stale, or
// contradict the schema side once the generator stops being the only writer,
// inside a green run.
//
// ── the fourth bucket, and how it was found (contract 0.30.0) ──────────────
//
// That third assertion fired on 0.30.0's condition for
// `astra.registry.migration-notice/1`, **and it was wrong**. The census knew
// two kinds of reader — a body `bot/lib/service.mjs` compiles, and an entry
// `carried_by` pairs with one — and there is a third: a tool in this repository
// that reads one entry's member table directly. `tools/cutover-preflight.mjs`
// does exactly that for the migration-notice marker, refuses a `when` it cannot
// evaluate, and runs both halves of an `iff` against every marker on a ref.
//
// **A census that cannot see a reader reports a rule as unrun**, which is this
// entry's own failure one level up, and the right repair is not an exemption:
// `TOOL_READERS` gets in only by having its tool's reader imported and run over
// the published table, one record per branch of the condition. Adding it also
// needed a main guard on that tool, which until now ran an eleven-check live
// gate at module scope — invisible while nothing imported it.
//
// The live case is `list:notice_status`, whose `accepted_at` and `ended_at`
// are §0.8's rendering of the same §4.2 states `astra.plugins.bot-notice-
// status/1` carries — two of the eight machine-readable conditions in the
// file, and the two the suite could not see. The token file's readme: "The two
// statements MUST agree, and something MUST compare them … two hand-kept
// spellings of one fact in one document is the coupling that has gone wrong
// here twice." The generator refuses a run in which they disagree, so the
// coupling was enforced at WRITE time, in another repository, by a tool this
// one does not run — and by nothing at READ time. It is compared below through
// the entry's own `carried_by`, which is the pointer the file publishes for
// exactly this; the list side then reaches the compiled table in two compared
// hops, list → body here and body → `BODIES` above, instead of none.
//
// Deriving the pair from `carried_by` rather than naming `notice_status` here
// is the difference between closing this case and closing this shape: the
// second value binding the contract publishes joins this test on the day it is
// generated, and does not wait for somebody to remember a list.

/** Every entry that publishes a member table, whatever kind it is. */
const membered = tokenFile.entries.filter((e) => Array.isArray(e.members));

/** Compiled here, so the test above compares every member of it. */
const isCompiled = (e) => e.kind === "schema" && Boolean(BODIES[e.name]);

/**
 * **The third kind of reader, and the census did not have it** (contract
 * 0.30.0).
 *
 * The two buckets above are the two ways `bot/lib/service.mjs` reaches a
 * member: it compiles the body, or the file's `carried_by` pairs the entry with
 * one it compiles. Everything else was `unread`, and a condition on an `unread`
 * entry failed — "a rule published where nothing runs it".
 *
 * 0.30.0 published a condition on `astra.registry.migration-notice/1` and that
 * failure fired, **and it was wrong**. That record is not a bot body and never
 * will be: it is a git marker, and the thing that reads it is
 * `tools/cutover-preflight.mjs`, which takes the member table out of this same
 * file, refuses a `when` it cannot evaluate, and runs both halves of an `iff`
 * against every marker on a ref. A reader in this repository that the census
 * could not see is exactly the silence the census exists to end, one level up.
 *
 * **So this is a bucket and not an exemption.** An entry gets in by naming a
 * tool AND by that tool's own reader being imported and run over the published
 * table, below, with one record per branch of the condition. A name alone would
 * be the name-level check `dev/couplings.md` entry 50 was written against.
 */
const TOOL_READERS = [
  {
    schema: "astra.registry.migration-notice/1",
    tool: "tools/cutover-preflight.mjs",
    // One record per branch of the published `iff`, so that a condition
    // relaxed to `if`, or dropped, changes an answer here. `{missing,
    // forbidden, withheld}` is what that tool's own reader returns.
    // The flat members are carried by every record here on purpose: this is a
    // test about ONE member's condition, and a marker missing `sent_at` would
    // move the counts for a reason that has nothing to do with it.
    marker: (round, extra) => ({
      schema: "astra.registry.migration-notice/1",
      round,
      sent_at: "2026-08-01T00:00:00Z",
      ...extra,
    }),
    cases: [
      ["a round-1 marker with no date is clean", [1, {}], { missing: 0, forbidden: 0, withheld: 0 }],
      ["a round-1 marker carrying one is forbidden", [1, { cutover_planned_at: "2026-09-15T00:00:00Z" }], { missing: 0, forbidden: 1, withheld: 0 }],
      ["a round-2 marker with no date is missing it", [2, {}], { missing: 1, forbidden: 0, withheld: 0 }],
      ["a round-2 marker carrying one is clean", [2, { cutover_planned_at: "2026-09-15T00:00:00Z" }], { missing: 0, forbidden: 0, withheld: 0 }],
    ],
  },
];

const isToolRead = (e) => TOOL_READERS.some((r) => r.schema === e.name);

/**
 * **Every candidate the scan below turns up that is NOT a member reader**, each
 * with the reason it is not (dev/couplings.md, entry 59).
 *
 * `TOOL_READERS` proves that a bucketed entry HAS a reader. It said nothing
 * about a SECOND one: a tool that starts reading the same entry's members got
 * no bucket, nothing noticed, and the entry stayed proven by one reader while
 * another read it unchecked. The candidate set is derived from the tree now, so
 * the list cannot grow in silence — but a derived set over-counts, and this is
 * where an over-count is written down rather than filtered away.
 *
 * A file here is a claim by a person that it is not a reader under proof. It is
 * held to that claim twice. From the scan's side, each one must still be a
 * candidate (below), so an exclusion whose file has gone, or has stopped
 * matching any signal, is a red rather than a line nobody rereads. And from the
 * file's side, through `reads` (dev/couplings.md, entry 124).
 *
 * **`reads` is the half of the reason a machine can hold.** It names which of
 * `READER_PATTERNS` the file's bytes match — what the file reads of the thing
 * it is excused from — and it is compared with the bytes on every run, both
 * ways. `why` stays prose, and says why reading exactly that is not being a
 * reader under proof. The excuse for `tools/selftest/contract-tokens.mjs` said
 * "never an `entries[].members` table" at 09:31 on 2026-09-22 and was false by
 * 13:03 (`4b5db5b`, on another branch), and the census stayed green because it
 * held an excuse only to the file still being a candidate — which a file that
 * starts reading more remains. A reason held only to its presence is entry
 * 59's hand-kept bucket one level down.
 */
const NOT_MEMBER_READERS = [
  {
    file: "bot/tests/service.test.mjs",
    reads: ["condition", "member-table"],
    why:
      "this census itself. It imports the tool's reader in order to PROVE the bucket above, and names the " +
      "bucketed schema in doing so; the prover is not a reader under proof",
  },
  {
    file: "tools/selftest/scope9.mjs",
    reads: [],
    why:
      "RC-R3-2's SCOPE-9 half: it reads each entry's `name`, `kind`, `emitter`, `acceptor` and `state`, and " +
      "the golden result bodies' `wait.code`, to compare the token file's PARTIES with what the bot sends. It " +
      "reads no `members` table and evaluates no condition",
  },
  {
    file: "tools/gen-codes-table.mjs",
    reads: [],
    why:
      "names the token file to say, in its own header, that it does NOT write it — FLOW-13's table is merged " +
      "into the token file by astra-plugins-ops `tools/contract-tokens.mjs`, and this program writes the " +
      "intermediate `tools/codes-table.json`. It parses no entry and reads no member",
  },
  {
    file: "tools/selftest/contract-tokens.mjs",
    reads: ["member-table"],
    why:
      "reads `entries[].members` for every `astra.registry.*` schema entry — the bucketed " +
      "`astra.registry.migration-notice/1` among them — and asks it one question: which members are published " +
      "`required: true`, each then held against the committed records of its kind (dev/couplings.md entry 86). " +
      "It evaluates no condition: a `conditional` member is not `required: true` and is never asked, so the rule " +
      "the bucket above proves still has the one runner it proves. The rest of the module is the token file's " +
      "own discipline — the contract version, the cron, `pending[]` and the members held under it. Until " +
      "2026-09-22 this excuse said \"never an `entries[].members` table\", false since `4b5db5b` (entry 124)",
  },
  {
    file: "tools/validate.mjs",
    reads: [],
    why:
      "names the token file in one report note, to say why an `author_request` yank is being counted by action " +
      "and category while `fixed_reasons` is null. It opens no entry. From contract 0.31.0 it also names " +
      "`astra.registry.migration-notice/1`, because it judges every marker on a tree against " +
      "`schema/migration-notice-v1.json` — a JSON Schema, loaded by `loadSchemas`, and never the token file's " +
      "member table",
  },
  {
    file: "tools/selftest/migration-notice.mjs",
    reads: ["condition", "member-table"],
    why:
      "contract 0.31.0's canary between two statements of ONE condition: it reads the marker entry's member " +
      "table only to hold `schema/migration-notice-v1.json`'s members and `oneOf` to it, round by round, and " +
      "judges no marker on any ref. The reader of that table is `tools/cutover-preflight.mjs`, which the bucket " +
      "above proves — and this module deliberately does not import it, because tools/selftest/ is in TRUST-31's " +
      "set and the publish path runs it",
  },
  {
    file: "tools/coverage/roll47-promises.mjs",
    reads: [],
    why:
      "names the token file only in its SKIP list, as one of the files ROLL-47's promise grep does NOT read — " +
      "it is generated from the contract, which quotes the retired promises. It opens no entry and reads no " +
      "member; every file it does read is read as text for three literals (M-T4.2)",
  },
  {
    file: "tools/service-conformance.mjs",
    reads: ["member-table"],
    why:
      "BOT-90's black-box probe (B-T3.11). It opens the token file for the METHOD and PATH of four records — " +
      "`operation:bot:claim`, `operation:client:rating.get`, and the `service_only` entries `health` and " +
      "`listings-view` — and for `audience:bot`'s value, and reads no entry's members from it. The one member " +
      "table it touches is `astra.plugins.error/1`'s, taken from `bot/lib/service.mjs`'s compiled `BODIES`, which " +
      "this census already proves against the file; it evaluates no condition",
  },
  {
    file: "tools/selftest/primitives.mjs",
    reads: [],
    why:
      "names the token file as a KEY of `SCHEMA_ABSENCES`, the declaration of which populations called \"the " +
      "schemas\" it is absent from (dev/couplings.md entry 67), and opens it only to ask whether it carries " +
      "`$schema`, as it opens every file under `schema/`. It parses no entry and reads no member",
  },
  {
    file: "tools/deadline-watch.mjs",
    reads: [],
    why:
      "ROLL-63's watch (M-T5.4). It imports `tools/cutover-preflight.mjs` for one constant, `R4B_MARKER`, and asks " +
      "only whether that path exists on the tree, to tell a 404 from the dark plugins zone before R4b from one after " +
      "it (MIG-13, contract 2.7.0). The markers it reads come from `tools/lib/migration-notice.mjs`'s `readMarkers`, " +
      "judged by `schema/migration-notice-v1.json`; it opens no entry of the token file and evaluates no condition",
  },
  {
    file: "bot/tests/listing-state.test.mjs",
    reads: [],
    why:
      "imports `tools/cutover-preflight.mjs` for `R4B_MARKER` alone: to hold it equal to `site/successors.mjs`'s, " +
      "and to write R4b's marker into a fixture tree the deadline watch then reads. It opens no entry of the token " +
      "file and evaluates no condition",
  },
  {
    file: "tools/trust31-pr-check.mjs",
    reads: [],
    why:
      "the pull-request check for TRUST-31. It takes two top-level members, `trust31_tracked_set_sha256` and " +
      "`trust31_root_set_sha256`, out of " +
      "the token file as a commit carries it, to hold the registry's copy of the set to the digest the contract " +
      "publishes. It opens no entry of the token file and evaluates no condition",
  },
  {
    file: "tools/lib/trust31-set.mjs",
    reads: [],
    why:
      "TRUST-31's set as data, and the refusal of a bot commit into it (contract 6.43.0). It names the token " +
      "file only to refuse a bot commit that writes it, and never opens it",
  },
];

/**
 * **The candidate set, derived from the tree rather than typed beside the
 * list** (dev/couplings.md, entry 59).
 *
 * ── why not "derive the readers" outright ──────────────────────────────────
 *
 * Because nothing available here can decide READS from MENTIONS. A tool reads a
 * member table inside a function, at call time, against a ref — importing every
 * candidate and watching for the read would observe nothing, and `tools/cutover-
 * preflight.mjs` acquired a main guard this week precisely so that importing it
 * runs nothing. What is left is a text scan, and this estate has been bitten by
 * two: a comment quoting a call counted as a caller, and a workflow step whose
 * body only `echo`ed a command came out as a live lane. **It is measurable here
 * too** — five files in this repository named `tools/cutover-preflight.mjs` at
 * contract 0.30.1 and four of those five were comments. (Eleven named it at
 * `3653dc5` on 2026-09-22, counted over `git ls-tree -r HEAD` by bytes; the
 * count moves and the argument does not.)
 *
 * So the scan is not asked to decide. It is asked to ENUMERATE, deliberately
 * too widely, and every candidate it turns up is either proven in
 * `TOOL_READERS` or written into `NOT_MEMBER_READERS` with a reason. Over-
 * counting costs a sentence; under-counting is the gap.
 *
 * ── the three signals, and why each is in ──────────────────────────────────
 *
 * A second reader of a bucketed entry's members has to get that table from
 * somewhere, and there are three places:
 *
 *   * **opens the file itself** — then it names the token file's path. Scoped
 *     to `tools/`, because that is what this bucket is: "a tool in this
 *     repository that reads one entry's member table directly". Repo-wide the
 *     same signal turns up eleven files, seven of them under `bot/` whose
 *     entries are COMPILED and compared member by member a few tests above —
 *     seven exclusions bought against a bucket that is already proven, which is
 *     the discountable red entry 50 refused.
 *   * **imports a proven reader** — a static import specifier that resolves to
 *     a `TOOL_READERS` tool. Repo-wide, and an import and not a mention: the
 *     four comment mentions above do not match, and `bot/tests/service.test.mjs`
 *     (which does import it, across three lines) does.
 *   * **names a bucketed entry** — to find an entry you match `e.name` or
 *     `e.id`, and both carry the schema id. Repo-wide. Today this signal has
 *     zero false positives: two files in the repository contain the string, and
 *     they are the tool and this file.
 *
 * The last two are derived FROM `TOOL_READERS`, so a second (schema, tool) pair
 * added to it widens the scan on the same commit rather than needing a second
 * edit somebody has to remember.
 *
 * ── what it cannot see, stated rather than implied ─────────────────────────
 *
 * A reader handed an already-parsed member table by a caller, naming neither
 * the path nor the schema nor the tool. Nothing short of running the estate
 * would find that, and the honest boundary is: this catches a reader that
 * LOOKS ONE UP, which is every reader in the tree today.
 *
 * A `.sh`, a workflow step's inline script, or another language: the walk reads
 * `.mjs`, `.js` and `.cjs`. It also reads bytes and decodes them, rather than
 * asking `grep`, which is `-I` here and blind to a NUL-bearing file — of the
 * 518 files on this tree 45 carry a NUL and every one of them is a binary
 * fixture, an icon or a `.astraplugin`, so no source file is hidden from it.
 *
 * The walk starts at the repository root and skips only `.git` and
 * `node_modules`. An allowlist of directories would be shorter and would read
 * the same 174 files today — all the source on this tree is under `bot/`,
 * `site/`, `tests/` and `tools/` — but it fails in the one direction this check
 * may not fail in: a new top-level directory holding a reader would be missed,
 * silently, by a scan whose empty answer is the healthy one.
 */
const SCAN_SKIP = new Set([".git", "node_modules"]);
const SCANNED_EXT = /\.(mjs|js|cjs)$/;

/** Every static import specifier, including the multi-line form. */
const IMPORT_SPECIFIERS = /\bfrom\s*["']([^"']+)["']|\bimport\s*\(\s*["']([^"']+)["']/g;

function scanForMemberReaders(root = REPO) {
  const files = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SCAN_SKIP.has(ent.name)) continue;
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(abs);
      else if (SCANNED_EXT.test(ent.name)) files.push(abs);
    }
  };
  walk(root);

  const toolPaths = TOOL_READERS.map((r) => r.tool);
  const schemaIds = TOOL_READERS.map((r) => r.schema);
  const candidates = [];
  for (const abs of files) {
    const rel = path.relative(REPO, abs).split(path.sep).join("/");
    const text = fs.readFileSync(abs).toString("utf8");
    const specifiers = [...text.matchAll(IMPORT_SPECIFIERS)].map((m) => m[1] ?? m[2]);
    const imported = specifiers
      .filter((s) => s.startsWith("."))
      .map((s) => path.relative(REPO, path.resolve(path.dirname(abs), s)).split(path.sep).join("/"));
    const signals = [];
    if (rel.startsWith("tools/") && text.includes("schema/contract-tokens-v1.json")) signals.push("opens-the-file");
    if (imported.some((i) => toolPaths.includes(i))) signals.push("imports-a-proven-reader");
    if (schemaIds.some((id) => text.includes(id))) signals.push("names-a-bucketed-entry");
    if (signals.length > 0) candidates.push({ file: rel, signals });
  }

  const read = files.map((abs) => path.relative(REPO, abs).split(path.sep).join("/"));
  return { read, candidates };
}

/**
 * **What a file's bytes look like when it reads the thing an excuse says it
 * does not** (dev/couplings.md, entry 124). The census's reader patterns, as
 * against its candidate signals above: a signal says a file COULD reach a
 * member table; a pattern says what it DOES touch once there.
 *
 *   * `member-table` — an entry's `members`, as `.members` or `["members"]`.
 *     The shape of the reads `4b5db5b` added to an excused file, `e.members`
 *     and `entry.members`, and of every member read on this tree.
 *   * `condition` — a member's `when`, or the `"conditional"` a reader must
 *     test for before it evaluates one. What the bucket above PROVES a reader
 *     does, and so the line between reading a table and running its rule.
 *
 * Bytes, comments included, like the scan: a comment quoting `e.members`
 * matches, and the cost is an excuse that says so in `reads` and in its
 * reason. Over-counting costs a sentence; under-counting is the gap. What it
 * cannot see is a table reached under another name — destructured
 * (`{ members }`), or handed in by a caller — which is the boundary the scan
 * above already states for itself.
 */
const READER_PATTERNS = {
  "member-table": { re: /\.members\b|\[\s*["'`]members["'`]\s*\]/, what: "an entry's `members` table" },
  "condition": { re: /\.when\b|\[\s*["'`]when["'`]\s*\]|["'`]conditional["'`]/, what: "a member's condition (`when`, or `required: \"conditional\"`)" },
};

/**
 * Every excuse whose `reads` is not what its file's bytes read, as sentences
 * naming the file and quoting the excuse. Both directions: a file that now
 * reads what its excuse says it does not (entry 124's case), and a file that
 * no longer reads what its excuse concedes, whose reason then describes reads
 * that are gone. `textOf(file)` returns the file's text, or null for a file
 * the scan did not read — which the census's own floor reports.
 */
function excuseDrift(excuses, textOf) {
  const out = [];
  const lines = (text, re) => text.split("\n").flatMap((l, i) => (re.test(l) ? [i + 1] : []));
  for (const x of excuses) {
    const text = textOf(x.file);
    if (text === null) continue;
    const quoted = JSON.stringify(x.why);
    if (!Array.isArray(x.reads)) {
      out.push(`${x.file} is excused with no \`reads\`, so nothing holds its reason to its bytes: ${quoted}`);
    }
    const declared = Array.isArray(x.reads) ? x.reads : [];
    for (const k of declared.filter((d) => !Object.hasOwn(READER_PATTERNS, d))) {
      out.push(`${x.file}'s excuse declares it reads ${JSON.stringify(k)}, which is not one of READER_PATTERNS ` +
        `(${Object.keys(READER_PATTERNS).join(", ")})`);
    }
    for (const [k, { re, what }] of Object.entries(READER_PATTERNS)) {
      const at = lines(text, re);
      if (at.length && !declared.includes(k)) {
        out.push(`${x.file} is excused as a file that does not read ${what}, and its bytes now do, at ` +
          `${at.slice(0, 5).map((n) => `:${n}`).join(", ")}${at.length > 5 ? ` and ${at.length - 5} more` : ""}. ` +
          `The excuse was written for a file that did not: ${quoted}. Re-read the file. If it is now a reader of ` +
          "a bucketed entry, it belongs in `TOOL_READERS` with its reader exercised; if it is not, rewrite the " +
          "excuse's `reads` AND its reason to what is true — the `reads` alone is a filter, not a judgement");
      }
      if (!at.length && declared.includes(k)) {
        out.push(`${x.file} is excused as a file that reads ${what}, and its bytes no longer do. The reason ` +
          `describes reads that are gone: ${quoted}. Rewrite it to what the file does now`);
      }
    }
  }
  return out;
}

/**
 * The `{if|iff: <predicate>}` shape — a rule a reader must evaluate — as
 * against the prose sentence a `false` member may carry to say why no
 * condition is published for it. Both live in `when`, and only one of them is
 * a thing that can be wrong at runtime.
 */
const machineReadable = (when) => when !== null && typeof when === "object";

const compiledEntries = membered.filter(isCompiled);
const pairedEntries = membered.filter((e) => !isCompiled(e) && Boolean(e.carried_by));
const toolReadEntries = membered.filter((e) => !isCompiled(e) && !e.carried_by && isToolRead(e));
const unreadEntries = membered.filter((e) => !isCompiled(e) && !e.carried_by && !isToolRead(e));
const countMembers = (entries) => entries.reduce((n, e) => n + e.members.length, 0);

test("the file's membered entries are four buckets, none of which may empty", () => {
  assert.ok(membered.length >= 42, `only ${membered.length} entries carry members; this is a broken read`);
  assert.ok(
    countMembers(membered) >= 150,
    `only ${countMembers(membered)} published members over those entries; this is a broken read`,
  );

  // Exhaustive and disjoint, asserted rather than assumed: an entry that fell
  // out of all three, or into two, would quietly shrink what the census below
  // quantifies over, and a census over less than the file is the defect this
  // section exists to end rather than to reproduce.
  assert.equal(
    compiledEntries.length + pairedEntries.length + toolReadEntries.length + unreadEntries.length,
    membered.length,
    `${compiledEntries.length} compiled + ${pairedEntries.length} paired + ${toolReadEntries.length} tool-read + ` +
    `${unreadEntries.length} unread is not ${membered.length} membered entries, so an entry is in two buckets ` +
    "or in none",
  );

  // Each bucket floored on its own, because each is the population of an
  // assertion further down and every one of those passes over nothing.
  assert.equal(
    compiledEntries.length, Object.keys(BODIES).length,
    "a body this client compiles resolved to no `schema` entry, so the comparison above skipped it",
  );
  assert.ok(compiledEntries.length >= 16, `only ${compiledEntries.length} bodies compiled; the client compiles 16`);
  assert.ok(
    pairedEntries.length >= 1,
    "no entry in the token file names a `carried_by`, so the two-rendering comparison below runs over nothing " +
    "and passes. `list:notice_status` carried one at contract 0.29.0, and deleting it is one of the mutations " +
    "the generator's own selftest watches go red",
  );
  assert.equal(
    toolReadEntries.length, TOOL_READERS.length,
    `${toolReadEntries.length} of the ${TOOL_READERS.length} entries a tool in this repository reads resolved ` +
    "to a membered entry outside the other two buckets. A reader named for an entry the file no longer " +
    "publishes — or one that has since become a compiled body — is a bucket that has stopped meaning anything",
  );

  // The boundary, as a number. An equality and not a floor: a `>=` here says
  // only that the file has not shrunk, and would let the next fifty unread
  // members in without a word. Moving it is the right answer once somebody has
  // looked at what arrived — the census below says what to look for — and
  // being made to look is the whole of what this line buys.
  //
  // Moved at contract 0.33.0, from 79 over 24, by exactly the six guest-read
  // bodies §5.8 publishes (Tables 5-G to 5-L): 25 top-level members over six
  // entries, `astra.plugins.{listing-view,transparency-decisions,
  // transparency-moderation,transparency-held,transparency-reports,
  // transparency-served}/1` (6, 4, 4, 6, 2 and 3). Read on arrival: the
  // plugins service emits them, the panel's server is their one reader (their
  // paths are `service-only`), and nothing in this repository composes or
  // reads one, so they belong in this bucket. Their four conditions are nested
  // — `transparency-moderation/1`'s `advisory`, `appeal_of` and `outcome`,
  // each `iff` on `action`, and `transparency-served/1`'s `serial`, `iff` on
  // `kind` — each with its why, and every other member is `true`, or `false`
  // with a why saying why no condition is published. (0.33.0's first draft had
  // 19; its revision on the acceptor's answers added `moderation`, `omits`
  // twice and `next_cursor` three times.)
  //
  // Moved at contract 2.17.0, from 105 over 30, by exactly the seventh guest-read
  // body, `astra.plugins.reason-codes/1` (Table 5-M): 4 top-level members over one
  // entry, `schema`, `contract_version`, `registry_commit` and `codes`, all
  // required with no condition. Read on arrival: the plugins service emits it, the
  // panel reads it through `service-only:reason-codes`, and nothing in this
  // repository composes or reads it, so it belongs in this bucket.
  //
  // Moved at contract 3.0.0, from 109 over 31, by exactly one member:
  // `astra.registry.version/1` gained the optional `review` (B.4's review-mark
  // paragraph; DEC-19). Read on arrival: the registry writes it and the
  // service reads it, and it publishes no condition because its absence
  // depends on WHICH COMMIT added the record — before 3.0.0's landing commit
  // or after it — which no sibling member can name. That rule is held where a
  // commit can be seen, in tools/lib/review-mark.mjs, run by tools/validate.mjs
  // (tools/selftest/validation.mjs's "review mark" cases).
  //
  // Moved at contract 5.7.0, from 110 over 31, by exactly CLIENT-80's seventh
  // operation's success body, `astra.plugins.catalogue-ticket/1` (SERVE-108):
  // 3 members over one entry, `schema`, `ticket` and `expires_in`, all
  // required with no condition. Read on arrival: the plugins service emits it,
  // the client reads it, and nothing in this repository composes or reads it,
  // so it belongs in this bucket.
  //
  // Moved at contract 6.0.0, from 113 over 32, by exactly the catalogue
  // host's witness, `astra.plugins.served/1` (SERVE-109, Table 5-N): 4
  // top-level members over one entry, `schema`, `index` (of `serial` and
  // `sha256`), `stats` (of `sha256`, or null) and `at`, all required with no
  // condition. Read on arrival: the plugins service emits it and SCOPE-7's
  // file names this repository as its acceptor, but nothing here reads it
  // yet; registry plan SERVE-39's served-set comparison will, and the entry
  // leaves this bucket in the change that makes it do so.
  //
  // Moved at contract 6.11.0, from 117 over 33, by exactly the games
  // catalogue's four bodies (§4.6): 12 top-level members over four entries,
  // `astra.games.leases/1` (`items`, `poll`), `astra.games.ingest-result/1`
  // (`lease_id`, `candidate`), `astra.games.work/1` (`acts`, and `health`,
  // `false` because it may be null) and `astra.games.sign-result/1`
  // (`run_id`, `data_sha`, `issued_at`, `key_id`, `accepted`, `acts`). Read on
  // arrival: they travel between the plugins service and the party
  // `games-bot`, the games catalogue's `work` and `report` jobs in
  // mihailinl/astra-games-catalogue, and nothing in this repository composes
  // or reads one, so they belong in this bucket.
  //
  // Moved at contract 6.14.0, from 129 over 37, by exactly the games author
  // CI's wake body (§4.6, BOT-102): 1 top-level member over one entry,
  // `astra.games.author-wake/1` (`schema`, `true`). Read on arrival: an
  // author's CI (`author-ci`) sends it to the plugins service's
  // `games/author-wake`, the twin of `astra.plugins.author-wake/1`, and nothing
  // in this repository composes or reads it, so it belongs in this bucket.
  //
  // Moved at contract 6.52.0, from 130 over 38, by exactly the withheld
  // record (B.4, MOD-60): 5 members over one entry,
  // `astra.registry.withheld/1` (`plugin_id`, `episodes.at`,
  // `episodes.versions`, `episodes.notice.en`, `episodes.notice.ru`, each
  // required, none conditioned). Read on arrival: this repository writes and
  // reads it, but through tools/lib/withheld.mjs, which is the record's shape
  // (the contract names no committed schema for it) and takes nothing from
  // this file; the plugins service reads the five members for MOD-60's
  // notice. Nothing conditions a member, so nothing in this suite has a rule
  // to run over it, and it belongs in this bucket.
  assert.deepEqual(
    { entries: unreadEntries.length, members: countMembers(unreadEntries) },
    { entries: 39, members: 135 },
    `${countMembers(unreadEntries)} published members over ${unreadEntries.length} entries are outside every ` +
    "comparison in this suite; there were 135 over 39 at contract 6.52.0, whose withheld record " +
    "`astra.registry.withheld/1` (B.4, MOD-60; 5 required members, none conditioned; tools/lib/withheld.mjs is " +
    "its shape and takes nothing from this file) added 5 over 1; 130 over 38 at contract 6.14.0, whose games author wake body " +
    "`astra.games.author-wake/1` (§4.6, BOT-102; `schema` only; an author's CI sends it to the plugins service, " +
    "and nothing here composes or reads it) added 1 over 1; " +
    "129 over 37 at contract 6.11.0, whose four games catalogue bodies " +
    "`astra.games.{leases,ingest-result,work,sign-result}/1` (§4.6; 2, 2, 2 and 6 members; they travel between the " +
    "plugins service and `games-bot`, and nothing here composes or reads them) added 12 over 4; " +
    "117 over 33 at contract 6.0.0, whose catalogue host's witness " +
    "`astra.plugins.served/1` (Table 5-N: `schema`, `index`, `stats`, `at`, each `true`; the plugins service emits it, " +
    "the registry is its acceptor, and nothing here reads it until served-set meets registry plan SERVE-39) added 4 over 1; " +
    "113 over 32 at contract 5.7.0, whose success body of `catalogue.ticket`, " +
    "`astra.plugins.catalogue-ticket/1` (`schema`, `ticket`, `expires_in`, each `true`; the plugins service emits " +
    "it and the client reads it, and nothing here composes or reads it) added 3 over 1; 110 over 31 at contract 3.0.0, whose `astra.registry.version/1` gained the " +
    "optional `review` (B.4; unconditioned, because its absence depends on the commit that added the record, which " +
    "tools/lib/review-mark.mjs holds); " +
    `109 over 31 at contract 2.17.0, whose seventh guest-read body \`astra.plugins.reason-codes/1\` ` +
    "(Table 5-M: `schema`, `contract_version`, `registry_commit`, `codes`, each `true`; the plugins service emits it and the panel " +
    `reads it, and nothing here composes or reads it) added 4 over 1; 105 over 30 at contract 2.5.0, whose \`astra.registry.publisher/1\` ` +
    "gained the optional `owner_ids` (read by the registry's badge join alone, TRUST-25, with no condition, " +
    "because no sibling member decides whether a record needs it), 104 over 30 from 0.33.0, and this file reads " +
    `${tokenFile.contract_version}. Nothing in astra-registry composes or reads those bodies, so the number is ` +
    "allowed to move — but it moves by somebody reading the new members and finding them unconditioned, not by " +
    "a filter quietly widening. It was 83 over 25 at 0.29.0, and it moved because " +
    "`astra.registry.migration-notice/1` turned out to HAVE a reader that this census could not see, not " +
    "because a filter widened; and 79 over 24 from 0.30.0 until 0.33.0 added the six guest-read bodies",
  );
});

// Contract 0.30.0. The bucket above is a claim that something runs the rule;
// this is the claim discharged. The tool's own reader is imported and run over
// the table the file publishes, with one record per branch of the condition —
// so `iff` relaxed to `if` (the round-1-carrying case stops being forbidden),
// the condition dropped (the round-1 case starts being missing), and a `when`
// the tool cannot evaluate (a refusal) each change an answer here.
//
// Watched by editing `schema/contract-tokens-v1.json` on disk, and both
// messages below are the ones that printed:
//
//   * `"iff"` → `"if"` →
//       tools/cutover-preflight.mjs over astra.registry.migration-notice/1: a
//       round-1 marker carrying one is forbidden. missing: []; forbidden: [];
//       withheld: []
//   * `required` back to `true`, the condition deleted → TWO assertions, and
//     neither of them is a case above:
//       astra.registry.migration-notice/1 is in the tool-read bucket and
//       publishes no condition
//       the file publishes 8 conditions and there were 9 at contract 0.30.0
//
// The second is worth reading twice. Putting the defect back does not make a
// case fail — the tool then WITHHOLDS on round 1 rather than answering, which
// is what `DISPUTED_MEMBERS` is for, and a withheld question is not a wrong
// answer. It fails because the bucket asserts a rule exists to be run. That is
// the floor doing its job: without it, the defect put back would have left this
// test green over an entry whose condition had gone.
test("a tool-read entry's condition is one that tool evaluates, and it discriminates", () => {
  for (const r of TOOL_READERS) {
    const entry = membered.find((e) => e.kind === "schema" && e.name === r.schema);
    assert.ok(entry, `${r.tool} reads ${r.schema} and the file publishes no membered entry of that name`);
    const { readable, refused } = preflightSplitTable(entry.members);
    assert.deepEqual(
      refused.map((m) => `\`${m.name}\` ${m.why}`), [],
      `${r.tool} cannot read ${r.schema}'s member table, and the token file's readme makes such a file one a ` +
      "reader MUST refuse rather than read as unconditioned",
    );
    assert.ok(
      entry.members.some((m) => m.required === "conditional"),
      `${r.schema} is in the tool-read bucket and publishes no condition. The bucket exists so that a rule ` +
      "has a runner; an entry with no rule belongs in the census above",
    );
    for (const [what, [round, extra], expect] of r.cases) {
      const p = preflightMarkerProblems(readable, r.marker(round, extra));
      assert.deepEqual(
        { missing: p.missing.length, forbidden: p.forbidden.length, withheld: p.withheld.length },
        expect,
        `${r.tool} over ${r.schema}: ${what}. ` +
        `missing: ${JSON.stringify(p.missing)}; forbidden: ${JSON.stringify(p.forbidden)}; ` +
        `withheld: ${JSON.stringify(p.withheld.map((w) => w.message))}`,
      );
    }
  }
});

// Contract 0.30.1, dev/couplings.md entry 59. The test above proves the tool
// named in `TOOL_READERS` runs the rule. This one is about the LIST: it was
// hand-kept pairs of (schema, tool), and a second tool that started reading the
// same entry's members got no bucket and nothing noticed — the entry proven by
// one reader while another read it unchecked.
//
// The floors are on what the scan READ and never on what it found. Zero
// unclassified candidates is the healthy state here, so a floor on findings
// would fire on success; a floor on the files walked is what fails when the
// walk stops walking. Watched by handing `scanForMemberReaders` a root with no
// source under it — `policy/` — which leaves every classification below
// trivially true and reddens the floor instead. That the scan takes its root as
// an argument is what makes watching it possible without editing it.
test("every file that could read a bucketed entry's members is proven or excluded by name", () => {
  const { read, candidates } = scanForMemberReaders();

  // ── the floors, all on what was read ──────────────────────────────────────
  //
  // A walk that descended nowhere classifies nothing and passes everything
  // below it.
  assert.ok(
    read.length >= 120,
    `the reader scan read ${read.length} source files from the repository root; there were 174 on this tree at ` +
    "contract 0.30.1 (173 `.mjs` and one `.js`). A scan that has stopped descending finds no second reader and " +
    "says so in the same words as a tree that has none",
  );
  const toolsRead = read.filter((f) => f.startsWith("tools/"));
  assert.ok(
    toolsRead.length >= 50,
    `${toolsRead.length} source files under tools/; there were 78 at contract 0.30.1. The first signal is scoped ` +
    "to tools/, so a walk that reaches the repository but not that directory would report every tool clean",
  );

  // Every path a person typed into either list was actually read. This is the
  // exact half of the floor: a renamed or deleted file leaves a list naming
  // something the scan cannot see, and a claim about a file nobody read is not
  // a claim about this tree.
  const named = [...TOOL_READERS.map((r) => r.tool), ...NOT_MEMBER_READERS.map((x) => x.file)];
  assert.deepEqual(
    named.filter((f) => !read.includes(f)), [],
    "a file named in `TOOL_READERS` or `NOT_MEMBER_READERS` was not read by the scan. Either it has been " +
    "renamed or deleted — in which case the entry naming it is stale and says nothing about this tree — or the " +
    "walk no longer reaches it",
  );

  // The positive control: the reader this bucket is built on must be found BY
  // THE SIGNALS. If it falls out, the signals have stopped matching — a schema
  // id respelt, an import rewritten — and every second reader falls out with
  // it, silently, because the healthy answer to this test is an empty list.
  const found = new Set(candidates.map((c) => c.file));
  assert.deepEqual(
    TOOL_READERS.map((r) => r.tool).filter((t) => !found.has(t)), [],
    `the scan turned up ${candidates.length} candidate(s) — ${JSON.stringify(candidates)} — and a tool the ` +
    "bucket above PROVES reads a member table is not among them. The signals are not matching what they were " +
    "written to match, and an empty finding below would mean nothing",
  );

  // No stale exclusions: a file excused from being a reader has to still be a
  // candidate, or the excuse has outlived the thing it excused.
  assert.deepEqual(
    NOT_MEMBER_READERS.map((x) => x.file).filter((f) => !found.has(f)), [],
    "a file in `NOT_MEMBER_READERS` matches no signal any more. It stopped naming the token file, stopped " +
    "importing the reader, stopped naming the bucketed schema — or it was never a candidate and the entry was " +
    "written against a scan that did not run",
  );
  for (const x of NOT_MEMBER_READERS) {
    assert.ok(
      typeof x.why === "string" && x.why.length > 0,
      `${x.file} is excused from being a member reader and carries no reason, and an exclusion whose reason is ` +
      "not written down is a filter rather than a judgement",
    );
  }

  // And no excuse whose reason has stopped being true of its file's bytes
  // (entry 124). Being a candidate still is the scan's half; this is the
  // file's: what each excused file reads, against what its excuse says it reads.
  assert.deepEqual(
    excuseDrift(NOT_MEMBER_READERS, (rel) => (read.includes(rel) ? fs.readFileSync(path.join(REPO, rel)).toString("utf8") : null)),
    [],
    "an excuse in `NOT_MEMBER_READERS` says its file reads something other than what the file's bytes read",
  );

  // ── and the finding, whose healthy value is empty ─────────────────────────
  const classified = new Set(named);
  assert.deepEqual(
    candidates.filter((c) => !classified.has(c.file)),
    [],
    "a file in this repository can reach a bucketed entry's member table and is in neither list. Either import " +
    "its reader and exercise it over the published table — one record per branch of the condition, the way " +
    "`TOOL_READERS` does — or add it to `NOT_MEMBER_READERS` with the reason it is not a reader. The bucket " +
    "above proves ONE reader runs the rule; a second one that nobody proved is the entry still trusting a " +
    "census that cannot see it",
  );
});

// Entry 124. The drift check above has one committed case — the excuse that
// went stale four hours after it was written — and that case is not on the
// tree any more, because the excuse was corrected in the same commit that
// added the check. A guard proven only by a corpus that has never held its
// case proves nothing, so the case is rebuilt here from committed material on
// every run: a real excused file that reads a member table, excused as one
// that does not; a real excused file that reads nothing, which must stay green
// as written and go red the moment one member read is appended to its bytes;
// and the same file excused as a reader, which must be red the other way.
test("an excuse whose file reads what it was excused from is red, and one that is true stays green", () => {
  const text = (rel) => fs.readFileSync(path.join(REPO, rel)).toString("utf8");
  const SELF = "bot/tests/service.test.mjs";
  const quiet = NOT_MEMBER_READERS.find((x) => Array.isArray(x.reads) && x.reads.length === 0);
  const reader = NOT_MEMBER_READERS.find((x) => x.file !== SELF && Array.isArray(x.reads) && x.reads.includes("member-table"));
  assert.ok(quiet && reader,
    "NOT_MEMBER_READERS no longer holds both an excused file that reads nothing and one, besides this census, " +
    "that reads a member table, so the two cases below have no committed material to be built from");

  assert.deepEqual(excuseDrift([quiet], text), [],
    `${quiet.file}'s excuse, as written, is not true of its bytes, so the red cases below prove nothing`);

  // Entry 124 as it happened: a file that reads `members`, excused as one that
  // does not — and as true as its excuse about everything else, so that the one
  // red is the member read. The red must name the file and quote the excuse.
  const claim = "never an `entries[].members` table (the claim entry 124 found false)";
  const denied = reader.reads.filter((k) => k !== "member-table");
  const stale = excuseDrift([{ file: reader.file, reads: denied, why: claim }], text);
  assert.equal(stale.length, 1, `the stale excuse gave ${stale.length} finding(s): ${JSON.stringify(stale)}`);
  for (const needle of [reader.file, JSON.stringify(claim), "does not read an entry's `members` table"]) {
    assert.ok(stale[0].includes(needle), `the stale excuse's red does not name ${needle}: ${stale[0]}`);
  }

  // The same shape, grown on the file that reads nothing: one appended read.
  const grown = excuseDrift([quiet], (rel) => `${text(rel)}\nconst n = entry.members.length;\n`);
  assert.equal(grown.length, 1, `one appended member read gave ${grown.length} finding(s): ${JSON.stringify(grown)}`);
  assert.ok(grown[0].includes(quiet.file) && grown[0].includes(JSON.stringify(quiet.why)),
    `the red for ${quiet.file} does not name the file and quote its excuse: ${grown[0]}`);

  // The other direction: an excuse conceding reads the file does not make.
  const shrunk = excuseDrift([{ ...quiet, reads: ["member-table"] }], text);
  assert.ok(shrunk.length === 1 && shrunk[0].includes("no longer"),
    `an excuse conceding a member read on ${quiet.file}, which makes none, gave ${JSON.stringify(shrunk)}`);

  // And an excuse that says nothing checkable is red, whatever its file reads.
  const { reads: _gone, ...unstated } = quiet;
  assert.ok(excuseDrift([unstated], text).some((f) => f.includes("no `reads`")),
    "an excuse with no `reads` passed, so a reason can again be held to nothing but its presence");
});

test("a value binding rendered in two entries is compared here, and not only by the generator", () => {
  let bound = 0;
  for (const list of pairedEntries) {
    const body = tokenFile.entries.find((e) => e.kind === "schema" && e.name === list.carried_by.schema);
    assert.ok(
      body,
      `\`${list.id}\` names ${JSON.stringify(list.carried_by)} as what carries its values and the file records ` +
      "no such schema",
    );
    assert.ok(
      BODIES[body.name],
      `\`${list.id}\` is rendered twice and ${body.name} is not a body this client compiles, so agreeing with it ` +
      "reaches no reader. The comparison above is what turns this one into a chain; without it both entries can " +
      "be right about each other and wrong about the client",
    );

    // The predicate's sibling has to be carried by every entry of that body,
    // or the condition is one no reader can evaluate on a conforming answer.
    const decider = body.members.find((m) => m.name === list.carried_by.member);
    assert.equal(
      decider?.required, true,
      `\`${list.carried_by.member}\` is ${decider ? JSON.stringify(decider.required) : "not a member"} of ` +
      `${body.name}, and a condition keyed on a member that may be absent is one no reader can evaluate`,
    );

    for (const lm of list.members) {
      const bm = body.members.find((m) => m.name === lm.name);
      assert.ok(bm, `${list.id} binds \`${lm.name}\` and ${body.name} does not list it`);

      // Against EACH OTHER and not each against a constant: the failure this
      // closes is two renderings of one fact drifting apart, and a test that
      // pins each to its own expected value passes happily while they do.
      assert.deepEqual(
        { required: lm.required, when: lm.when },
        { required: bm.required, when: bm.when },
        `\`${lm.name}\` is ${JSON.stringify(lm.required)} on ${JSON.stringify(lm.when)} in ${list.id} and ` +
        `${JSON.stringify(bm.required)} on ${JSON.stringify(bm.when)} in ${body.name}. One fact, two renderings, ` +
        "and they have parted",
      );
      assert.equal(
        lm.required, "conditional",
        `${list.id}: \`${lm.name}\` is published ${JSON.stringify(lm.required)}. §0.8 binds it to some of this ` +
        "list's values and not others, and anything but `conditional` is a body that passes carrying nothing",
      );
      assert.ok(
        machineReadable(lm.when) && Object.keys(lm.when)[0] === "iff",
        `${list.id}: \`${lm.name}\` states ${JSON.stringify(lm.when)}. A value binding is absent where it does ` +
        "not apply, which is the reverse half and is `iff`; `if` leaves the member permitted for every other " +
        "value of the list, which is the looser reading this vocabulary exists to close",
      );
      assert.doesNotThrow(
        () => conditionalProblems(list.name, {}, [[lm.name, lm.required, lm.when]]),
        `${list.id}: \`${lm.name}\`'s published \`when\` is one this reader cannot evaluate. The list entry exists ` +
        "so that a reader holding it need not go looking two entries away, and one it cannot read is worse than " +
        "the trip",
      );
      assert.ok(
        typeof lm.why === "string" && lm.why.length > 0,
        `${list.id}: \`${lm.name}\` states a condition and carries no \`why\`, and a condition whose reason is ` +
        "not written down is relaxed rather than investigated",
      );
      bound += 1;
    }
  }
  assert.ok(
    bound >= 2,
    `${bound} bound members were compared across ${pairedEntries.length} paired entries. §0.8's notice-status ` +
    "clause carries two; a pairing that resolves to nothing compares nothing and passes",
  );
});

test("a member outside that comparison carries no condition, or the failure names it", () => {
  const conditions = [];
  for (const e of membered) {
    for (const m of e.members) {
      if (m.required !== "conditional" && !machineReadable(m.when)) continue;
      const bucket = isCompiled(e)
        ? "compiled"
        : e.carried_by
          ? "paired"
          : isToolRead(e)
            ? "tool"
            : "unread";
      conditions.push({ where: `${e.id} \`${m.name}\``, bucket });
    }
  }

  // The floor, before anything is said about what was found: a census over no
  // conditions reports no stray ones.
  assert.ok(
    conditions.length >= 9,
    `the file publishes ${conditions.length} conditions and there were 9 at contract 0.30.0. A census that finds ` +
    "none proves nothing about the ones it was written for",
  );
  assert.ok(
    ["compiled", "paired", "tool"].every((b) => conditions.some((c) => c.bucket === b)),
    `conditions by bucket: ${JSON.stringify(conditions)}. Six were compiled, two paired and one tool-read at ` +
    "contract 0.30.0; a bucket that has emptied is a comparison that has stopped happening, not a file that " +
    "has got simpler",
  );

  assert.deepEqual(
    conditions.filter((c) => c.bucket === "unread").map((c) => c.where), [],
    "a condition is published on an entry nothing in astra-registry reads: not a body this client compiles, and " +
    "not an entry whose `carried_by` points at one. Either give it a reader — compile the body, or publish the " +
    "`carried_by` that pairs it with a compiled one — or the contract has stated a rule that only its generator " +
    "will ever run, which is where `list:notice_status` spent contract 0.29.0",
  );
});

test("the bot audience is the token file's, and shadow's exemption is the token file's", () => {
  const audience = tokenFile.entries.find((e) => e.kind === "audience" && e.name === "bot");
  assert.ok(audience, "the token file records no bot audience");
  assert.equal(BOT_AUDIENCE, audience.value);

  const member = tokenFile.entries.find((e) => e.kind === "required_member" && e.name === "shadow");
  assert.ok(member, "the token file records no required member `shadow`");
  assert.match(member.applies_to, /except `astra\.plugins\.wake-ack\/1`/);
  assert.equal(SHADOW_EXEMPT, "astra.plugins.wake-ack/1");

  // The one success body with no `shadow` is the exempt one, and every other
  // success body this client reads has it as a required member.
  for (const [name, def] of Object.entries(BODIES)) {
    if (def.role !== "success") continue;
    // `r === true` and not `r`: a `shadow` narrowed to `conditional` would be a
    // marker that is sometimes absent, and §4.2 makes it required outright.
    const has = def.members.some(([m, r]) => m === "shadow" && r === true);
    assert.equal(has, name !== SHADOW_EXEMPT, `${name}: \`shadow\` required = ${has}`);
  }
});

test("the closed lists this client names are the token file's", () => {
  const list = (name) => {
    const e = tokenFile.entries.find((x) => x.kind === "closed_list" && x.name === name);
    assert.ok(e, `the token file records no closed list ${name}`);
    return e.values;
  };
  // The item-level stop status (0.13.0, n13) and the notice query's kinds, read
  // out of the file rather than out of the plan's summary of it.
  assert.deepEqual(list("stop_status"), ["no_stop", "stopped", "unavailable"]);
  assert.deepEqual(list("notice_query_kind"), ["delayed", "approved", "binding_changed"]);

  // Every refusal token this client has a rule for is one the bot is an
  // acceptor of; `too_early` is not, which is why it has no rule.
  const tokens = new Map(
    tokenFile.entries.filter((e) => e.kind === "refusal_token").map((e) => [e.name, e.acceptor ?? []]),
  );
  assert.ok(tokens.size >= 20, `only ${tokens.size} refusal tokens; broken read`);
  for (const t of ["token_refused", "replay", "unavailable", "rate_limited", "invalid", "lease_not_held", "conflict"]) {
    assert.ok(tokens.get(t)?.includes("bot"), `${t} is not a token the bot accepts`);
  }
  assert.equal(tokens.get("too_early")?.includes("bot"), false, "`too_early` is a panel token (§0.8)");
});

test("TRUST-48's act outcomes and refusal codes are the token file's, both ways", () => {
  // SCOPE-9 for the two lists contract 6.10.0 adds to §0.8 (BOT-93): the bot
  // posts nothing the file does not list, and the file lists nothing the bot
  // cannot post. In the order TRUST-48 asks its checks, which is the order the
  // verifier names them in, so a reordering on either side is a finding.
  const list = (name) => tokenFile.entries.find((e) => e.kind === "closed_list" && e.name === name);
  const codes = list("operator_act_refusal_codes");
  const outcomes = list("operator_act_results");
  assert.ok(codes && outcomes, `the token file (${tokenFile.contract_version}) records no operator-act lists`);
  assert.deepEqual(codes.values, [...ACT_CODES], "bot/lib/operator-act.mjs's ACT_CODES and §0.8's operator-act refusal codes have parted");
  assert.equal(codes.accepts_unlisted, undefined, "§0.8 closes the operator-act codes in both directions");
  for (const e of [codes, outcomes]) {
    assert.deepEqual([e.emitter, e.acceptor], [["bot"], ["service"]], `${e.name} travels bot → service`);
  }
  // Every outcome the file lists composes, and nothing else does.
  const jti = "a".repeat(32);
  for (const outcome of outcomes.values) {
    const body = outcome === "applied"
      ? operatorActResult({ jti, outcome, commit: "b".repeat(40) })
      : operatorActResult({ jti, outcome, refusal_code: ACT_CODES[0] });
    assert.equal(body.outcome, outcome);
  }
  assert.deepEqual(outcomes.values, ["applied", "refused"]);
  assert.throws(() => operatorActResult({ jti, outcome: "deferred" }), /is not an act outcome/,
    "a deferred act is answered by no result at all (BOT-93), never by a third outcome");
});

test("each disjunction is two biconditionals in the file, and the module reads both halves", () => {
  // The token file's readme: "A disjunction is published as two biconditionals
  // and never as a group: each member of the pair is `conditional`, and a
  // reader that requires both refuses every conforming body of that schema …
  // a reader who implemented one of the two and not the other would get the
  // looser reading of the member they skipped."
  //
  // This is what replaced `EITHER_MEMBERS`. That list excepted these four
  // members from a requiredness the file used to state and no longer does; the
  // conditions below are what the file states instead, and they are read rather
  // than excepted. The test that stood here asserted each of the four was
  // compiled `required: true` — which was the wrong half of the coupling by the
  // time 0.28.0 landed, and passed anyway.
  for (const [schema, pair] of [
    ["astra.plugins.bot-result/1", ["state", "wait"]],
    ["astra.plugins.bot-service-decision-result/1", ["commit", "refusal_code"]],
  ]) {
    const entry = tokenFile.entries.find((e) => e.kind === "schema" && e.name === schema);
    assert.ok(entry, `the token file records no ${schema}`);
    for (const m of pair) {
      const published = entry.members.find((x) => x.name === m);
      assert.ok(published, `${schema}: the token file records no \`${m}\``);
      assert.equal(
        published.required, "conditional",
        `${schema}: \`${m}\` is published ${JSON.stringify(published.required)}. A disjunction is two ` +
        "conditionals; a required half of one is a body no party can send",
      );
      assert.ok(
        "iff" in (published.when ?? {}),
        `${schema}: \`${m}\`'s condition is \`${Object.keys(published.when ?? {})}\` and not \`iff\`. Only \`iff\` ` +
        "forbids the member where its predicate does not hold, and that half is the whole of \"never both\"",
      );
      assert.equal(
        BODIES[schema].members.find(([name]) => name === m)?.[1], "conditional",
        `${schema}: \`${m}\` is compiled as something other than \`conditional\``,
      );
      assert.ok(published.why, `${schema}: \`${m}\` is conditional and carries no \`why\``);
    }
  }
});

test("a condition is read in both directions, and `if` is not read as `iff`", () => {
  // The two halves, driven over a synthetic member table so that each is
  // provoked on its own rather than left to whichever branch a real body
  // happens to reach first.
  const iff = [["commit", "conditional", { iff: { outcome: ["applied"] } }]];
  assert.deepEqual(conditionalProblems("S", { outcome: "applied", commit: "c" }, iff), []);
  assert.deepEqual(conditionalProblems("S", { outcome: "refused" }, iff), []);
  assert.match(
    conditionalProblems("S", { outcome: "applied" }, iff).join("\n"),
    /`commit` is required by S where `outcome` is one of `applied` and is absent/,
  );
  assert.match(
    conditionalProblems("S", { outcome: "refused", commit: "c" }, iff).join("\n"),
    /`commit` is carried by S and its `iff` forbids it except where `outcome` is one of `applied`/,
  );

  // `if` requires where the predicate holds and says NOTHING where it does not.
  // Reading it as `iff` would forbid what the contract permits, which is the
  // mirror of the defect this entry is about.
  const cond = [["commit", "conditional", { if: { outcome: ["applied"] } }]];
  assert.match(conditionalProblems("S", { outcome: "applied" }, cond).join("\n"), /is required by S where/);
  assert.deepEqual(
    conditionalProblems("S", { outcome: "refused", commit: "c" }, cond), [],
    "`if` says nothing where its predicate does not hold; forbidding here would invent the half it does not state",
  );

  // The three predicate shapes the readme publishes, and the refusal.
  assert.equal(predicateHolds({ wait: "absent" }, { state: "published" }), true);
  assert.equal(predicateHolds({ wait: "absent" }, { wait: { code: "W" } }), false);
  assert.equal(predicateHolds({ code: ["M_APPEAL"] }, { code: "M_APPEAL" }), true);
  assert.equal(predicateHolds({ code: ["M_APPEAL"] }, {}), false);
  assert.equal(predicateHolds({ code: { not: ["M_APPEAL"] } }, { code: "M_DELIST" }), true);
  assert.equal(
    predicateHolds({ code: { not: ["M_APPEAL"] } }, {}), false,
    "a complement is over the values the member may take, and a member that is not carried has none",
  );
  assert.throws(() => predicateHolds({ code: "M_APPEAL" }, {}), /cannot evaluate/);
  assert.throws(() => predicateHolds({ a: ["x"], b: ["y"] }, {}), /cannot evaluate/);

  // And a table this reader cannot evaluate is refused, never read as
  // unconditioned — the readme calls that the looser direction and closes it.
  assert.throws(
    () => conditionalProblems("S", {}, [["commit", "conditional", undefined]]),
    /states no `when`/,
  );
  assert.throws(
    () => conditionalProblems("S", {}, [["commit", "conditional", { if: { a: ["x"] }, iff: { a: ["x"] } }]]),
    /never both and never neither/,
  );
});

// ───────────────────────────────────────────────────────────────────────────
// Composing a request
// ───────────────────────────────────────────────────────────────────────────

test("every composed body names its schema, and an unnamed member is refused", () => {
  const body = JSON.parse(composeBody("astra.plugins.bot-register/1", {
    repo: "someone/quiet", repository_id: "42", tag: "v1.0.0", trigger: "poll",
  }));
  assert.equal(body.schema, "astra.plugins.bot-register/1");
  assert.deepEqual(Object.keys(body).sort(), ["repo", "repository_id", "schema", "tag", "trigger"]);

  assert.throws(
    () => composeBody("astra.plugins.bot-register/1", { repo: "a/b", tag: "v1", trigger: "poll", extra: 1 }),
    /`extra` is not a member/,
    "the WRITE side stays strict (M-T3.1): a member no schema names is a bug here, not a SCOPE-3 extension",
  );
  assert.throws(
    () => composeBody("astra.plugins.bot-register/1", { repo: "a/b", trigger: "poll" }),
    /`tag` is required/,
  );
  assert.throws(
    () => composeBody("astra.plugins.bot-registered/1", { submission_id: "s" }),
    /is a success body and this side does not write it/,
  );
});

test("`run_id` and `run_attempt` are refused by name, whatever else is right", () => {
  assert.deepEqual([...FROM_TOKEN_ONLY], ["run_id", "run_attempt"]);
  for (const member of FROM_TOKEN_ONLY) {
    assert.throws(
      () => composeBody("astra.plugins.bot-result/1", {
        submission_id: "s1", state: "published", reasons: [], [member]: "9",
      }),
      new RegExp(`\`${member}\` is in the body`),
      "contract BOT-58: the service takes both from the verified token, so a body carrying one is a body that " +
      "could name another run",
    );
  }
});

test("a result carries `state` or `wait`, never both and never neither", () => {
  const withState = JSON.parse(composeBody("astra.plugins.bot-result/1", {
    submission_id: "s1", state: "published", reasons: [],
  }));
  assert.equal(withState.state, "published");
  assert.equal("wait" in withState, false);

  const withWait = JSON.parse(composeBody("astra.plugins.bot-result/1", {
    submission_id: "s1", reasons: [],
    wait: { code: W_SERVICE_UNREACHABLE, started_at: "2026-09-21T00:00:00Z", cause: "no answer", earliest_retry_at: null },
  }));
  assert.equal(withWait.wait.code, W_SERVICE_UNREACHABLE);

  // Neither, and both — each named by the member it is wrong about rather than
  // by a local count of the pair. `state` and `wait` are two biconditionals on
  // each other's absence, so "neither" trips both requiring halves and "both"
  // trips both forbidding ones.
  assert.throws(
    () => composeBody("astra.plugins.bot-result/1", { submission_id: "s1", reasons: [] }),
    /`state` is required .* `wait` is absent[\s\S]*`wait` is required .* `state` is absent/,
  );
  assert.throws(
    () => composeBody("astra.plugins.bot-result/1", {
      submission_id: "s1", reasons: [], state: "published", wait: { code: "W" },
    }),
    /`state` is carried .* forbids it[\s\S]*`wait` is carried .* forbids it/,
  );
});

test("`outcome` decides which of the service-decision pair is carried, which no `either` list could", () => {
  const applied = JSON.parse(composeBody("astra.plugins.bot-service-decision-result/1", {
    service_decision_id: "d1", outcome: "applied", commit: "a".repeat(40),
  }));
  assert.equal(applied.commit, "a".repeat(40));
  const refused = JSON.parse(composeBody("astra.plugins.bot-service-decision-result/1", {
    service_decision_id: "d1", outcome: "refused", refusal_code: "kind_refused",
  }));
  assert.equal(refused.refusal_code, "kind_refused");

  assert.throws(
    () => composeBody("astra.plugins.bot-service-decision-result/1", {
      service_decision_id: "d1", outcome: "applied", commit: "a".repeat(40), refusal_code: "kind_refused",
    }),
    /`refusal_code` is carried .* forbids it except where `outcome` is one of `refused`/,
  );

  // The case the deleted `EITHER_MEMBERS` accepted: exactly one of the pair,
  // and the wrong one for the outcome. A list that only counts the pair cannot
  // see this; the published conditions name the member that decides.
  assert.throws(
    () => composeBody("astra.plugins.bot-service-decision-result/1", {
      service_decision_id: "d1", outcome: "applied", refusal_code: "kind_refused",
    }),
    /`commit` is required .* `outcome` is one of `applied`, `held`, `cancelled` and is absent/,
    "0.28.0 published `outcome` as what decides between the two; a local `exactly one of the pair` check composed " +
    "a body the contract forbids and nothing was there to say so",
  );
  assert.throws(
    () => composeBody("astra.plugins.bot-service-decision-result/1", {
      service_decision_id: "d1", outcome: "refused", commit: "a".repeat(40),
    }),
    /`refusal_code` is required .* `outcome` is one of `refused` and is absent/,
  );
});

test("a success body's conditional members are read the same way, and an unreadable one withholds", () => {
  // No §4.2 success body has a `conditional` member today, so the wiring from
  // `successProblems` into the condition reader is provoked here on a
  // definition of this test's own — a branch reachable in no environment is a
  // branch nobody has watched fail.
  const def = {
    role: "success",
    members: [["shadow", true], ["state", "conditional", { iff: { wait: "absent" } }]],
  };
  assert.deepEqual(
    successProblems("x/1", { schema: "x/1", shadow: false, state: "published" }, def).problems, [],
  );
  assert.match(
    successProblems("x/1", { schema: "x/1", shadow: false }, def).problems.join("\n"),
    /`state` is required by x\/1 where `wait` is absent and is absent/,
  );
  assert.match(
    successProblems("x/1", { schema: "x/1", shadow: false, state: "p", wait: {} }, def).problems.join("\n"),
    /`state` is carried by x\/1 and its `iff` forbids it/,
  );

  // A `when` this reader cannot evaluate is a PROBLEM on the read side and not
  // a throw: the answer is withheld as shadow and alerts, where a throw would
  // fail a run over a table this repository owns and the service never sent.
  const broken = { role: "success", members: [["state", "conditional", { iff: { a: 7 } }]] };
  assert.match(
    successProblems("x/1", { schema: "x/1" }, broken).problems.join("\n"),
    /cannot evaluate/,
  );
});

// ───────────────────────────────────────────────────────────────────────────
// Reading an answer: SCOPE-3, and the marker that must be there
// ───────────────────────────────────────────────────────────────────────────

/**
 * The smallest body that satisfies a schema's required members.
 *
 * `required !== true` and not `!required`: a `conditional` member is carried
 * exactly under its own condition and is not part of any body's floor.
 */
const minimal = (schema) => {
  const body = { schema };
  for (const [member, required] of BODIES[schema].members) {
    if (member === "schema" || required !== true) continue;
    body[member] = member === "shadow" ? false : member === "items" || member === "leases" ||
      member === "submissions" || member === "service_decisions" || member === "reasons" ? [] : "x";
  }
  return body;
};

test("a success body carrying an unnamed member is accepted and parsed normally", () => {
  const read = Object.entries(BODIES).filter(([, d]) => d.role === "success");
  assert.ok(read.length >= 8, `only ${read.length} success bodies; broken read`);
  for (const [schema] of read) {
    const body = { ...minimal(schema), x: { anything: [1, 2, 3] } };
    assert.deepEqual(
      successProblems(schema, body).problems, [],
      `${schema}: an unknown member was a problem. SCOPE-3 binds every party — "within /n only optional members ` +
      `are added and readers ignore unknown ones" — and this client is a reader (attack M-1)`,
    );
  }
});

test("a success body missing a required member is a problem, so the scan is not vacuous", () => {
  const body = minimal("astra.plugins.bot-verdict/1");
  delete body.eligibility;
  assert.match(successProblems("astra.plugins.bot-verdict/1", body).problems.join("\n"), /`eligibility` is required/);

  const wrongSchema = minimal("astra.plugins.bot-ack/1");
  wrongSchema.schema = "astra.plugins.bot-registered/1";
  assert.match(successProblems("astra.plugins.bot-ack/1", wrongSchema).problems.join("\n"), /names schema/);
});

test("the wake hint's answer carries no `shadow` and is not asked for one", () => {
  assert.deepEqual(successProblems(SHADOW_EXEMPT, JSON.parse(WAKE_ACK_BODY)).problems, []);
});

test("an item whose stop status is `unavailable` is split out, and the rest are not", () => {
  const body = {
    schema: "astra.plugins.bot-gates/1", shadow: false,
    items: [
      { submission_id: "s1", fingerprint: "f1", stop_status: "no_stop", decisions: [] },
      { submission_id: "s2", fingerprint: "f2", stop_status: "unavailable", decisions: [] },
      { submission_id: "s3", fingerprint: "f3", stop_status: "stopped", decisions: [] },
    ],
  };
  const { answered, waiting } = splitGateItems(body);
  assert.deepEqual(answered.map((i) => i.submission_id), ["s1", "s3"]);
  assert.deepEqual(waiting.map((i) => i.submission_id), ["s2"]);
});

// ───────────────────────────────────────────────────────────────────────────
// The token
// ───────────────────────────────────────────────────────────────────────────

test("a job with no Actions token endpoint is refused, and not treated as a skip", () => {
  assert.equal(mintProblems({}).length, 2);
  assert.match(mintProblems({}).join("\n"), /id-token: write/);
  assert.equal(mintProblems({
    ACTIONS_ID_TOKEN_REQUEST_URL: "https://x/?a=1", ACTIONS_ID_TOKEN_REQUEST_TOKEN: "t",
  }).length, 0);
});

test("a token minted outside environment plugins-service never leaves `mintToken`", async () => {
  const s = await stub(() => ok({}), { tokenClaims: { environment: "bot-state" } });
  try {
    await assert.rejects(
      () => mintToken({ env: s.env, log: journalLog(s.journal) }),
      /`environment` is "bot-state"/,
      "contract ID-34 pins `environment` to plugins-service. GitHub exposes no environment name to a step, so " +
      "the refusal is a read of the token's own claim and not of the runner",
    );
    // And the mask still went out: the token was in this process either way.
    assert.ok(s.journal.some((e) => e.kind === "log" && e.line.startsWith("::add-mask::")));
  } finally {
    await s.close();
  }
});

test("a token minted for another audience never leaves `mintToken`", async () => {
  const s = await stub(() => ok({}), { tokenClaims: { aud: "https://api.minice.ai/plugins/v1/author" } });
  try {
    await assert.rejects(() => mintToken({ env: s.env, log: journalLog(s.journal) }), /`aud` is/);
  } finally {
    await s.close();
  }
  assert.deepEqual(claimProblems({ aud: BOT_AUDIENCE, environment: ENVIRONMENT }), []);
});

test("`--claims` prints what OPEN-OPS-13 measures and never the token", () => {
  const claims = decodeClaims(fakeToken({ run_id: 17301999999, jti: "the-replay-key" }));
  const rows = claimsReport(claims);
  const text = rows.join("\n");
  assert.match(text, /job_workflow_ref = "mihailinl\/astra-registry[^"]*" \(string\)/);
  assert.match(text, /run_id = 17301999999 \(number\)/, "the JSON type is the measurement (§0.7 records it)");
  assert.match(text, /run_attempt = "1" \(string\)/);
  assert.match(text, /^jti sha256:[0-9a-f]{16} \(string\)$/m);
  assert.equal(text.includes("the-replay-key"), false, "ID-33 keys its replay refusal on `jti`");
  assert.equal(text.includes("eyJ"), false, "no part of the token appears");
});

// ───────────────────────────────────────────────────────────────────────────
// Calls
// ───────────────────────────────────────────────────────────────────────────

const client = (s, extra = {}) => {
  const errors = [];
  const c = createClient({
    workflow: "ingest", base: s.base, env: s.env, log: journalLog(s.journal, errors), ...extra,
  });
  c.errors = errors;
  return c;
};

const REGISTER = { repo: "someone/quiet", repository_id: "42", tag: "v1.0.0", trigger: "poll" };

test("a claim from the moderation table is refused locally, before any socket", async () => {
  const s = await stub(() => ok({}));
  try {
    const c = createClient({ workflow: "moderation", base: s.base, env: s.env, log: journalLog(s.journal) });
    await assert.rejects(
      () => c.call("claim", { wanted: 3 }),
      /is not an operation of the moderation workflow/,
      "BOT-91: the service refuses a call whose token's `job_workflow_ref` names the other workflow with " +
      "`token_refused`, and BOT-63 fails the run on that. Discovering it at the far end costs a run",
    );
    assert.equal(s.calls.length, 0, "nothing reached the service");
    assert.equal(s.tokens.length, 0, "and no token was minted for it");
  } finally {
    await s.close();
  }
});

test("the mask precedes first use", async () => {
  const s = await stub(() => ok({ schema: "astra.plugins.bot-registered/1", shadow: false, submission_id: "s1" }));
  try {
    const c = client(s);
    const answer = await c.call("register", REGISTER);
    assert.equal(answer.ok, true);

    const firstMask = s.journal.findIndex((e) => e.kind === "log" && e.line.startsWith("::add-mask::"));
    const firstAuthed = s.journal.findIndex((e) => e.kind === "request" && e.authorization !== null);
    assert.ok(firstMask >= 0, "no `::add-mask::` was written at all");
    assert.ok(firstAuthed >= 0, "no request carried the token, so there was nothing to mask it for");
    assert.ok(
      firstMask < firstAuthed,
      `the mask is entry ${firstMask} and the first request carrying the token is entry ${firstAuthed}. The runner's ` +
      "logs are public; a mask registered after the bytes have left is a mask for the next line",
    );
    // The token in the log is the token on the wire.
    const masked = s.journal[firstMask].line.slice("::add-mask::".length);
    assert.equal(s.journal[firstAuthed].authorization, `Bearer ${masked}`);
  } finally {
    await s.close();
  }
});

test("a redirect is refused, followed by nothing", async () => {
  const s = await stub(() => ({ status: 302, headers: { Location: "https://elsewhere.example/plugins/v1/bot/submissions" }, raw: "" }));
  try {
    const c = client(s);
    await assert.rejects(
      () => c.call("register", REGISTER),
      (e) => e instanceof ServiceRunFailure && /a redirect/.test(e.message),
      "registry plan BOT-20: the base is compiled in and no redirect is followed to another host",
    );
    assert.equal(s.calls.length, 1, "it did not retry a redirect, and it did not follow it");
    assert.equal(c.alerts.length, 1);
    assert.equal(c.alerts[0].operation, "register");
  } finally {
    await s.close();
  }
});

for (const token of ["token_refused", "replay"]) {
  test(`\`${token}\` fails the run with an alert`, async () => {
    const s = await stub(() => refusal(token, "no", {}, 401));
    try {
      const c = client(s);
      await assert.rejects(
        () => c.call("register", REGISTER),
        (e) => e instanceof ServiceRunFailure && e.token === token,
        "registry plan BOT-63",
      );
      assert.equal(c.alerts.length, 1, "one alert, naming the token");
      assert.match(c.alerts[0].detail, new RegExp(token));
      assert.equal(s.calls.length, 1, "a refused token is never retried");
    } finally {
      await s.close();
    }
  });
}

for (const [what, plan] of [
  ["`unavailable`", () => refusal("unavailable")],
  ["`rate_limited`", () => refusal("rate_limited", "slow down", { retry_after: 30 }, 429)],
  ["an HTML 404 with no refusal body", () => ({ status: 404, headers: { "Content-Type": "text/html" }, raw: "<html>no</html>" })],
]) {
  test(`${what} gives ${W_SERVICE_UNREACHABLE} after ${MAX_ATTEMPTS} attempts, with an alert`, async () => {
    const s = await stub(plan);
    try {
      const c = client(s);
      const answer = await c.call("register", REGISTER);
      assert.equal(answer.ok, false);
      assert.equal(answer.wait, W_SERVICE_UNREACHABLE, "contract ID-9");
      assert.equal(answer.attempts, MAX_ATTEMPTS, "registry plan BOT-63: at most 3 attempts per call per run");
      assert.equal(s.calls.length, MAX_ATTEMPTS);
      assert.equal(c.alerts.length, 1, "one alert per call, not one per attempt");
    } finally {
      await s.close();
    }
  });
}

test("retries send identical bytes, and a fresh token each time", async () => {
  const s = await stub(() => refusal("unavailable"));
  try {
    const c = client(s);
    await c.call("register", REGISTER);
    assert.equal(s.calls.length, MAX_ATTEMPTS);
    const bodies = new Set(s.calls.map((call) => call.raw));
    assert.equal(
      bodies.size, 1,
      `${bodies.size} distinct bodies over ${MAX_ATTEMPTS} attempts. The body is built once per CALL and ` +
      "re-sent byte for byte, so a retry cannot become a second, differently-worded request (BOT-63)",
    );
    const auths = new Set(s.calls.map((call) => call.authorization));
    assert.equal(
      auths.size, MAX_ATTEMPTS,
      "every attempt carries a freshly minted token. Contract ID-33 refuses a `jti` already seen, so a retry " +
      "re-sending the first attempt's token would be refused as the `replay` it is, and BOT-63 fails the run on " +
      "`replay`. One token per call (BOT-3) is a ceiling on reuse, not a licence to reuse across attempts",
    );
    assert.equal(s.tokens.length, MAX_ATTEMPTS);
  } finally {
    await s.close();
  }
});

test("an `unavailable` with `Retry-After` is a stated wait: silent once, loud twice", async () => {
  const s = await stub(() => refusal("unavailable", "the mirror has not fetched it", {}, 503, { "Retry-After": "30" }));
  try {
    const c = client(s);
    const first = await c.call("register", REGISTER);
    assert.equal(first.wait, W_SERVICE_UNREACHABLE);
    assert.equal(first.stated, true);
    assert.equal(first.retryAfter, "30");
    assert.equal(first.attempts, 1, "a stated wait is not retried: the service said when to come back");
    assert.deepEqual(
      c.alerts, [],
      "B-T3.6's W0 drill reaches exactly this on its first run after reg.80a — the service's mirror has not " +
      "fetched the new commit, so its content rule's outcome is `absent` rather than `differs`, it answers " +
      "`unavailable` with Retry-After 30, wakes a fetch and leaves the mode unchanged. A bot-side alert there " +
      "makes a walk record a failure of something it is not testing (attack m-1)",
    );

    const second = await c.call("register", REGISTER);
    assert.equal(second.wait, W_SERVICE_UNREACHABLE);
    assert.equal(c.alerts.length, 1, "the second stated wait in a run is the service not catching up");
    assert.match(c.alerts[0].detail, /second stated wait/);
  } finally {
    await s.close();
  }
});

test("an `unavailable` with no `Retry-After` alerts at once, which is how the two differ", async () => {
  const s = await stub(() => refusal("unavailable"));
  try {
    const c = client(s);
    const answer = await c.call("register", REGISTER);
    assert.equal(answer.wait, W_SERVICE_UNREACHABLE);
    assert.equal(answer.stated, undefined);
    assert.equal(c.alerts.length, 1, "no `Retry-After` is an outage, and the first one alerts");
  } finally {
    await s.close();
  }
});

test("`invalid`, `lease_not_held` and `conflict` come back to the caller, unalerted", async () => {
  for (const token of ["invalid", "lease_not_held", "conflict"]) {
    const s = await stub(() => refusal(token, "that is not right", {}, 409));
    try {
      const c = client(s);
      const answer = await c.call("register", REGISTER);
      assert.equal(answer.ok, false);
      assert.equal(answer.refused, token);
      assert.equal(answer.message, "that is not right");
      assert.equal(s.calls.length, 1, "a decided refusal is an answer and is not retried");
      assert.deepEqual(c.alerts, [], `${token} is the service answering, not the service failing`);
    } finally {
      await s.close();
    }
  }
});

test("`too_early` is a panel token: it gives a wait and an alert, never a guess", async () => {
  const s = await stub(() => refusal("too_early", "not yet", { retry_after: 60 }, 409));
  try {
    const c = client(s);
    const answer = await c.call("register", REGISTER);
    assert.equal(answer.wait, W_SERVICE_UNREACHABLE);
    assert.equal(answer.unknownToken, "too_early");
    assert.equal(c.alerts.length, 1);
    assert.equal(s.calls.length, 1);
  } finally {
    await s.close();
  }
});

test("a refusal body carrying an unnamed member is still read (SCOPE-3, the read side)", async () => {
  const s = await stub(() => refusal("invalid", "no", { x: { deep: true } }, 400));
  try {
    const c = client(s);
    const answer = await c.call("register", REGISTER);
    assert.equal(answer.refused, "invalid");
  } finally {
    await s.close();
  }
});

test("a `shadow: true` answer is returned as shadow and does not alert", async () => {
  const s = await stub(() => ok({ schema: "astra.plugins.bot-leases/1", shadow: true, leases: [] }));
  try {
    const c = client(s);
    const answer = await c.call("claim", { wanted: 3 });
    assert.equal(answer.ok, true);
    assert.equal(answer.shadow, true);
    assert.equal(answer.unreadable, false);
    assert.equal(c.withheld(answer), true, "BOT-92: nothing is committed for the work this answer names");
    assert.deepEqual(c.alerts, [], "shadow is the service working as ID-71 says, not a fault");
  } finally {
    await s.close();
  }
});

test("an answer missing `shadow` fails its schema: shadow, and an alert", async () => {
  const s = await stub(() => ok({ schema: "astra.plugins.bot-leases/1", leases: [] }));
  try {
    const c = client(s);
    const answer = await c.call("claim", { wanted: 3 });
    assert.equal(answer.ok, true);
    assert.equal(answer.shadow, true, "never a real answer");
    assert.equal(answer.unreadable, true);
    assert.equal(c.withheld(answer), true);
    assert.equal(c.alerts.length, 1);
    assert.match(c.alerts[0].detail, /`shadow` is required/);
  } finally {
    await s.close();
  }
});

test("a `shadow` that is not a boolean is not a shadow answer either", async () => {
  const s = await stub(() => ok({ schema: "astra.plugins.bot-leases/1", shadow: "false", leases: [] }));
  try {
    const c = client(s);
    const answer = await c.call("claim", { wanted: 3 });
    assert.equal(answer.shadow, true);
    assert.equal(answer.unreadable, true);
    assert.match(c.alerts[0].detail, /required boolean/);
  } finally {
    await s.close();
  }
});

test("a gates body of three items: one waits alone, two are acted on, the run stays green", async () => {
  const s = await stub(() => ok({
    schema: "astra.plugins.bot-gates/1", shadow: false,
    items: [
      { submission_id: "s1", fingerprint: "f1", stop_status: "no_stop", decisions: [] },
      { submission_id: "s2", fingerprint: "f2", stop_status: "unavailable", decisions: [] },
      { submission_id: "s3", fingerprint: "f3", stop_status: "stopped", decisions: [{ code: "M_DELIST" }] },
    ],
  }));
  try {
    const c = client(s);
    const answer = await c.call("gates", { items: [{ submission_id: "s1", fingerprint: "f1" }] });
    assert.equal(answer.ok, true, "an item-level `unavailable` never fails the call");
    assert.equal(answer.wait, undefined, "and it is not mapped to W_SERVICE_UNREACHABLE (0.13.0, n13)");
    assert.equal(answer.shadow, false);
    assert.deepEqual(answer.items.map((i) => i.submission_id), ["s1", "s3"]);
    assert.deepEqual(answer.waiting.map((i) => i.submission_id), ["s2"]);
    assert.deepEqual(
      c.alerts, [],
      "SERVE-93 cannot resolve that one stop after a restore. Treating it as a call-level `unavailable` would " +
      "lose all three, which is the loss n13 was about",
    );
    // No B.7 code is attached, and that absence is the rule: the contract names
    // none for this, `W_SERVICE_UNREACHABLE` is the call-level one and §4.2
    // says this is not that, and a code invented here would be a name three
    // parties do not have.
    assert.equal("wait" in answer.waiting[0], false);
  } finally {
    await s.close();
  }
});

test("a first attempt that fails and a second that answers is one call, one body, no alert", async () => {
  const s = await stub((call, n) =>
    n === 1
      ? { status: 500, headers: { "Content-Type": "text/html" }, raw: "<html>bad gateway</html>" }
      : ok({ schema: "astra.plugins.bot-registered/1", shadow: false, submission_id: "s1" }));
  try {
    const c = client(s);
    const answer = await c.call("register", REGISTER);
    assert.equal(answer.ok, true);
    assert.equal(answer.body.submission_id, "s1");
    assert.equal(answer.attempts, 2);
    assert.equal(new Set(s.calls.map((x) => x.raw)).size, 1);
    assert.deepEqual(c.alerts, [], "a call that succeeded on its second attempt succeeded");
  } finally {
    await s.close();
  }
});

test("the satisfiable direction: every ingest operation answers, and none of it alerts", async () => {
  const answers = {
    "/plugins/v1/bot/submissions": { schema: "astra.plugins.bot-registered/1", shadow: false, submission_id: "s1" },
    "/plugins/v1/bot/leases": { schema: "astra.plugins.bot-leases/1", shadow: false, leases: [] },
    "/plugins/v1/bot/verdicts": {
      schema: "astra.plugins.bot-verdict/1", shadow: false, token_state: "bound",
      minted_for_repository: true, eligibility: "eligible",
    },
    "/plugins/v1/bot/gates": { schema: "astra.plugins.bot-gates/1", shadow: false, items: [] },
    "/plugins/v1/bot/notice-status": {
      schema: "astra.plugins.bot-notice-status/1", shadow: false, status: "sent", accepted_at: "2026-09-21T00:00:00Z",
    },
    "/plugins/v1/bot/results": { schema: "astra.plugins.bot-ack/1", shadow: false, outcome: "accepted" },
  };
  const s = await stub((call) => ok(answers[call.url]));
  try {
    const c = client(s);
    assert.equal((await c.call("register", REGISTER)).body.submission_id, "s1");
    assert.equal((await c.call("claim", { wanted: 3 })).shadow, false);
    assert.equal((await c.call("verdict", {
      submission_id: "s1", binding_token: "t", repository_id: "42",
      repository_owner_id: "7", plugin_id: "someone.quiet",
    })).body.eligibility, "eligible");
    assert.deepEqual((await c.call("gates", { items: [] })).waiting, []);
    assert.equal((await c.call("noticeStatus", {
      submission_id: "s1", fingerprint: "f1", kind: "approved",
    })).body.status, "sent");
    assert.equal((await c.call("result", {
      submission_id: "s1", state: "published", reasons: [], decision_id: "d1", main_commit: "a".repeat(40),
    })).body.outcome, "accepted");

    assert.equal(s.calls.length, 6, "six operations, one attempt each");
    assert.deepEqual(c.alerts, [], "a check nobody can pass is not a check");
    assert.equal(
      new Set(s.calls.map((x) => x.authorization)).size, 6,
      "one token per call (BOT-3), and no two calls carried the same one",
    );
    assert.deepEqual([...new Set(s.calls.map((x) => x.method))], ["POST"]);
  } finally {
    await s.close();
  }
});

test("the moderation workflow's three operations answer, and `claim` is not among them", async () => {
  const answers = {
    "/plugins/v1/bot/moderation-work": {
      schema: "astra.plugins.bot-moderation-work/1", shadow: false, submissions: [], service_decisions: [],
    },
    "/plugins/v1/bot/results": { schema: "astra.plugins.bot-ack/1", shadow: false, outcome: "duplicate" },
    "/plugins/v1/bot/service-decision-results": {
      schema: "astra.plugins.bot-ack/1", shadow: false, outcome: "accepted",
    },
  };
  const s = await stub((call) => ok(answers[call.url]));
  try {
    const errors = [];
    const c = createClient({ workflow: "moderation", base: s.base, env: s.env, log: journalLog(s.journal, errors) });
    assert.deepEqual((await c.call("moderationWork")).body.submissions, []);
    assert.equal((await c.call("result", {
      submission_id: "s1", state: "stopped", reasons: [], recorded: [{ fingerprint: "f1", decision_id: "d1" }],
    })).body.outcome, "duplicate");
    assert.equal((await c.call("serviceDecisionResult", {
      service_decision_id: "d1", outcome: "applied", commit: "b".repeat(40),
    })).body.outcome, "accepted");

    assert.equal(s.calls[0].method, "GET", "§4.2: list moderation work sends the token only");
    assert.equal(s.calls[0].raw, "");
    assert.equal(s.calls[0].contentType, null, "a GET with no body sends no Content-Type");
    assert.deepEqual(c.alerts, []);
    assert.deepEqual(Object.keys(OPERATIONS.moderation).sort(), ["moderationWork", "operatorActResult", "result", "serviceDecisionResult"]);
  } finally {
    await s.close();
  }
});

test("the default base is the compiled one, and no test's base leaked into it", () => {
  const c = createClient({ workflow: "ingest", env: {}, log: { log: () => {}, error: () => {} } });
  assert.equal(c.base, API_BASE);
  assert.equal(new URL(OPERATIONS.ingest.claim.path, c.base).toString(), "https://api.minice.ai/plugins/v1/bot/leases");
});

// ═══════════════════════════════════════════════════════════════════════════
// The ingest pipeline on the service path (registry plan B-T3.1's steps,
// B-T3.2, B-T3.3a–c, B-T3.4, B-T3.5, B-T3.6's preparation).
//
// Every job of `plugins-ingest.yml` that is built runs one module, and each
// module is driven here against fixtures: the token jobs against the stub
// above, the decision as a pure function over a lease, a verification, a
// facts file, a listing, an `ask` outcome and a git state, and the publish
// composition over a real temporary tree. Nothing here reaches the network.
// ═══════════════════════════════════════════════════════════════════════════

import os from "node:os";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  ALERT_EVENTS,
  FIRST_BINDING_WAIT_DAYS,
  OK_SCHEMA,
  OPERATOR_RETRY_HINT_MINUTES,
  OPERATOR_WINDOW_HOURS,
  UPDATE_WINDOW_HOURS,
  CHECK_FACTS_SCHEMA,
  decideSubmission,
  id41,
  heldReasonsFor,
  noticeExempt,
} from "../lib/service-decide.mjs";
import * as serviceDecide from "../lib/service-decide.mjs";

/**
 * BOT-26 (4)'s 7-day approval maximum, from contract 3.7.0 to 5.7.0. Contract
 * 5.8.0 withdrew it (OD-28) and the constant went with it; the fixtures below
 * still use the number, to date approvals and historical re-holds that would
 * have aged under it.
 */
const WITHDRAWN_APPROVAL_MAX_DAYS = 7;
import { askJob, claimJob, heldReasonsOnTree, leaseProblems, reportJob, resultBytes, verdictOutcome } from "../lib/service-jobs.mjs";
import { RESULT_KINDS, recordAgreement, resultBody } from "../lib/service-results.mjs";
import { ALERT_MEMBERS, ALERT_REQUIRED, ALERT_SCHEMA, HELD_BACK, alertProblems, commitTrailers, composePublication, finalizeResults } from "../lib/service-publish.mjs";
import { TRUST14_CODES, mergeAlerts } from "../lib/trust14.mjs";
import { ACTED_OUTCOMES, VERDICT_VALUES, leaksIn, scanFiles } from "../lib/scan-verdict-leaks.mjs";
import { submissionDigest, submissionFingerprint } from "../lib/policy/release.mjs";
import { cleanEnv } from "../../tools/lib/git-env.mjs";
import { compareActor } from "../lib/identity.mjs";
// The floor MIG-31 imposed until contract 6.7.0, kept here only as the
// distance historic fixtures put their times at.
const ACTOR_MISMATCH_FLOOR_DAYS = 14;

const P = {
  sid: "0192f1c2-3b4a-7c5d-8e6f-1a2b3c4d5e6f",
  sid2: "0192f1c2-3b4a-7c5d-9e6f-1a2b3c4d5e70",
  repo: "a-stranger/dice-roller",
  tag: "v0.2.0",
  id: "dice-roller",
  version: "0.2.0",
  commit: "a".repeat(40),
  rid: "1203676452",
  oid: "193032699",
  sha: "b".repeat(64),
  now: "2026-09-26T12:00:00Z",
};
const hoursBefore = (at, h) => `${new Date(new Date(at).getTime() - h * 3600e3).toISOString().slice(0, 19)}Z`;
const DIGESTS = [`linux-x64:${P.sha}`];
const FP = submissionFingerprint({ repo: P.repo, tag: P.tag, id: P.id, version: P.version, commit: P.commit, digests: DIGESTS });
/** The whole SHA-256 FP is cut from (6.7.0): what an approval, an alert and an OK bind. */
const FULL = submissionDigest({ repo: P.repo, tag: P.tag, id: P.id, version: P.version, commit: P.commit, digests: DIGESTS });
/** The six facts every `held` record on `main` carries, from which its digest is derived (6.7.0). */
const HELD_FACTS = { repo: P.repo, tag: P.tag, plugin_id: P.id, version: P.version, commit: P.commit, artifact_digests: DIGESTS, repository_id: P.rid, repository_owner_id: P.oid };

const lease = (over = {}) => ({
  submission_id: P.sid, lease_expires_at: "2026-09-26T13:00:00Z", attempt: "att-1", claimed_from: "received",
  repo: P.repo, tag: P.tag, trigger: "poll", service_repository_id: P.rid, decisions: [], stop_status: "no_stop", ...over,
});
const verified = (over = {}) => ({
  submission_id: P.sid, outcome: "ok", findings: [],
  plugin_id: P.id, version: P.version, tag: P.tag, commit: P.commit, artifact_digests: DIGESTS, fingerprint: FP,
  repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid, renamed: false, published_at: "2026-09-26T10:00:00Z",
  assets: [{ name: `${P.id}-${P.version}-linux-x64.astraplugin`, platform: "linux-x64", sha256: P.sha, size: 100,
    url: `https://github.com/${P.repo}/releases/download/${P.tag}/${P.id}-${P.version}-linux-x64.astraplugin` }],
  binding: { outcome: "none", token: null, token_hash: null, code: null, alert: false, reason: null },
  owner_file: null, actor: null, ...over,
});
const facts = (over = {}) => ({
  schema: CHECK_FACTS_SCHEMA, submission_id: P.sid, plugin_id: P.id, version: P.version, platforms: ["linux-x64"],
  findings: [{ code: "E_DERIVED_LISTING_INVALID", level: "pass" }], ...over,
});
const versionDoc = (version, over = {}) => ({
  schema: "astra.registry.version/1", id: P.id, version, published_at: "2026-09-01T00:00:00Z",
  release: { kind: "github_release", repo: P.repo, tag: `v${version}`, commit: "c".repeat(40) },
  capabilities: ["tools"],
  artifacts: { "linux-x64": { url: `https://github.com/${P.repo}/releases/download/v${version}/x.astraplugin`, filename: "x.astraplugin", sha256: "d".repeat(64), size: 10 } },
  ...over,
});
const listing = (over = {}) => ({
  plugin: { schema: "astra.registry.plugin/1", id: P.id, name: "Dice Roller", summary: "Rolls dice.", license: "MIT", source: { kind: "github", repo: "placeholder/placeholder" }, added_at: "2026-01-01" },
  version: versionDoc(P.version, {
    release: { kind: "github_release", repo: "placeholder/placeholder", tag: P.tag, commit: null },
    artifacts: { "linux-x64": { url: null, filename: `${P.id}-${P.version}-linux-x64.astraplugin`, sha256: P.sha, size: 100 } },
  }),
  ...over,
});
const existing = ({ repo = P.repo, versions = ["0.1.0"], identity = null } = {}) => ({
  doc: { schema: "astra.registry.plugin/1", id: P.id, name: "Dice Roller", source: { kind: "github", repo } },
  versions: versions.map((v) => ({ doc: versionDoc(v) })),
  identity,
});
const baseline = (over = {}) => ({
  trigger: "migration", state: "published", plugin_id: P.id, version: "0.1.0", repo: P.repo,
  repository_id: P.rid, repository_owner_id: P.oid, decided_at: "2026-09-01T00:00:00Z", decision_id: "e".repeat(32), ...over,
});
const git = (over = {}) => ({
  records: [], alerts: new Map(), denied: new Set(),
  markers: { r3_exit: false, cutover: false, baseline: false },
  existing: null, queueEntry: null, listingState: null, listingNamesRepo: true, siblings: [], track: undefined, ...over,
});
const ask = (over = {}) => ({ verdict: null, gates: { stop_status: "no_stop", decisions: [] }, notice: null, shadow: false, ...over });
const decideWith = (over = {}) => decideSubmission({
  lease: lease(over.lease), shadow: over.shadow ?? false, verified: over.verified ?? verified(),
  facts: over.facts === undefined ? facts() : over.facts, listing: over.listing === undefined ? listing() : over.listing,
  ask: over.ask ?? ask(), git: over.git ?? git(), now: over.now ?? P.now, startedAt: over.now ?? P.now,
  readCommit: "f".repeat(40),
  ...(over.operatorWindowHours !== undefined ? { operatorWindowHours: over.operatorWindowHours } : {}),
});
const codes = (plan) => plan.record?.reasons ?? [];
/**
 * TRUST-32's window machinery, tested at a reinstated window. Since contract
 * 6.32.0 `OPERATOR_WINDOW_HOURS` is 0 and nothing waits; the tests that hold
 * the machinery (an OK, `window_ends_at`, the retry hint, the digest binding)
 * pass this, and the tests marked 6.32.0 run at the module's own 0.
 */
const WINDOW_H = 6;

// ── B-T3.3a: identity and binding ───────────────────────────────────────────

// Contract 3.0.0 (DEC-19): a first listing is no longer held. Before R3's exit
// marker it needs no line (B-T3.3a), and it publishes in the run that checks
// it, marked `unreviewed`, with `P_REVIEW_PRIORITY` beside `P_PUBLISHED` so
// that moderators read it first. Until 3.0.0 this case was held
// `R_FIRST_LISTING`, and that code no longer reaches the record or the result.
test("B-T3.3a / DEC-19: a first listing with no line publishes at once before R3's exit marker, unreviewed and first in the queue", () => {
  const plan = decideWith({ lease: { trigger: "poll" } });
  assert.equal(plan.kind, "state");
  assert.equal(plan.state, "published", JSON.stringify(plan.reasons.map((r) => r.code)));
  assert.deepEqual(codes(plan), ["P_PUBLISHED", "P_REVIEW_PRIORITY"]);
  assert.ok(!plan.reasons.some((r) => r.code === "R_FIRST_LISTING"), "the result carries the hint, not the old hold");
  assert.match(plan.reasons.find((r) => r.code === "P_REVIEW_PRIORITY").message, /a first listing/);
  assert.equal(plan.listing.version.review, "unreviewed");
});

test("B-T3.3a: `B_UNBOUND` applies on the far side of `log/rollout/R3-exit.json` and not before", () => {
  // Watched failing by applying B_UNBOUND before the marker: the case above
  // would then be refused, not held.
  const after = decideWith({ git: git({ markers: { r3_exit: true, cutover: false, baseline: true } }) });
  assert.equal(after.state, "refused");
  assert.ok(codes(after).includes("B_UNBOUND"));
  const before = decideWith({ git: git({ markers: { r3_exit: false, cutover: false, baseline: true } }) });
  assert.equal(before.state, "published", "before the marker a first listing needs no line, and nothing holds it (DEC-19)");
  const cutover = decideWith({ lease: { trigger: "poll" }, git: git({ markers: { r3_exit: false, cutover: true, baseline: true } }) });
  assert.ok(codes(cutover).includes("B_UNBOUND"), "any first listing from cutover needs a line");
});

test("FLOW-67: a threadless submission no listing names, with no line, writes nothing and carries the read commit", () => {
  const plan = decideWith({ lease: { trigger: "panel" }, git: git({ listingNamesRepo: false }) });
  assert.equal(plan.kind, "norecord");
  assert.equal(plan.record, null);
  assert.equal(plan.read_commit, "f".repeat(40));
  assert.ok(plan.reasons[0].code.startsWith("B_"), "FLOW-78: the result carries a B_* reason");
  const poll = decideWith({ lease: { trigger: "poll" }, git: git({ listingNamesRepo: false }) });
  assert.notEqual(poll.kind, "norecord", "a poll is not panel or ci");
});

test("TRUST-23: against MIG-20's baseline, a fixture per outcome", () => {
  const upd = (b, repo = P.repo) => decideWith({
    verified: verified({
      repo,
      fingerprint: submissionFingerprint({ repo, tag: P.tag, id: P.id, version: P.version, commit: P.commit, digests: DIGESTS }),
    }),
    git: git({ existing: existing({ repo: P.repo }), records: b ? [b] : [] }),
  });
  const same = upd(baseline());
  assert.equal(same.state, "published", `the ids and the name agree: ${JSON.stringify(same.reasons.map((r) => r.code))}`);
  assert.ok(codes(upd(baseline({ repository_id: "1", repository_owner_id: "2" }))).includes("B_REPOSITORY_RECYCLED"));
  assert.equal(upd(baseline({ repository_id: "1", repository_owner_id: "2" })).state, "refused");
  assert.ok(codes(upd(baseline({ repository_owner_id: "2" }))).includes("R_IDENTITY_CHANGED"), "a transfer is held");
  assert.ok(codes(upd(baseline({ repository_id: "1" }))).includes("R_IDENTITY_CHANGED"), "a re-creation is held");
  assert.ok(codes(upd(null)).includes("R_IDENTITY_CHANGED"), "MIG-28: no baseline is a hold");
  // A rename: both ids the same, the certificate's name moved.
  const renamed = upd(baseline(), "a-stranger/dice-roller-2");
  assert.equal(renamed.state, "held");
  assert.ok(codes(renamed).includes("R_IDENTITY_CHANGED"));
});

// Owner, 2026-11-19: a BOUND repository renamed inside one of Astra's own
// accounts — both numeric ids and the owner login unchanged — publishes under
// its new name with a note, and is not held, provided every version it
// already has stands under the new name the way tools/validate.mjs will ask
// (review of #521, finding 1). A third party's rename, an organisation rename
// (login changed), a baseline-only listing and any change of either id hold
// or refuse exactly as before.
const OLD_REPO = "a-stranger/dice-roller-old";
const F7_HASH = "1".repeat(16);
const f7Line = () => ({ outcome: "one", token: "t".repeat(24), token_hash: F7_HASH, code: null, alert: false, reason: null });
const oldVersion = () => ({ doc: versionDoc("0.1.0", { release: { kind: "github_release", repo: OLD_REPO, tag: "v0.1.0", commit: "c".repeat(40) } }) });
const publishedOld = (over = {}) => ({
  schema: "astra.registry.decision/1", state: "published", trigger: "poll", plugin_id: P.id, version: "0.1.0", repo: OLD_REPO,
  repository_id: P.rid, repository_owner_id: P.oid, decided_at: "2026-09-02T00:00:00Z", decision_id: "d".repeat(32), ...over,
});
const renamedRun = ({ firstParty = new Set([P.oid]), ident = {}, versions = [oldVersion()], records = [publishedOld()] } = {}) => decideWith({
  verified: verified({ binding: f7Line(), owner_file: { commit: "9".repeat(40), pull_request: false } }),
  ask: ask({ verdict: "pass" }),
  git: git({
    existing: { ...existing({ repo: OLD_REPO, identity: { repo: OLD_REPO, repository_id: P.rid, repository_owner_id: P.oid, token_hash: F7_HASH, ...ident } }), versions },
    records,
    firstParty,
  }),
});
const priorityOf = (plan) => plan.reasons.find((r) => r.code === "P_REVIEW_PRIORITY")?.message ?? "";

test("F7: a bound first-party rename inside one account publishes and rewrites the record and source.repo to the new name", () => {
  const plan = renamedRun();
  assert.equal(plan.state, "published", JSON.stringify(plan.reasons.map((r) => r.code)));
  assert.ok(!codes(plan).includes("R_IDENTITY_CHANGED"));
  assert.ok(codes(plan).includes("P_REVIEW_PRIORITY"), "the record says moderators read it first");
  assert.match(priorityOf(plan), new RegExp(`first-party rename \\(${OLD_REPO} → ${P.repo}`));
  assert.equal(plan.listing.plugin.source.repo, P.repo, "source.repo names the new repository");
  assert.equal(plan.record.repo, P.repo, "the publication record names the new repository");
  assert.deepEqual(plan.identity_records.map((r) => [r.plugin_id, r.record.repo, r.record.repository_id, r.record.repository_owner_id]),
    [[P.id, P.repo, P.rid, P.oid]], "the identity record names the new repository");
});

test("F7: a third-party rename with both ids unchanged is still held", () => {
  for (const firstParty of [new Set(["280318216"]), null]) {
    const plan = renamedRun({ firstParty });
    assert.equal(plan.state, "held", `${firstParty ? "a third party" : "no first-party set read"}: ${plan.state}`);
    assert.ok(codes(plan).includes("R_IDENTITY_CHANGED"));
  }
});

test("F7: an organisation rename, a baseline-only listing, or either id moved is held or refused as before", () => {
  // The login changed, the ids did not: the old login is free for anybody.
  const org = decideWith({
    verified: verified({ repo: "another-org/dice-roller", fingerprint: submissionFingerprint({ repo: "another-org/dice-roller", tag: P.tag, id: P.id, version: P.version, commit: P.commit, digests: DIGESTS }), binding: f7Line(), owner_file: { commit: "9".repeat(40), pull_request: false } }),
    ask: ask({ verdict: "pass" }),
    // Every old version has its evidence, so only the login can hold it.
    git: git({ existing: existing({ repo: P.repo, identity: { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid, token_hash: F7_HASH } }), records: [publishedOld({ repo: P.repo })], firstParty: new Set([P.oid]) }),
  });
  assert.equal(org.state, "held", "an organisation rename was let through");
  assert.ok(codes(org).includes("R_IDENTITY_CHANGED"));
  // No identity record: TRUST-23's baseline hold stands, first party or not.
  const unbound = decideWith({ git: git({ existing: existing({ repo: OLD_REPO }), records: [baseline({ repo: OLD_REPO })], firstParty: new Set([P.oid]) }) });
  assert.equal(unbound.state, "held", "a baseline-only listing's rename was let through");
  assert.ok(codes(unbound).includes("R_IDENTITY_CHANGED"));
  const moved = renamedRun({ ident: { repository_owner_id: "2" } });
  assert.notEqual(moved.state, "published", "an owner id that moved is not a rename");
  const recreated = renamedRun({ ident: { repository_id: "1" } });
  assert.notEqual(recreated.state, "published", "a repository id that moved is not a rename");
  const recycled = decideWith({ git: git({ existing: existing(), records: [baseline({ repository_id: "1", repository_owner_id: "2" })], firstParty: new Set([P.oid, "2"]) }) });
  assert.equal(recycled.state, "refused");
  assert.ok(codes(recycled).includes("B_REPOSITORY_RECYCLED"));
});

test("F7: a rename whose old versions the validator would refuse is held, never published to fail the run", () => {
  // No published record names the old version under the old name: validate
  // could not tell it is the same repository, so decide does not publish.
  const unrecorded = renamedRun({ records: [] });
  assert.equal(unrecorded.state, "held");
  assert.ok(codes(unrecorded).includes("R_IDENTITY_CHANGED"));
  const otherIds = renamedRun({ records: [publishedOld({ repository_id: "77" })] });
  assert.equal(otherIds.state, "held", "a record with other ids is no evidence");
  const yanked = renamedRun({ records: [], versions: [{ doc: { ...oldVersion().doc, yanked: true } }] });
  assert.equal(yanked.state, "published", "a yanked old version needs no evidence");
});

// MIG-27: `unlisted` is the tree's, never the check job's. A release never
// lists or delists an existing listing, and a new listing is unlisted only
// when it is MOD-16's staging id (review of #521, findings 2 and 6).
const unlistedExisting = () => {
  const e = existing();
  return { ...e, doc: { ...e.doc, unlisted: true } };
};
const withUnlisted = () => listing({ plugin: { ...listing().plugin, unlisted: true } });

test("MIG-27: a release keeps an existing listing's `unlisted` whatever the check job's listing says", () => {
  const dropped = decideWith({ git: git({ existing: unlistedExisting(), records: [baseline()] }), listing: listing() });
  assert.equal(dropped.state, "published", JSON.stringify(dropped.reasons.map((r) => r.code)));
  assert.equal(dropped.listing.plugin.unlisted, true, "a check-job listing without `unlisted` relisted a delisted plugin");
  const added = decideWith({ git: git({ existing: existing(), records: [baseline()] }), listing: withUnlisted() });
  assert.equal(added.state, "published");
  assert.equal(added.listing.plugin.unlisted, undefined, "a check-job listing with `unlisted` delisted a listed plugin");
});

test("MIG-27 / MOD-16: a new listing is unlisted only when it is the staging id", () => {
  const stranger = decideWith({ listing: withUnlisted(), git: git({ stagingId: "astra-withdrawal-canary" }) });
  assert.equal(stranger.state, "published");
  assert.equal(stranger.listing.plugin.unlisted, undefined, "a new listing arrived unlisted from the check job and stayed so");
  const staging = decideWith({ listing: listing(), git: git({ stagingId: P.id }) });
  assert.equal(staging.state, "published");
  assert.equal(staging.listing.plugin.unlisted, true, "the staging listing was published listed");
});

test("ID-41 row 1 is permanent: a new tag of a recycled repository is refused again", () => {
  const b = baseline({ repository_id: "1", repository_owner_id: "2" });
  for (const tag of ["v0.2.0", "v0.3.0"]) {
    const fp = submissionFingerprint({ repo: P.repo, tag, id: P.id, version: P.version, commit: P.commit, digests: DIGESTS });
    const plan = decideWith({ verified: verified({ tag, fingerprint: fp }), lease: { tag }, git: git({ existing: existing(), records: [b] }) });
    assert.ok(codes(plan).includes("B_REPOSITORY_RECYCLED"), `${tag}: ${JSON.stringify(codes(plan))}`);
  }
});

test("ID-41's table: rows 1–4 by first match, rows 5 and 6 independently", () => {
  const rec = { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid, token_hash: "1".repeat(16) };
  const id = { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid };
  assert.deepEqual(id41({ identity: { ...id, repository_id: "9", repository_owner_id: "8" }, record: rec, lineHash: rec.token_hash }).codes, ["B_REPOSITORY_RECYCLED"]);
  assert.deepEqual(id41({ identity: { ...id, repository_id: "9" }, record: rec, lineHash: "2".repeat(16) }).codes, ["R_IDENTITY_CHANGED", "R_BINDING_CHANGED"], "row 1b with a new line holds both codes");
  assert.deepEqual(id41({ identity: { ...id, repository_owner_id: "8" }, record: rec, lineHash: rec.token_hash }).codes, ["B_OWNER_CHANGED"]);
  assert.deepEqual(id41({ identity: { ...id, repository_owner_id: "8" }, record: rec, lineHash: "2".repeat(16) }).rows, ["4", "6"]);
  assert.deepEqual(id41({ identity: { ...id, repo: "a-stranger/renamed" }, record: rec, lineHash: rec.token_hash }).codes, ["R_IDENTITY_CHANGED"]);
  assert.deepEqual(id41({ identity: id, record: rec, lineHash: "2".repeat(16) }).codes, ["R_BINDING_CHANGED"]);
  assert.deepEqual(id41({ identity: id, record: rec, lineHash: rec.token_hash }).codes, []);
});

test("ID-25: a listing with an identity record publishes only a bound release", () => {
  const ident = { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid, token_hash: "1".repeat(16) };
  const plan = decideWith({ git: git({ existing: existing({ identity: ident }), records: [baseline()] }) });
  assert.equal(plan.state, "refused");
  assert.ok(codes(plan).includes("B_UNBOUND"));
});

test("ID-41 row 6 is `R_BINDING_CHANGED`, and its result carries the objection window (ID-61)", () => {
  const ident = { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid, token_hash: "1".repeat(16) };
  const plan = decideWith({
    verified: verified({ binding: { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null }, owner_file: { commit: "9".repeat(40), pull_request: true } }),
    ask: ask({ verdict: "pass" }),
    git: git({ existing: existing({ identity: ident }), records: [baseline()] }),
  });
  assert.equal(plan.state, "held");
  assert.ok(codes(plan).includes("R_BINDING_CHANGED"));
  assert.equal(typeof plan.result_extra.objection_window, "number");
  assert.equal(plan.result_extra.owner_file_commit, "9".repeat(40));
  assert.equal(plan.result_extra.owner_file_pull_request, true);
});

test("MIG-10: a line on a published listing with no identity record is `R_FIRST_BINDING`, never `R_BINDING_CHANGED`", () => {
  const plan = decideWith({
    verified: verified({ binding: { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null }, owner_file: { commit: "9".repeat(40), pull_request: false } }),
    ask: ask({ verdict: "pass" }),
    git: git({ existing: existing(), records: [baseline()], listingState: { state: "grandfathered" } }),
  });
  assert.ok(codes(plan).includes("R_FIRST_BINDING"));
  assert.ok(!codes(plan).includes("R_BINDING_CHANGED"));
  assert.ok(!codes(plan).includes("R_CHECK_HELD"), "the hold keeps its own code in the record, not decide()'s fold");
});

test("ID-9: `B_BINDING_UNUSABLE` and `W_ELIGIBILITY_UNREADABLE` from the one word `ask` sends", () => {
  const line = { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null };
  const unusable = decideWith({ verified: verified({ binding: line }), ask: ask({ verdict: "B_BINDING_UNUSABLE" }), git: git({ existing: existing(), records: [baseline()] }) });
  assert.equal(unusable.state, "refused");
  assert.ok(codes(unusable).includes("B_BINDING_UNUSABLE"));
  const unreadable = decideWith({ verified: verified({ binding: line }), ask: ask({ verdict: "W_ELIGIBILITY_UNREADABLE" }) });
  assert.equal(unreadable.kind, "wait");
  assert.equal(unreadable.wait.code, "W_ELIGIBILITY_UNREADABLE");
  const noVerdict = decideWith({ verified: verified({ binding: line }), ask: ask({ verdict: null }) });
  assert.equal(noVerdict.kind, "wait", "FLOW-74: a line and no verdict read is a wait, never a pass");
  const malformed = decideWith({ verified: verified({ binding: { ...line, outcome: "malformed", token: null, token_hash: null } }), git: git({ existing: existing(), records: [baseline()] }) });
  assert.ok(codes(malformed).includes("B_BINDING_MALFORMED"));
});

// ── BOT-15 / BOT-21: what the check job says against what verify established ──

test("BOT-15: a facts file or a listing disagreeing with the verification writes nothing and alerts", () => {
  const other = decideWith({ facts: facts({ plugin_id: "someone-else" }) });
  assert.equal(other.kind, "none");
  assert.equal(other.record, null);
  assert.ok(other.operator_alert, "a disagreement pages an operator");
  const planted = decideWith({ listing: listing({ version: { ...listing().version, artifacts: { ...listing().version.artifacts, "windows-x64": { sha256: "9".repeat(64) } } } }) });
  assert.equal(planted.kind, "none", "a listing carrying an artifact nothing verified is refused");
  const moved = decideWith({ facts: facts({ findings: [{ code: "E_X", level: "error", where: "x" }] }) });
  assert.equal(moved.kind, "none", "a facts file carrying free text beside its codes is not the check job's shape");
  assert.equal(decideWith({ facts: null }).kind, "none", "no facts file is no decision");
  assert.equal(decideWith({ facts: { ...facts(), message: "a stranger's sentence" } }).kind, "none",
    "a facts file with a member beyond the six is not the check job's shape");
});

test("BOT-21: the committed listing's identity comes from the verification, never from the check job", () => {
  const plan = decideWith({ git: git({ existing: existing(), records: [baseline()] }) });
  assert.equal(plan.state, "published");
  assert.equal(plan.listing.plugin.source.repo, P.repo, "source.repo is `.12`'s name, overwriting the placeholder");
  assert.equal(plan.listing.version.release.repo, P.repo);
  assert.equal(plan.listing.version.release.commit, P.commit);
  assert.equal(plan.listing.version.artifacts["linux-x64"].url, verified().assets[0].url);
  // Watched: copying `source` from the artifact leaves `placeholder/placeholder` here.
});

// Contract 3.0.0 (B.4; DEC-19; design couplings line 6): the publishing commit
// writes `review: "unreviewed"`, and never the value the check job's listing
// carried. That job opened a stranger's archive (BOT-21), so a listing that
// arrives already `reviewed` is the attack: a compromised check job silencing
// the warning a new client shows for an unreviewed release. Absent and an
// unknown value are overwritten the same way.
//
// Watched: removing the stamp in `composeDerived` commits `reviewed` for the
// first case and no member for the second.
test("DEC-19: the committed version record is `unreviewed` whatever the check job's listing said", () => {
  const withMark = (review) => {
    const l = listing();
    if (review !== undefined) l.version = { ...l.version, review };
    return decideWith({ listing: l, git: git({ existing: existing(), records: [baseline()] }) });
  };
  for (const [what, review] of [["`reviewed`", "reviewed"], ["no mark", undefined], ["an unknown value", "approved"]]) {
    const plan = withMark(review);
    assert.equal(plan.state, "published", `${what}: ${JSON.stringify(plan.reasons.map((r) => r.code))}`);
    assert.equal(plan.listing.version.review, "unreviewed", `a check-job listing carrying ${what} was committed as ${JSON.stringify(plan.listing.version.review)}`);
  }
});

test("verify's alert, wait and refusal each keep their own shape", () => {
  const alert = decideWith({ verified: { submission_id: P.sid, outcome: "alert", code: "E_ATTESTATION_REPO_MISMATCH", reason: "x", findings: [] } });
  assert.equal(alert.kind, "none");
  assert.equal(alert.operator_alert.code, "E_ATTESTATION_REPO_MISMATCH");
  const wait = decideWith({ verified: { submission_id: P.sid, outcome: "wait", code: "E_ATTESTATION_UNCHECKED", reason: "x", findings: [] } });
  assert.equal(wait.kind, "wait");
  assert.equal(wait.wait.code, "E_ATTESTATION_UNCHECKED", "FLOW-72: a verifier that could not run is a wait");
  const refused = decideWith({ verified: { submission_id: P.sid, outcome: "refuse", code: "E_ATTESTATION_MISSING", findings: [{ level: "error", code: "E_ATTESTATION_MISSING", where: "x.astraplugin", message: "m" }] } });
  assert.equal(refused.state, "refused");
  assert.deepEqual(refused.record.reasons, ["E_ATTESTATION_MISSING"]);
  for (const m of ["repo", "tag", "fingerprint", "repository_id", "plugin_id"]) {
    assert.ok(!(m in refused.record), `a refusal before verification writes no ${m}: BOT-21 writes no identity value nothing verified`);
  }
});

// A refusal before the fingerprint is keyed `submission:<id>::refused`
// (BOT-35, the key bot/lib/service-publish.mjs derives for a record with no
// fingerprint), so every later refusal of the same submission derives the same
// id. Submission ae402306 was refused `E_ATTESTATION_MISSING` (record 209913af
// on main), the service did not settle it, and three re-leases each refused
// `E_RELEASE_NOT_FOUND` under that id: BOT-36 wrote nothing and the result
// named the old record with the new reason, settled as `record_mismatch`.
// Watched red: with the lookup removed, the plan is a new `state` refusal
// naming `E_RELEASE_NOT_FOUND`; with the lookup keyed on the fingerprinted
// shape, the same.
test("BOT-19/BOT-23: a pre-fingerprint refusal already on main is reported with its own reason, never re-refused under the same id", () => {
  const refusedId = decisionId(submissionKey({ submission_id: P.sid, fingerprint: null, state: "refused" }));
  assert.equal(refusedId, decisionId(`submission:${P.sid}::refused`), "the id a fingerprint-less record is written under");
  const onMain = { schema: "astra.registry.decision/1", submission_id: P.sid, actor: "bot", trigger: "poll", decided_at: "2026-10-16T09:00:00Z",
    state: "refused", reasons: ["E_ATTESTATION_MISSING"], decision_id: refusedId, run: "1/1" };
  const later = { submission_id: P.sid, outcome: "refuse", code: "E_RELEASE_NOT_FOUND", findings: [{ level: "error", code: "E_RELEASE_NOT_FOUND", where: null, message: "the release is gone" }] };
  const plan = decideWith({ verified: later, git: git({ records: [baseline(), onMain] }) });
  assert.equal(plan.kind, "reported", `${plan.kind} ${JSON.stringify(plan.record?.reasons ?? plan.reasons?.map((r) => r.code))}`);
  assert.equal(plan.state, "refused");
  assert.equal(plan.decision_id, refusedId, "the result names the record on main");
  assert.deepEqual(plan.reasons.map((r) => r.code), ["E_ATTESTATION_MISSING"], "the result carries main's reason, not this run's");
  assert.equal(plan.record, null, "nothing new is written");
  assert.match(plan.why, /BOT-19\/BOT-23/);
  const body = resultBody(plan, {});
  assert.deepEqual(recordAgreement(body, onMain), [], "BOT-23: the posted result is the record on main");
  // Positive control: with no refusal on main, the refusal is new, as before.
  const fresh = decideWith({ verified: later, git: git({ records: [baseline()] }) });
  assert.equal(fresh.kind, "state");
  assert.deepEqual(fresh.record.reasons, ["E_RELEASE_NOT_FOUND"]);
  // Another submission's pre-fingerprint refusal is not this one's.
  const other = { ...onMain, submission_id: P.sid2, decision_id: decisionId(submissionKey({ submission_id: P.sid2, fingerprint: null, state: "refused" })) };
  assert.equal(decideWith({ verified: later, git: git({ records: [other] }) }).kind, "state");
});

// ── B-T3.3c: the outcomes that write nothing ────────────────────────────────

const mReject = { submission_id: P.sid2, fingerprint: FP, state: "refused", decision_id: "a".repeat(32), decided_at: "2026-09-20T00:00:00Z", reasons: ["M_REJECT"] };

test("BOT-19: a moderator's rejection of these bytes, or a stop, is reported, and nothing is written", () => {
  const plan = decideWith({ git: git({ records: [mReject] }) });
  assert.equal(plan.kind, "reported");
  assert.equal(plan.state, "refused");
  assert.equal(plan.decision_id, "a".repeat(32));
  assert.equal(plan.record, null);
  const stopped = decideWith({ git: git({ records: [{ submission_id: P.sid, state: "stopped", decision_id: "b".repeat(32), decided_at: "2026-09-20T00:00:00Z", reasons: ["A_STOP"] }] }) });
  assert.equal(stopped.kind, "reported", "FLOW-23: a stop for this submission id");
  const byTag = decideWith({ git: git({ records: [{ state: "stopped", tag: P.tag, repo: P.repo, repository_id: P.rid, decision_id: "c".repeat(32), decided_at: "2026-09-20T00:00:00Z", reasons: ["A_WITHDRAW"] }] }) });
  assert.equal(byTag.kind, "reported", "FLOW-26: a stop of the same tag of the same repository");
});

test("BOT-19: a bot refusal of the same bytes is decided again, never reported", () => {
  const plan = decideWith({ git: git({ records: [{ ...mReject, reasons: ["E_LICENSE_NOT_ALLOWED"] }] }) });
  assert.notEqual(plan.kind, "reported", "a recheck of refused bytes re-decides them");
});

test("BOT-74: a version listed with identical digests is reported `published`, naming the record", () => {
  const listed = existing({ versions: ["0.1.0"] });
  listed.versions.push({ doc: versionDoc(P.version, { artifacts: { "linux-x64": { sha256: P.sha } } }) });
  const rec = { plugin_id: P.id, version: P.version, state: "published", decision_id: "c".repeat(32), decided_at: "2026-09-25T00:00:00Z" };
  const plan = decideWith({ git: git({ existing: listed, records: [baseline(), rec] }) });
  assert.equal(plan.kind, "reported");
  assert.equal(plan.state, "published");
  assert.equal(plan.decision_id, "c".repeat(32));
});

test("FLOW-72: a wait from the checks writes no record", () => {
  const plan = decideWith({ facts: facts({ findings: [{ code: "E_PROBE_UNAVAILABLE", level: "error" }] }) });
  assert.equal(plan.kind, "wait");
  assert.equal(plan.record, null);
  // Watched by writing a record for E_PROBE_UNAVAILABLE: the plan would be a refusal.
});

// ── B-T3.3b: stops, approvals, notices, windows, deny ───────────────────────

test("SERVE-93: an `unavailable` stop status waits for that submission alone; `stopped` writes and posts nothing", () => {
  assert.equal(decideWith({ ask: ask({ gates: { stop_status: "unavailable", decisions: [] } }) }).kind, "wait");
  const stopped = decideWith({ ask: ask({ gates: { stop_status: "stopped", decisions: [] } }) });
  assert.equal(stopped.kind, "none");
  assert.equal(stopped.operator_alert, null);
  assert.equal(decideWith({ ask: ask({ gates: null }) }).kind, "wait", "no stop status read is no \"no stop\"");
});

// Since contract 3.0.0 an approval clears only a change of hands (DEC-6;
// DEC-19), so the approved runs below are a TRANSFER: the listing exists, and
// MIG-20's baseline names another owner id for the same repository id, which
// TRUST-23 holds `R_IDENTITY_CHANGED`. Until 3.0.0 they were an approved first
// listing, which no longer holds and so is no longer approved. The notice was
// accepted more than BOT-28's update window before `P.now`, so the notice gate
// is not what these runs wait on unless a test says so.
const transfer = baseline({ repository_owner_id: "2" });
const heldRecord = (over = {}) => ({ ...HELD_FACTS, submission_id: P.sid, fingerprint: FP, state: "held", reasons: ["R_IDENTITY_CHANGED"], decided_at: "2026-09-25T00:00:00Z", decision_id: "1".repeat(32), ...over });
const approval = (over = {}) => ({ code: "M_APPROVE", category: "review_passed", decided_at: "2026-09-26T08:00:00Z", moderator: "mod-7", declared_interest: false, ...over });
const approvedRun = (over = {}) => decideWith({
  lease: { claimed_from: "approved" },
  ask: ask({ gates: { stop_status: "no_stop", decisions: [approval(over.approval)] }, notice: over.notice === undefined ? { kind: "approved", status: "sent", accepted_at: "2026-09-26T05:00:00Z" } : over.notice }),
  git: git({ existing: existing(), records: [transfer, heldRecord(over.held)], alerts: over.alerts ?? new Map(), denied: over.denied ?? new Set(), ...(over.git ?? {}) }),
  now: over.now,
  operatorWindowHours: over.windowHours,
});

test("TRUST-14/TRUST-32 (6.32.0): with no operator window an approved change of hands publishes in the run that names its alert", () => {
  assert.equal(OPERATOR_WINDOW_HOURS, 0, "the report row \"После одобрения смены владельца плагина релиз ждёт 6 ч\": the window is 0");
  const first = approvedRun();
  assert.equal(first.state, "published", `run 1 waited: ${first.kind} ${first.wait?.code ?? ""} ${first.wait?.cause ?? ""}`);
  // The alert still goes, in this run, carrying what a deny or a revert names.
  assert.deepEqual(first.alert, {
    fingerprint: FP, event: "approval", approval_decided_at: approval().decided_at, digest: FULL, held_decision_id: "1".repeat(32),
  });
  assert.equal(first.record.trigger, "approval");
  // W_ALERT_UNDELIVERED no longer holds: a record without a delivery publishes.
  const rec = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: approval().decided_at, delivered_at: null, run: "1/1" };
  const undelivered = approvedRun({ alerts: new Map([[FP, rec]]) });
  assert.equal(undelivered.state, "published", `an undelivered alert held the release: ${undelivered.wait?.code ?? undelivered.kind}`);
  assert.equal(undelivered.alert, null, "an alert already recorded is named again");
  // A delivered one a minute ago is no window either.
  const fresh = approvedRun({ alerts: new Map([[FP, { ...rec, delivered_at: hoursBefore(P.now, 1 / 60) }]]) });
  assert.equal(fresh.state, "published", `${fresh.kind} ${fresh.wait?.code ?? ""}`);
  // The gates the window never was: a deny withholds, a stop publishes nothing, the notice still waits.
  assert.deepEqual(codes(approvedRun({ denied: new Set([FP]) })), ["P_OPERATOR_DENIED"], "a deny record no longer withholds");
  assert.equal(approvedRun({ notice: { kind: "approved", status: "pending" } }).wait?.code, "W_NOTICE_PENDING");
  // Mutation: the same run at the old window waits, so the 0 is what publishes it.
  assert.equal(approvedRun({ windowHours: WINDOW_H }).kind, "wait");
});

test("TRUST-14/TRUST-32 at a reinstated window: the three-run sequence — alert only, then the window, then publish", () => {
  const first = approvedRun({ windowHours: WINDOW_H });
  assert.equal(first.kind, "wait", `run 1 names the alert and publishes nothing: ${first.kind} ${first.state ?? ""}`);
  assert.deepEqual(first.alert, {
    fingerprint: FP, event: "approval", approval_decided_at: approval().decided_at, digest: FULL, held_decision_id: "1".repeat(32),
  });
  const rec = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: approval().decided_at, delivered_at: "2026-09-26T11:00:00Z", run: "1/1" };
  const second = approvedRun({ alerts: new Map([[FP, rec]]), windowHours: WINDOW_H });
  assert.equal(second.kind, "wait");
  assert.equal(second.wait.code, "W_OPERATOR_WINDOW");
  // Contract 5.8.0: the window's end travels as `window_ends_at`, and
  // `earliest_retry_at` is a retry hint 15 minutes out, so an OK is read soon.
  assert.equal(second.wait.window_ends_at, "2026-09-26T17:00:00Z", `the window's end, ${WINDOW_H} h after delivery`);
  assert.equal(second.wait.earliest_retry_at, "2026-09-26T12:15:00Z", `${OPERATOR_RETRY_HINT_MINUTES} minutes after the run, sooner than the end`);
  const third = approvedRun({ alerts: new Map([[FP, rec]]), now: "2026-09-26T17:00:01Z", windowHours: WINDOW_H });
  assert.equal(third.state, "published", JSON.stringify(third.wait ?? third.reasons));
  assert.equal(third.record.trigger, "approval");
  assert.equal(third.record.moderator, "mod-7");
  // DEC-19 and INV-1: an approval is not a review. The approved change of
  // hands publishes `unreviewed` like every other release.
  assert.equal(third.listing.version.review, "unreviewed");
  // An undelivered alert waits: a record with no delivery is W_ALERT_UNDELIVERED.
  const undelivered = approvedRun({ alerts: new Map([[FP, { ...rec, delivered_at: null }]]), windowHours: WINDOW_H });
  assert.equal(undelivered.wait.code, "W_ALERT_UNDELIVERED");
});

test("BOT-26: no held record is not honoured, an approval of any age is (5.8.0), and an owner-built first binding a day after its hold is (TRUST-27 at 0)", () => {
  const rec = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: approval().decided_at, delivered_at: "2026-09-20T00:00:00Z", run: "1/1" };
  const noHold = approvedRun({ git: { records: [transfer] }, alerts: new Map([[FP, rec]]) });
  assert.equal(noHold.state, "held", "(1): an approval with no `held` record on main clears nothing");
  // Contract 5.8.0 removed (4): an approval a month old clears the hold it
  // names, as one given this morning does. Until then this was `held` again.
  const oldAt = hoursBefore(P.now, 30 * 24);
  const old = approvedRun({ approval: { decided_at: oldAt }, alerts: new Map([[FP, { ...rec, approval_decided_at: oldAt }]]) });
  assert.equal(old.state, "published", `an approval no longer ages: ${old.kind} ${old.wait?.code ?? ""} ${JSON.stringify(codes(old))}`);
  const line = { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null };
  const binding = decideWith({
    lease: { claimed_from: "approved" },
    verified: verified({ binding: line, owner_file: { commit: "9".repeat(40), pull_request: false } }),
    ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [approval()] }, notice: { kind: "approved", status: "sent", accepted_at: "2026-09-20T00:00:00Z" } }),
    git: git({ existing: existing(), records: [baseline(), heldRecord({ reasons: ["R_FIRST_BINDING"], decided_at: hoursBefore(P.now, 24) })], alerts: new Map([[FP, rec]]) }),
  });
  // TRUST-27 has been 0 in the contract since 2.1.0 and in this code since
  // 2026-10-06. An owner-built first binding approved a day after its hold,
  // with the operator window run and the notice accepted, publishes. Until
  // then this run waited `W_APPROVAL_DEFERRED` for the rest of 7 days.
  assert.equal(FIRST_BINDING_WAIT_DAYS, 0, "TRUST-27's period is the contract's 0 (2.1.0)");
  assert.equal(binding.state, "published", `TRUST-27 at 0: ${binding.kind} ${binding.state ?? ""} ${binding.wait?.code ?? ""}`);
  assert.equal(binding.record.moderator, "mod-7", "the approval cleared the first-binding hold");
  // (1) and TRUST-27 never put `P_APPROVAL_STALE` in a record: (1) has no
  // hold of this fingerprint for the approval to return to. From 3.7.0 to
  // 5.7.0 only an approval refused for its age did.
  assert.deepEqual(codes(noHold), ["R_IDENTITY_CHANGED"], `(1): ${JSON.stringify(codes(noHold))}`);
  assert.ok(!binding.reasons.some((r) => r.code === "P_APPROVAL_STALE"), `TRUST-27: ${JSON.stringify(binding.reasons.map((r) => r.code))}`);
});

// Contract 5.8.0 (OD-28) removed BOT-26 (4). From 3.7.0 to 5.7.0 an approval
// older than the 7-day maximum cleared nothing and the bot held the release
// again, with `P_APPROVAL_STALE` beside the hold's codes. What that voided
// were approvals of releases waiting on something else: Voltur792/SPT v1.2.1,
// approved 2026-10-15, waited 46 hours on a notice nobody could receive, and
// on 2026-10-22 its approval would have lapsed. An approval now clears the
// hold it names whatever its age; BOT-26 (2) still voids it when the release
// changes.
//
// Watched: with the age check restored in `honourApproval`, the first test is
// red on `state` (held again) and the second on MIG-31's long-past floor.
test("BOT-26 since 5.8.0: an approval far older than the withdrawn maximum clears its hold, with no `P_APPROVAL_STALE`", () => {
  const givenAt = hoursBefore(P.now, (WITHDRAWN_APPROVAL_MAX_DAYS + 30) * 24);
  const rec = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: givenAt, delivered_at: hoursBefore(P.now, 24), run: "1/1" };
  const plan = approvedRun({
    approval: { decided_at: givenAt },
    held: { decided_at: hoursBefore(P.now, (WITHDRAWN_APPROVAL_MAX_DAYS + 31) * 24) },
    alerts: new Map([[FP, rec]]),
  });
  assert.equal(plan.state, "published", `${plan.kind} ${JSON.stringify(plan.wait ?? codes(plan))}`);
  assert.equal(plan.record.moderator, "mod-7", "the approval cleared the hold");
  assert.ok(!codes(plan).includes("P_APPROVAL_STALE"), JSON.stringify(codes(plan)));
  assert.ok(!plan.reasons.some((r) => r.code === "P_APPROVAL_STALE"), "an honoured approval is not explained away");
  assert.ok(!("reentry" in plan), "no plan names a re-entry into `held` any more (BOT-35: `held:after:` is never written)");
  assert.equal("APPROVAL_MAX_DAYS" in serviceDecide, false, "the approval maximum is back in bot/lib/service-decide.mjs");
});

test("BOT-26 since 5.8.0 with MIG-31: an approval given in a floor that ended weeks ago still publishes", () => {
  const line = { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null };
  const heldAt = hoursBefore(P.now, (ACTOR_MISMATCH_FLOOR_DAYS + WITHDRAWN_APPROVAL_MAX_DAYS + 20) * 24);
  const givenAt = hoursBefore(P.now, (ACTOR_MISMATCH_FLOOR_DAYS + WITHDRAWN_APPROVAL_MAX_DAYS + 19) * 24);
  const rec = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: givenAt, delivered_at: hoursBefore(P.now, 24), run: "1/1" };
  const plan = decideWith({
    lease: { claimed_from: "approved" },
    verified: verified({ binding: line, owner_file: { commit: "9".repeat(40), pull_request: false }, actor: { triggering_actor_id: "700000555", floor_days: ACTOR_MISMATCH_FLOOR_DAYS } }),
    ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [approval({ decided_at: givenAt })] }, notice: { kind: "approved", status: "pending" } }),
    git: git({ existing: existing(), listingState: { state: "grandfathered" }, records: [baseline(), heldRecord({ reasons: ["R_FIRST_BINDING"], decided_at: heldAt })], alerts: new Map([[FP, rec]]) }),
  });
  assert.equal(plan.state, "published", `${plan.kind} ${JSON.stringify(plan.wait ?? codes(plan))}`);
  assert.ok(!codes(plan).includes("P_APPROVAL_STALE"));
});

// Contract 3.0.0 (DEC-19): an approval clears a hold THIS run raises, and
// since 3.0.0 only a change of hands raises one. A first listing held under
// 2.22.0 and approved after 3.0.0 landed is held by nothing any more, so the
// approval clears nothing and no window stands before it: it publishes in the
// run that claims it, with no approval members in its record.
//
// Watched: with `approved = Boolean(honoured.approval)` (the rule before
// 3.0.0), the release below waits `W_ALERT_UNDELIVERED` for an alert about an
// approval nothing needed.
test("DEC-19: an approval of a release nothing holds any more clears nothing, and nothing waits on it", () => {
  const plan = decideWith({
    lease: { claimed_from: "approved" },
    ask: ask({ gates: { stop_status: "no_stop", decisions: [approval()] }, notice: { kind: "approved", status: "pending" } }),
    git: git({ records: [heldRecord({ reasons: ["R_FIRST_LISTING"] })] }),
  });
  assert.equal(plan.state, "published", `${plan.kind} ${plan.wait?.code ?? ""}`);
  assert.deepEqual(codes(plan), ["P_PUBLISHED", "P_REVIEW_PRIORITY"]);
  assert.equal(plan.alert, null, "no TRUST-14 alert for an approval nothing needed");
  assert.ok(!("moderator" in plan.record), "the record names no moderator: no approval cleared anything");
});

test("BOT-28: `pending`, `none_unbound`, and a notice younger than the window each wait `W_NOTICE_PENDING`", () => {
  for (const notice of [
    { kind: "approved", status: "pending" },
    { kind: "approved", status: "none_unbound" },
    { kind: "approved", status: "previous_ended", ended_at: P.now },
    null,
  ]) {
    const plan = approvedRun({ notice });
    assert.equal(plan.kind, "wait", `${JSON.stringify(notice)}`);
    assert.equal(plan.wait.code, "W_NOTICE_PENDING");
    // BOT-29 by name: `none_unbound` is `pending`, not "a status with no time".
    if (notice?.status === "none_unbound") assert.match(plan.wait.cause, /BOT-29/);
  }
  // An approved change of hands waits the update window (BOT-28, 3.0.0),
  // whatever the plugin holds: the window is no longer a delay's length.
  const young = approvedRun({ notice: { kind: "approved", status: "sent", accepted_at: hoursBefore(P.now, UPDATE_WINDOW_HOURS - 1) } });
  assert.equal(young.wait?.code, "W_NOTICE_PENDING", `${UPDATE_WINDOW_HOURS} h for an approved change of hands`);
  const hiRisk = listing({ version: { ...listing().version, capabilities: ["dom_access"] } });
  const riskyYoung = decideWith({
    lease: { claimed_from: "approved" }, listing: hiRisk,
    ask: ask({ gates: { stop_status: "no_stop", decisions: [approval()] }, notice: { kind: "approved", status: "sent", accepted_at: hoursBefore(P.now, UPDATE_WINDOW_HOURS + 1) } }),
    git: git({ existing: existing(), records: [transfer, heldRecord()] }),
  });
  assert.notEqual(riskyYoung.wait?.code, "W_NOTICE_PENDING",
    "a high-risk plugin's approved change of hands waited more than the update window: the window is not a delay any more");
});

// MIG-12 at 3.0.0: "the bot MUST NOT publish an approved release of it (a
// `delayed` one before 3.0.0)". The delayed half went with the service path's
// delay (DEC-19); the approved half is a change of hands, and it waits.
test("MIG-12: after cutover a grandfathered listing's approved change of hands waits, whatever the notice says", () => {
  for (const status of ["sent", "previous_sent"]) {
    const plan = approvedRun({
      notice: { kind: "approved", status, accepted_at: "2026-09-01T00:00:00Z" },
      git: { listingState: { state: "grandfathered" }, markers: { r3_exit: true, cutover: true, baseline: true } },
    });
    assert.equal(plan.kind, "wait", status);
    assert.equal(plan.wait.code, "W_NOTICE_PENDING");
    assert.match(plan.wait.cause, /MIG-12/, "keyed on git, not on the service's answer");
  }
});

// ── BOT-28 since contract 5.8.0: an approved hold with one account in it ────
//
// DEC-8 (D2a, OD-28): an approved hold whose held record and run carry no
// `R_BINDING_CHANGED`, and whose run read exactly one binding line (`one`),
// sends its notices to the account that made the release; it reads stop
// status alone and waits for no notice. Voltur792/SPT v1.2.1 (approved
// 2026-10-15) sat 46 hours on 92 `pending` answers for an account with no
// notice destination. `R_BINDING_CHANGED` keeps ID-60's wait; no line keeps
// BOT-29's.
//
// Watched red (each by hand): `noticeExempt` returning true for every
// outcome — the no-line case publishes; reading only the held record's codes
// — the run-only `R_BINDING_CHANGED` case publishes; reading only the run's —
// the row 1b case still waits (both codes are in both), so that one is held
// by the record-only case; `askJob` asking notice status anyway — the stub
// sees a notice call.
const H_OLD = "1".repeat(16);
const lineOf = (hash) => ({ outcome: "one", token: "t".repeat(24), token_hash: hash, code: null, alert: false, reason: null });
const alertsFor = (decidedAt = approval().decided_at, deliveredAt = hoursBefore(P.now, WINDOW_H + 1)) =>
  new Map([[FP, { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: decidedAt, delivered_at: deliveredAt, run: "1/1" }]]);
const boundRun = ({ identity, line, heldReasons, notice = { kind: "approved", status: "pending" }, alerts = alertsFor(), oks = new Map(), denied = new Set(), stop = "no_stop", now, windowHours } = {}) => decideWith({
  lease: { claimed_from: "approved" },
  verified: verified({ binding: line, owner_file: { commit: "9".repeat(40), pull_request: false } }),
  ask: ask({ verdict: "pass", gates: { stop_status: stop, decisions: [approval()] }, notice }),
  git: git({ existing: existing({ identity }), records: [baseline(), heldRecord({ reasons: heldReasons })], alerts, oks, denied }),
  now,
  operatorWindowHours: windowHours,
});
/** ID-41 row 5: the repository was renamed; same id, same owner, same token. */
const renamed = () => ({ identity: { repo: "a-stranger/dice-roller-old", repository_id: P.rid, repository_owner_id: P.oid, token_hash: H_OLD }, line: lineOf(H_OLD), heldReasons: ["R_IDENTITY_CHANGED"] });

test("BOT-28 (5.8.0): `R_IDENTITY_CHANGED` alone (ID-41 row 5) with one line publishes once the operator window passes, whatever the notice says", () => {
  const row5 = renamed();
  assert.deepEqual(id41({ identity: { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid }, record: row5.identity, lineHash: H_OLD }).rows, ["5"], "the fixture is row 5");
  for (const notice of [{ kind: "approved", status: "pending" }, { kind: "approved", status: "none_unbound" }, null]) {
    const plan = boundRun({ ...row5, notice });
    assert.equal(plan.state, "published", `${JSON.stringify(notice)}: ${plan.kind} ${plan.wait?.code ?? ""} ${plan.wait?.cause ?? ""}`);
    assert.equal(plan.record.moderator, "mod-7");
  }
  // At a reinstated window it still waits, and names the alert first (6.32.0: 0).
  const first = boundRun({ ...row5, alerts: new Map(), windowHours: WINDOW_H });
  assert.equal(first.kind, "wait");
  assert.equal(first.alert?.event, "approval", "the alert is still named before anything publishes");
  const running = boundRun({ ...row5, alerts: alertsFor(approval().decided_at, hoursBefore(P.now, 1)), windowHours: WINDOW_H });
  assert.equal(running.wait?.code, "W_OPERATOR_WINDOW");
  // And a stop still publishes nothing.
  assert.equal(boundRun({ ...row5, stop: "stopped" }).kind, "none", "a stop publishes nothing");
  assert.equal(noticeExempt({ heldReasons: ["R_IDENTITY_CHANGED"], runReasons: ["R_IDENTITY_CHANGED"], bindingOutcome: "one" }), true);
});

test("BOT-28 (5.8.0): row 1b with a new line holds `R_BINDING_CHANGED` and keeps ID-60's wait", () => {
  const identity = { repo: P.repo, repository_id: "999000111", repository_owner_id: P.oid, token_hash: H_OLD };
  const line = lineOf("2".repeat(16));
  assert.deepEqual(id41({ identity: { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid }, record: identity, lineHash: line.token_hash }).codes,
    ["R_IDENTITY_CHANGED", "R_BINDING_CHANGED"], "the fixture is row 1b with a new line");
  const heldReasons = ["R_IDENTITY_CHANGED", "R_BINDING_CHANGED"];
  const pending = boundRun({ identity, line, heldReasons, notice: { kind: "binding_changed", status: "pending" } });
  assert.equal(pending.wait?.code, "W_NOTICE_PENDING", `${pending.kind} ${pending.state ?? ""}`);
  const incoming = boundRun({ identity, line, heldReasons, notice: { kind: "binding_changed", status: "sent", accepted_at: hoursBefore(P.now, 30) } });
  assert.equal(incoming.wait?.code, "W_NOTICE_PENDING", "ID-60: an incoming-account notice never counts");
  const previous = boundRun({ identity, line, heldReasons, notice: { kind: "binding_changed", status: "previous_sent", accepted_at: hoursBefore(P.now, UPDATE_WINDOW_HOURS + 1) } });
  assert.equal(previous.state, "published", `the previous account's notice, older than the window: ${previous.kind} ${previous.wait?.code ?? ""}`);
});

test("BOT-28 (5.8.0): `R_BINDING_CHANGED` in this run alone, not in the held record, keeps the wait", () => {
  // Renamed (row 5) on the record; this run's line is a new token (row 6).
  const { identity, heldReasons } = renamed();
  const plan = boundRun({ identity, line: lineOf("2".repeat(16)), heldReasons });
  assert.equal(plan.wait?.code, "W_NOTICE_PENDING", `${plan.kind} ${plan.state ?? ""}: the run's own codes count (BOT-28's Why)`);
});

test("BOT-28 (5.8.0): `R_BINDING_CHANGED` on the held record alone, not in this run, keeps the wait", () => {
  // Held as row 1b with a new line; since the hold, the identity record has
  // come to name this line's token (a sibling's release bound it), so this
  // run reads row 1b alone. The moderator approved a change of binding, and
  // a second account is in play whatever the run reads now.
  const identity = { repo: P.repo, repository_id: "999000111", repository_owner_id: P.oid, token_hash: "2".repeat(16) };
  const line = lineOf("2".repeat(16));
  assert.deepEqual(id41({ identity: { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid }, record: identity, lineHash: line.token_hash }).codes,
    ["R_IDENTITY_CHANGED"], "the fixture's run reads no changed binding");
  const plan = boundRun({ identity, line, heldReasons: ["R_IDENTITY_CHANGED", "R_BINDING_CHANGED"] });
  assert.equal(plan.wait?.code, "W_NOTICE_PENDING", `${plan.kind} ${plan.state ?? ""}: the held record's codes count (BOT-28's Why)`);
});

test("BOT-28 (5.8.0) / BOT-29: an approved hold whose run read no binding line keeps waiting for its notice", () => {
  // The transfer of `approvedRun` has no line: MIG-20's baseline holds it.
  const plan = approvedRun({ notice: { kind: "approved", status: "pending" }, alerts: alertsFor() });
  assert.equal(plan.wait?.code, "W_NOTICE_PENDING", `${plan.kind} ${plan.state ?? ""}`);
  assert.equal(noticeExempt({ heldReasons: ["R_IDENTITY_CHANGED"], runReasons: [], bindingOutcome: "none" }), false);
  for (const outcome of ["malformed", "wait", undefined]) {
    assert.equal(noticeExempt({ heldReasons: [], runReasons: [], bindingOutcome: outcome }), false, String(outcome));
  }
});

test("BOT-28 (5.8.0): `ask` does not ask notice status for an exempt hold, and asks it with the binding-changed kind for row 6", async () => {
  const s = await stub((call) => {
    if (call.url.endsWith("/verdicts")) return ok({ schema: "astra.plugins.bot-verdict/1", shadow: false, token_state: "bound", minted_for_repository: true, eligibility: "eligible" });
    if (call.url.endsWith("/gates")) {
      return ok({ schema: "astra.plugins.bot-gates/1", shadow: false, items: [{ submission_id: P.sid, fingerprint: FP, stop_status: "no_stop", decisions: [approval()] }] });
    }
    if (call.url.endsWith("/notice-status")) return { status: 503, body: {} };
    return ok({});
  });
  try {
    const run = (identityHash, heldReasons = ["R_IDENTITY_CHANGED"]) => askJob({
      client: client(s), submissions: [P.sid],
      leases: { [P.sid]: lease({ claimed_from: "approved" }) },
      verified: { [P.sid]: verified({ binding: lineOf(H_OLD) }) },
      heldReasons: () => heldReasons,
      identityHash: () => identityHash,
    });
    const before = s.calls.length;
    const exempt = await run(H_OLD);
    const noticeCalls = s.calls.slice(before).filter((c) => c.url.endsWith("/notice-status"));
    assert.equal(noticeCalls.length, 0, "an exempt hold was asked for a notice");
    assert.equal(exempt.outcome[P.sid].wait, undefined, `a notice read that could not happen held an exempt hold: ${JSON.stringify(exempt.outcome[P.sid])}`);
    assert.equal(exempt.outcome[P.sid].gates.stop_status, "no_stop", "it still read the stop status");

    const mark = s.calls.length;
    const changed = await run("9".repeat(16));
    const asked = s.calls.slice(mark).filter((c) => c.url.endsWith("/notice-status"));
    assert.ok(asked.length >= 1, "a row 6 line was not asked for a notice");
    assert.match(asked[0].raw, /"kind":"binding_changed"/, `asked with the wrong kind: ${asked[0].raw}`);
    assert.ok(changed.outcome[P.sid].wait, "a notice read that failed is a wait when the notice counts");

    const mark2 = s.calls.length;
    await run(H_OLD, ["R_IDENTITY_CHANGED", "R_BINDING_CHANGED"]);
    assert.ok(s.calls.slice(mark2).some((c) => c.url.endsWith("/notice-status")), "a held record naming `R_BINDING_CHANGED` was not asked");
  } finally {
    await s.close();
  }
});

// ── TRUST-32 since contract 5.8.0: the operator OK ──────────────────────────
//
// An operator OK record, `state/ok/<fingerprint>.json`, written only by
// operator.yml's act `ok`, ends `W_OPERATOR_WINDOW` for the alert it answers
// and nothing else. While the window runs the wait carries `window_ends_at`
// and a retry hint at most 15 minutes away.
//
// Watched red (each by hand): `okAnswers` ignoring `approval_decided_at` —
// the other-approval case publishes; ignoring `fingerprint` — the
// other-fingerprint case publishes; the OK read before the delivery check —
// the undelivered case publishes; `readGitState` keying an OK by its member
// instead of its file name — the disagreeing file is honoured.
const okFor = (over = {}) => ({
  schema: OK_SCHEMA, fingerprint: FP, approval_decided_at: approval().decided_at,
  run: "https://github.com/mihailinl/astra-registry/actions/runs/1", at: "2026-09-26T11:30:00Z",
  digest: over.fingerprint && over.fingerprint !== FP ? over.fingerprint.repeat(4) : FULL, held_decision_id: "1".repeat(32), ...over,
});
const runningWindow = () => alertsFor(approval().decided_at, hoursBefore(P.now, 1));

// ── 6.7.0 (MIG-10, A2): R_FIRST_BINDING no longer holds every new tag ──────
//
// Until 6.7.0 every release carrying a binding line of a grandfathered or
// frozen listing was held for a moderator until one had PUBLISHED through an
// approved hold: the repository's own owner waited on a moderator to bind
// their own plugin, and every tag pushed while the first approved release
// waited out its windows was held again and needed a second approval of the
// same binding. Watched red: the owner case still holding; an org member
// clearing it; the approved-binding cover ignoring the token hash; ignoring
// the deny record; and publishing inside the approved release's window.
const FB_LINE = { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null };
const fbVerified = (over = {}) => {
  const version = over.version ?? P.version;
  const tag = over.tag ?? P.tag;
  const fp = submissionFingerprint({ repo: P.repo, tag, id: P.id, version, commit: P.commit, digests: DIGESTS });
  // The owner file: the owner's own direct commit unless a case says otherwise (ID-63).
  return verified({ binding: FB_LINE, owner_file: { commit: "9".repeat(40), pull_request: false, author_id: P.oid, committer_id: P.oid }, version, tag, fingerprint: fp, ...over });
};
const fbRun = ({ actor = null, version, tag, verdict = "pass", records = [baseline()], alerts = new Map(), denied = new Set(), listingState = { state: "grandfathered" }, windowHours, firstParty, ownerFile } = {}) => decideWith({
  ...(tag ? { lease: { tag } } : {}),
  verified: fbVerified({ actor, ...(version ? { version } : {}), ...(tag ? { tag } : {}), ...(ownerFile ? { owner_file: ownerFile } : {}) }),
  facts: facts(version ? { version } : {}),
  ...(version ? { listing: listing({ version: versionDoc(version, {
    release: { kind: "github_release", repo: "placeholder/placeholder", tag: tag ?? `v${version}`, commit: null },
    artifacts: { "linux-x64": { url: null, filename: `${P.id}-${version}-linux-x64.astraplugin`, sha256: P.sha, size: 100 } },
  }) }) } : {}),
  ask: ask({ verdict, gates: { stop_status: "no_stop", decisions: [] }, notice: { kind: "first", status: "pending" } }),
  git: git({ existing: existing(), listingState, records, alerts, denied, ...(firstParty ? { firstParty } : {}) }),
  operatorWindowHours: windowHours,
});
const heldCodesOf = (plan) => plan.record?.reasons ?? [];

test("6.7.0 (MIG-10): the owner's own first binding, with a live token, publishes with no moderator; a foreign actor is held", () => {
  const owner = fbRun({ actor: { triggering_actor_id: P.oid, floor_days: 0, privileged: true, basis: "owner" } });
  assert.equal(owner.state, "published", `the owner's first binding was not published: ${owner.kind} ${JSON.stringify(heldCodesOf(owner))} ${owner.wait?.code ?? ""}`);
  const admin = fbRun({ actor: { triggering_actor_id: "700000555", floor_days: 0, privileged: true, basis: "admin" } });
  assert.equal(admin.state, "published", "a repository admin's first binding was held");
  const foreign = fbRun({ actor: { triggering_actor_id: "700000555", floor_days: 0, privileged: false, basis: "not_shown" } });
  assert.equal(foreign.state, "held");
  assert.ok(heldCodesOf(foreign).includes("R_FIRST_BINDING"), JSON.stringify(heldCodesOf(foreign)));
  const member = fbRun({ actor: { triggering_actor_id: "700000555", floor_days: 0, privileged: true, basis: "org_member" } });
  assert.ok(heldCodesOf(member).includes("R_FIRST_BINDING"), "an organisation member binding the organisation's listing to themself was not held");
  const noActor = fbRun({ actor: null });
  assert.ok(heldCodesOf(noActor).includes("R_FIRST_BINDING"), "a build nobody could attribute was not held");
  const dead = fbRun({ actor: { triggering_actor_id: P.oid, floor_days: 0, privileged: true, basis: "owner" }, verdict: "B_BINDING_UNUSABLE" });
  assert.notEqual(dead.state, "published", "the owner's release with a token the service will not use was published");
  // A token the service did not answer `pass` for (a shadow answer here) is
  // not live: the owner's first binding is held as before.
  const unproven = decideWith({
    shadow: true,
    verified: fbVerified({ actor: { triggering_actor_id: P.oid, floor_days: 0, privileged: true, basis: "owner" } }),
    ask: ask({ verdict: "shadow", gates: { stop_status: "no_stop", decisions: [] }, notice: { kind: "first", status: "pending" } }),
    git: git({ existing: existing(), listingState: { state: "grandfathered" }, records: [baseline()] }),
  });
  assert.match(String(unproven.why ?? ""), /would have been state held/,
    `a first binding whose token the service did not answer \`pass\` for was cleared: ${unproven.why}`);
  // Every identity check stands: a listing whose source.repo moved still holds R_IDENTITY_CHANGED.
  const moved = decideWith({
    verified: fbVerified({ actor: { triggering_actor_id: P.oid, floor_days: 0, privileged: true, basis: "owner" } }),
    ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [] }, notice: { kind: "first", status: "pending" } }),
    git: git({ existing: existing({ repo: "a-stranger/dice-roller-old" }), listingState: { state: "grandfathered" }, records: [baseline()] }),
  });
  assert.equal(moved.state, "held");
  assert.deepEqual(heldCodesOf(moved), ["R_IDENTITY_CHANGED"], "the owner's cleared first binding took an identity hold with it");
});

// Adversarial review of #480 (HIGH): a stranger's large pull request also
// adds `.well-known/astra-plugin-owner` with a token the STRANGER minted —
// anyone can mint one for any repository id, so the service answers `pass` —
// the owner merges it, and the owner's own next build would bind the listing
// to the stranger. ID-63 is that takeover. The self path now needs the owner
// file's newest commit to be the owner's own direct commit. Watched red: the
// self path without the owner-file test publishes the stranger's binding.
//
// Contract 6.58.0: no signature is asked. A plain commit through GitHub's
// contents API by the owner (author and committer both the owner, GitHub's
// `verification.reason` `unsigned`, AstraPlugins 469f5b03) binds with no
// moderator. Watched red: with `ownFile` asking `verified === true` again,
// the unsigned cases below hold.
test("6.7.0 (MIG-10, ID-63): the owner's build over a stranger's merged owner file is held; the owner's own direct commit clears, signed or not (6.58.0)", () => {
  const owner = { triggering_actor_id: P.oid, floor_days: 0, privileged: true, basis: "owner" };
  const run = (ownerFile, actor = owner) => decideWith({
    verified: fbVerified({ actor, owner_file: ownerFile }),
    ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [] }, notice: { kind: "first", status: "pending" } }),
    git: git({ existing: existing(), listingState: { state: "grandfathered" }, records: [baseline()] }),
  });
  const stranger = run({ commit: "9".repeat(40), pull_request: true, author_id: "700000555", committer_id: "700000555" });
  assert.ok(heldCodesOf(stranger).includes("R_FIRST_BINDING"), "the owner's build over a stranger's merged owner file bound the listing");
  for (const [what, file] of [
    ["a pull request the owner authored", { commit: "9".repeat(40), pull_request: true, author_id: P.oid, committer_id: P.oid }],
    ["a direct commit by another account", { commit: "9".repeat(40), pull_request: false, author_id: "700000555", committer_id: "700000555" }],
    ["a commit GitHub links to no account", { commit: "9".repeat(40), pull_request: false, author_id: null }],
    ["an owner file nobody read", null],
    ["no commit", { commit: null, pull_request: false, author_id: P.oid, committer_id: P.oid }],
    // The owner's noreply e-mail set by a write collaborator, or a forged patch
    // applied with `git am`: linked to the owner as author, committed by
    // another account (or by GitHub's web editor).
    ["a commit authored as the owner and committed by another account", { commit: "9".repeat(40), pull_request: false, author_id: P.oid, committer_id: "700000555" }],
    ["a web-flow commit authored as the owner (a web-UI commit is a moderator's)", { commit: "9".repeat(40), pull_request: false, author_id: P.oid, committer_id: "19864447" }],
    ["a commit with no linked committer", { commit: "9".repeat(40), pull_request: false, author_id: P.oid, committer_id: null }],
  ]) {
    assert.ok(heldCodesOf(run(file)).includes("R_FIRST_BINDING"), `${what} cleared the first binding`);
  }
  // 469f5b03's shape: unsigned, direct (no pull request), the owner as both
  // author and committer, the owner's build.
  const unsigned = { commit: "9".repeat(40), pull_request: false, author_id: P.oid, committer_id: P.oid };
  const own = run(unsigned);
  assert.equal(own.state, "published", `the owner's own unsigned direct commit did not clear: ${JSON.stringify(heldCodesOf(own))}`);
  // A field no reader asks for any more changes nothing: a commit a reader
  // marked `verified` either way is the same commit.
  for (const verified of [true, false]) {
    assert.equal(run({ ...unsigned, verified }).state, "published", `a signature verdict of ${verified} changed the answer`);
  }
  // Only the owner's own and an admin's/maintainer's build is exempt: the same
  // unsigned file with a stranger's build is a moderator's, and so is one with
  // no attributable build.
  const admin = run(unsigned, { triggering_actor_id: "700000555", floor_days: 0, privileged: true, basis: "admin" });
  assert.equal(admin.state, "published", `an admin's build of the owner's unsigned commit was held: ${JSON.stringify(heldCodesOf(admin))}`);
  const foreign = run(unsigned, { triggering_actor_id: "700000555", floor_days: 0, privileged: false, basis: "not_shown" });
  assert.ok(heldCodesOf(foreign).includes("R_FIRST_BINDING"), "a stranger's build of the owner's unsigned commit cleared");
  const member = run(unsigned, { triggering_actor_id: "700000555", floor_days: 0, privileged: true, basis: "org_member" });
  assert.ok(heldCodesOf(member).includes("R_FIRST_BINDING"), "an organisation member's build of the owner's unsigned commit cleared");
  assert.ok(heldCodesOf(run(unsigned, null)).includes("R_FIRST_BINDING"), "a build nobody could attribute cleared");
});

// Contract 6.32.0 (the owner's report §1.14; POLICY §3.2): a first binding
// inside Astra's own accounts, by NUMERIC id, is not held. The set is
// policy/first-party.json's; `knice` (36719) looks like KNICE and is a
// stranger. Watched red: with `firstPartyBinding`'s owner-id test removed,
// 36719 clears; with its actor test removed, a stranger's build clears; with
// its `every` test removed, an older stranger's owner-file commit clears; with
// the call in `firstBindingCleared` removed, no first-party id clears. Since
// 6.58.0 it asks no signature: an unsigned commit of a first-party account
// clears (watched red: with `c.verified === true` back, it is held).
test("6.32.0 (MIG-10): a first binding whose repository owner is a first-party numeric id is not held; 36719 and a stranger in its history are", async () => {
  const { loadFirstParty } = await import("../../tools/lib/first-party.mjs");
  const { firstPartyBinding } = await import("../lib/service-decide.mjs");
  const real = loadFirstParty(REPO);
  assert.deepEqual(real.problems, []);
  assert.deepEqual([...real.ids].sort(), ["114572819", "193032699", "280318216"], "policy/first-party.json is not the verified set");
  // The owner file's whole history (review of #512, H1): each commit linked
  // to a first-party id, committed by one and from no pull request (no
  // signature is asked since 6.58.0); the newest heads it.
  const commitOf = (id, over = {}) => ({ commit: "9".repeat(40), pull_request: false, author_id: id, committer_id: id, ...over });
  const ownerFileOf = (id, older = []) => ({ ...commitOf(id), history: [commitOf(id), ...older] });
  const actorOf = (id, over = {}) => ({ actor_id: id, triggering_actor_id: id, floor_days: 0, privileged: false, basis: "not_shown", ...over });
  const cleared = (id, over = {}) => firstBindingCleared({
    actor: actorOf(id), verdict: "pass", lineHash: "ab".repeat(8),
    ids: { repository_id: P.rid, repository_owner_id: id }, pluginId: P.id, ownerFile: ownerFileOf(id), firstParty: real.ids, ...over,
  });
  const stranger = "700000555";
  for (const id of ["280318216", "114572819", "193032699"]) {
    assert.deepEqual(cleared(id), { by: "first_party" }, `first-party id ${id} was held`);
    assert.equal(cleared(id, { actor: actorOf(stranger) }), null, `${id}: a stranger's build cleared`);
    assert.equal(cleared(id, { actor: actorOf(id, { actor_id: stranger }) }), null, `${id}: a stranger's ORIGINAL actor cleared (a first-party re-run)`);
    assert.equal(cleared(id, { actor: actorOf(id, { triggering_actor_id: stranger }) }), null, `${id}: a stranger's re-run cleared`);
    assert.equal(cleared(id, { actor: null }), null, `${id}: no actor read (no run_id) cleared`);
    assert.equal(cleared(id, { actor: actorOf(id, { actor_id: null }) }), null, `${id}: an unread original actor cleared`);
    assert.equal(cleared(id, { ownerFile: ownerFileOf(stranger) }), null, `${id}: a stranger's owner-file commit cleared`);
    // 6.58.0: no signature is asked, so a plain API commit of a first-party account is no hold,
    // whatever a reader once wrote in the old `verified` field.
    assert.deepEqual(cleared(id, { ownerFile: { ...ownerFileOf(id), history: [{ ...commitOf(id), verified: false }] } }), { by: "first_party" }, `${id}: an unsigned first-party owner-file commit was held`);
    assert.equal(cleared(id, { ownerFile: { ...ownerFileOf(id), history: [{ ...commitOf(id), pull_request: true }] } }), null, `${id}: an owner file from a pull request cleared`);
    // A token a stranger committed before the repository moved to Astra's own account.
    assert.equal(cleared(id, { ownerFile: ownerFileOf(id, [commitOf(stranger, { commit: "8".repeat(40) })]) }), null, `${id}: an older stranger's owner-file commit cleared`);
    assert.deepEqual(cleared(id, { ownerFile: ownerFileOf(id, [commitOf(id, { commit: "8".repeat(40) })]) }), { by: "first_party" }, `${id}: an all-first-party history was held`);
    // re-review of #512, blocker 1: GitHub verifies the COMMITTER's signature, so an author link alone proves nothing
    assert.equal(cleared(id, { ownerFile: { ...ownerFileOf(id), history: [{ ...commitOf(id), committer_id: stranger }] } }), null, `${id}: a commit authored as first party and signed by a stranger cleared`);
    assert.equal(cleared(id, { ownerFile: ownerFileOf(id, [commitOf(id, { commit: "8".repeat(40), committer_id: stranger })]) }), null, `${id}: an older commit signed by a stranger cleared`);
    assert.equal(cleared(id, { ownerFile: { ...ownerFileOf(id), history: [{ ...commitOf(id), committer_id: "19864447" }] } }), null, `${id}: a web-flow commit cleared (a moderator's)`);
    assert.equal(cleared(id, { ownerFile: { ...ownerFileOf(id), history: [{ ...commitOf(id), committer_id: null }] } }), null, `${id}: a commit with no linked committer cleared`);
    assert.equal(cleared(id, { ownerFile: { ...commitOf(id) } }), null, `${id}: an owner file with no history read cleared`);
    assert.equal(cleared(id, { ownerFile: { ...commitOf(id), history: [commitOf(id, { commit: "7".repeat(40) })] } }), null, `${id}: a history not headed by ID-63's newest commit cleared`);
    assert.equal(cleared(id, { ownerFile: null }), null, `${id}: an unread owner file cleared`);
    assert.equal(cleared(id, { verdict: "B_BINDING_UNUSABLE" }), null, `${id}: a binding the service did not pass cleared`);
    assert.equal(cleared(id, { firstParty: null }), null, `${id}: cleared with no first-party set read`);
  }
  // The look-alike: login knice/KNICE is id 36719, a stranger, and a record
  // naming it is never first party; nor is a login, or a padded number.
  assert.equal(cleared("36719"), null, "36719 (knice) was treated as first party");
  assert.equal(cleared("36719", { actor: actorOf("193032699"), ownerFile: ownerFileOf("193032699") }), null,
    "a repository owned by 36719 cleared because a first-party account built it and wrote its owner file");
  assert.equal(firstPartyBinding({ ids: { repository_owner_id: "KNICE" }, actor: actorOf("KNICE"), ownerFile: ownerFileOf("KNICE"), firstParty: real.ids }), false, "a login was matched");
  assert.equal(firstPartyBinding({ ids: { repository_owner_id: "0193032699" }, actor: actorOf("0193032699"), ownerFile: ownerFileOf("0193032699"), firstParty: real.ids }), false, "a padded id was matched");

  // End to end: the same release, held without the set and published with it.
  const actor = actorOf(P.oid);
  const ownerFile = ownerFileOf(P.oid);
  assert.ok(heldCodesOf(fbRun({ actor, ownerFile })).includes("R_FIRST_BINDING"), "the fixture's first binding is not held without the set");
  const own = fbRun({ actor, ownerFile, firstParty: new Set([P.oid]) });
  assert.equal(own.state, "published", `a first-party first binding was held: ${JSON.stringify(heldCodesOf(own))}`);
  assert.ok(heldCodesOf(fbRun({ actor: actorOf(stranger), ownerFile, firstParty: new Set([P.oid]) })).includes("R_FIRST_BINDING"),
    "a stranger's build of a first-party repository was not held");
});

test("6.7.0 (MIG-10): a second tag under a binding a moderator approved is not held again; it waits the first's window, and a deny stops it", () => {
  const firstFp = fbVerified().fingerprint;
  // The first release is another submission than the tag that follows it.
  const held = heldRecord({ submission_id: P.sid2, reasons: ["R_FIRST_BINDING"], decision_id: "3".repeat(32), decided_at: hoursBefore(P.now, 30) });
  const alertFor = (over = {}) => new Map([[firstFp, {
    schema: ALERT_SCHEMA, fingerprint: firstFp, event: "approval", approval_decided_at: hoursBefore(P.now, 28),
    delivered_at: hoursBefore(P.now, WINDOW_H + 1), run: "1/1", digest: FULL, held_decision_id: "3".repeat(32),
    token_hash: FB_LINE.token_hash, ...over,
  }]]);
  const foreign = { triggering_actor_id: "700000555", floor_days: 0, privileged: false, basis: "not_shown" };
  const second = (over) => fbRun({ actor: foreign, version: "0.2.1", tag: "v0.2.1", records: [baseline(), held], ...over });

  const passed = second({ alerts: alertFor() });
  assert.equal(passed.state, "published", `the second tag under the approved binding: ${passed.kind} ${JSON.stringify(heldCodesOf(passed))} ${passed.wait?.code ?? ""} ${passed.why ?? ""}`);
  const running = second({ alerts: alertFor({ delivered_at: hoursBefore(P.now, 1) }), windowHours: WINDOW_H });
  assert.equal(running.wait?.code, "W_OPERATOR_WINDOW", "the second tag published inside the approved release's operator window");
  // 6.32.0: with no window an alert delivered an hour ago covers the next tag at once.
  const noWindow = second({ alerts: alertFor({ delivered_at: hoursBefore(P.now, 1) }) });
  assert.equal(noWindow.state, "published", `at 0 h the second tag waited: ${noWindow.kind} ${noWindow.wait?.code ?? ""}`);
  const denied = second({ alerts: alertFor(), denied: new Set([firstFp]) });
  assert.ok(heldCodesOf(denied).includes("R_FIRST_BINDING"), "a denied approval still covered the binding");
  // Review of #480 (MEDIUM): an approval later rejected, refused or stopped
  // exempts nothing (MIG-10's first sentence).
  for (const [state, reasons] of [["refused", ["M_REJECT"]], ["refused", ["E_DERIVED_LISTING_INVALID"]], ["stopped", ["A_STOP"]]]) {
    const ended = { ...held, state, reasons, decision_id: "5".repeat(32), decided_at: hoursBefore(P.now, 20) };
    const after = second({ alerts: alertFor(), records: [baseline(), held, ended] });
    assert.ok(heldCodesOf(after).includes("R_FIRST_BINDING"), `an approval whose release was then ${state} (${reasons}) covered the next tag: ${after.kind} ${after.state} ${after.why ?? ""} ${after.wait?.code ?? ""}`);
  }
  // Re-review of #480: the rejection or stop names ANOTHER fingerprint of the
  // approved release's submission (assets re-uploaded under the same tag),
  // or none at all. Matched by submission, and by repository id and tag.
  for (const [what, ended] of [
    ["an M_REJECT naming the submission's other fingerprint", { submission_id: P.sid2, fingerprint: "6".repeat(16), state: "refused", reasons: ["M_REJECT"] }],
    ["a stop of the submission naming no fingerprint", { submission_id: P.sid2, state: "stopped", reasons: ["A_STOP"] }],
    ["a stop of the same tag of the same repository id", { submission_id: "0192f1c2-3b4a-7c5d-8e6f-1a2b3c4d5e99", tag: P.tag, repository_id: P.rid, state: "stopped", reasons: ["A_STOP"] }],
  ]) {
    const rec = { decision_id: "7".repeat(32), decided_at: hoursBefore(P.now, 20), plugin_id: P.id, ...ended };
    const after = second({ alerts: alertFor(), records: [baseline(), held, rec] });
    assert.ok(heldCodesOf(after).includes("R_FIRST_BINDING"), `${what} left the cover standing: ${after.kind} ${after.state ?? ""}`);
  }
  // The control: a bot refusal of another submission's bytes ends nothing.
  const unrelated = second({ alerts: alertFor(), records: [baseline(), held, { decision_id: "8".repeat(32), submission_id: "0192f1c2-3b4a-7c5d-8e6f-1a2b3c4d5e98", tag: "v9.9.9", repository_id: P.rid, fingerprint: "9".repeat(16), state: "refused", reasons: ["E_DERIVED_LISTING_INVALID"], decided_at: hoursBefore(P.now, 20) }] });
  assert.equal(unrelated.state, "published", `an unrelated refusal ended the cover: ${unrelated.kind}`);
  const otherToken = second({ alerts: alertFor({ token_hash: "4".repeat(16) }) });
  assert.ok(heldCodesOf(otherToken).includes("R_FIRST_BINDING"), "an approval of another binding token covered this one");
  const oldAlert = second({ alerts: alertFor({ token_hash: undefined }) });
  assert.ok(heldCodesOf(oldAlert).includes("R_FIRST_BINDING"), "an alert that names no binding (from before 6.7.0) covered one");
  const otherRepo = second({ alerts: alertFor(), records: [baseline(), heldRecord({ reasons: ["R_FIRST_BINDING"], decision_id: "3".repeat(32), repository_owner_id: "1" })] });
  assert.ok(heldCodesOf(otherRepo).includes("R_FIRST_BINDING"), "an approval of a hold under another owner id covered this one");
});

// ── 6.7.0 (BOT-26, TRUST-32): the 64-bit label binds nothing ───────────────
//
// Adversarial review, 2026-10-29: an author controls both releases of a
// collision. A deterministic build and a ground commit message give two of
// its own releases one 16-hex label in about 2^32 hashes a side; it gets the
// benign one approved and re-tags the other under the same label, and
// `honourApproval`, `operatorWindow` and `okAnswers` compared the label alone.
// No real 64-bit collision is in reach of a test, so the colliding release is
// one whose WHOLE digest shares the label's 16 hex and differs after them —
// exactly what a collision is to every comparison here.
//
// Watched red (each by hand): `honourApproval` without the digest comparison
// clears the twin; `operatorWindow` without `otherBytes` counts the twin's
// window from the first release's alert; `okAnswers` without the digest
// comparison ends the twin's window with the first release's OK; the held
// record's digest taken from a member instead of derived from its facts.
const TWIN = `${FP}${"f".repeat(48)}`;
test("6.7.0: an approval of one release does not clear another that shares its 64-bit label; an exact match still clears", () => {
  assert.notEqual(TWIN, FULL);
  assert.equal(TWIN.slice(0, 16), FULL.slice(0, 16), "the fixture: the twin shares the label");
  const base = { decisions: [approval()], fingerprint: FP, heldRecord: heldRecord(), heldCodes: ["R_IDENTITY_CHANGED"], now: P.now, repositoryId: P.rid };
  const exact = honourApproval({ ...base, digest: FULL });
  assert.ok(exact.approval, `the exact release's approval was not honoured: ${exact.why}`);
  assert.equal(exact.digest, FULL);
  assert.equal(exact.held_decision_id, "1".repeat(32));
  const twin = honourApproval({ ...base, digest: TWIN });
  assert.equal(twin.approval, null, "the approval of one release cleared another that shares only its label");
  assert.match(twin.why, /share the 64-bit label/);
  const labelOnly = honourApproval({ ...base, digest: null });
  assert.equal(labelOnly.approval, null, "a label with no digest to compare honoured an approval");
  const neither = honourApproval({ ...base, heldRecord: heldRecord({ artifact_digests: undefined }), digest: null });
  assert.equal(neither.approval, null, "a hold with no derivable digest and a run with none matched on the label");
  const otherFacts = honourApproval({ ...base, heldRecord: heldRecord({ commit: "c".repeat(40) }), digest: FULL });
  assert.equal(otherFacts.approval, null, "a held record whose facts are not its label's was bound to");
  const otherRepo = honourApproval({ ...base, digest: FULL, repositoryId: "999" });
  assert.equal(otherRepo.approval, null, "a held record of another repository id cleared this release");
});

test("6.7.0: the operator window and an OK bind the whole digest and the held record", () => {
  const alert = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: approval().decided_at,
    delivered_at: hoursBefore(P.now, 1), run: "1/1", digest: FULL, held_decision_id: "1".repeat(32) };
  const args = { record: alert, fingerprint: FP, event: "approval", approvalDecidedAt: approval().decided_at, now: P.now, windowHours: WINDOW_H };
  const running = operatorWindow({ ...args, digest: FULL, heldDecisionId: "1".repeat(32) });
  assert.equal(running.wait?.code, "W_OPERATOR_WINDOW", "the fixture's window is running");
  const twin = operatorWindow({ ...args, digest: TWIN, heldDecisionId: "1".repeat(32) });
  assert.ok(twin.name, "the twin's window was counted from another release's alert");
  assert.equal(twin.name.digest, TWIN, "the alert the twin raises does not bind its own digest");
  const otherHold = operatorWindow({ ...args, digest: FULL, heldDecisionId: "2".repeat(32) });
  assert.ok(otherHold.name, "an alert for another held record counted for this one");
  const ok = okFor();
  assert.equal(operatorWindow({ ...args, ok, digest: FULL, heldDecisionId: "1".repeat(32) }).okd, true, "an exact OK did not end the window");
  assert.equal(okAnswers({ ok, record: alert, fingerprint: FP, digest: TWIN, heldDecisionId: "1".repeat(32) }), false,
    "an OK of one release ended the window of another sharing its label");
  // A record from before 6.7.0 carries no digest: it is read for the release
  // `honourApproval` bound by the whole digest, and no OK can answer it.
  const old = (({ digest, held_decision_id, ...rest }) => rest)(alert);
  assert.equal(operatorWindow({ ...args, record: old, digest: FULL, heldDecisionId: "1".repeat(32) }).wait?.code, "W_OPERATOR_WINDOW");
  const labelOk = (({ digest, held_decision_id, ...rest }) => rest)(ok);
  assert.ok(okRecordProblems(labelOk, { fingerprint: FP }).length > 0, "an OK that names only the label is read");
  assert.ok(okRecordProblems({ ...ok, digest: TWIN.replace(/^./, "0") }, { fingerprint: FP }).length > 0, "an OK whose digest is not its label's is read");
});

test("6.7.0: the operator's `ok` act copies the alert's digest and held record, and refuses an alert that has none", async () => {
  const { operatorAct } = await import("../../tools/operator.mjs");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-okact-"));
  try {
    fs.mkdirSync(path.join(dir, "state", "alerts"), { recursive: true });
    const alert = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: approval().decided_at,
      delivered_at: hoursBefore(P.now, 1), run: "1/1" };
    const put = (doc) => fs.writeFileSync(path.join(dir, "state", "alerts", `${FP}.json`), JSON.stringify(doc));
    const { OK_ACTOR_IDS } = await import("../lib/operator-role.mjs");
    const act = () => operatorAct({ root: dir, act: "ok", fingerprint: FP, now: new Date(P.now), runId: "7", run: "https://github.com/mihailinl/astra-registry/actions/runs/7", actorId: OK_ACTOR_IDS[0] });
    put(alert);
    assert.throws(act, /predates contract 6\.7\.0/, "an OK was written for an alert that binds only the label");
    assert.equal(fs.existsSync(path.join(dir, "state", "ok", `${FP}.json`)), false);
    put({ ...alert, digest: FULL, held_decision_id: "1".repeat(32) });
    act();
    const ok = JSON.parse(fs.readFileSync(path.join(dir, "state", "ok", `${FP}.json`), "utf8"));
    assert.deepEqual([ok.digest, ok.held_decision_id], [FULL, "1".repeat(32)]);
    assert.deepEqual(okRecordProblems(ok, { fingerprint: FP }), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("6.7.0: end to end, a held record carrying this label over other facts clears nothing", () => {
  const exact = boundRun({ ...renamed() });
  assert.equal(exact.state, "published", `the exact release did not publish: ${exact.kind} ${exact.wait?.code ?? ""}`);
  const twin = decideWith({
    lease: { claimed_from: "approved" },
    verified: verified({ binding: renamed().line, owner_file: { commit: "9".repeat(40), pull_request: false } }),
    ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [approval()] }, notice: { kind: "approved", status: "pending" } }),
    git: git({ existing: existing({ identity: renamed().identity }), records: [baseline(), heldRecord({ commit: "c".repeat(40), reasons: renamed().heldReasons })], alerts: alertsFor() }),
  });
  assert.notEqual(twin.state, "published", "an approval bound by the label alone published a release");
  assert.ok((twin.reasons ?? []).some((r) => r.code === "P_APPROVAL_STALE"), `no P_APPROVAL_STALE: ${JSON.stringify(twin.reasons)}`);
});

test("TRUST-32 (5.8.0) at a reinstated window: an operator OK for the alert's approval ends the operator window", () => {
  const waiting = boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: runningWindow() });
  assert.equal(waiting.wait?.code, "W_OPERATOR_WINDOW", "the fixture's window is running");
  const okd = boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: runningWindow(), oks: new Map([[FP, okFor()]]) });
  assert.equal(okd.state, "published", `${okd.kind} ${okd.wait?.code ?? ""}`);
  // The same through the change of hands with no line, which also waits the
  // notice: the OK ends the window, and the notice was read first.
  const transfer = approvedRun({ windowHours: WINDOW_H, alerts: runningWindow(), git: { oks: new Map([[FP, okFor()]]) } });
  assert.equal(transfer.state, "published", `${transfer.kind} ${transfer.wait?.code ?? ""}`);
});

test("TRUST-32 (5.8.0): an OK for another fingerprint, or for another approval of this one, ends nothing", () => {
  const otherApproval = boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: runningWindow(), oks: new Map([[FP, okFor({ approval_decided_at: "2026-09-20T00:00:00Z" })]]) });
  assert.equal(otherApproval.wait?.code, "W_OPERATOR_WINDOW", "an OK given for an earlier approval ended the window of a new one");
  const otherFp = boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: runningWindow(), oks: new Map([[FP, okFor({ fingerprint: "0".repeat(16) })]]) });
  assert.equal(otherFp.wait?.code, "W_OPERATOR_WINDOW", "an OK naming another fingerprint ended this one's window");
  const malformed = boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: runningWindow(), oks: new Map([[FP, { ...okFor(), extra: 1 }]]) });
  assert.equal(malformed.wait?.code, "W_OPERATOR_WINDOW", "an OK with an unnamed member ended the window");
  // On disk: a file whose name and member disagree is not read at all.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-ok-"));
  try {
    fs.mkdirSync(path.join(dir, "state", "ok"), { recursive: true });
    fs.writeFileSync(path.join(dir, "state", "ok", `${FP}.json`), JSON.stringify(okFor({ fingerprint: "0".repeat(16) })));
    fs.writeFileSync(path.join(dir, "state", "ok", `${"0".repeat(16)}.json`), JSON.stringify(okFor()));
    fs.writeFileSync(path.join(dir, "state", "ok", `${"a".repeat(16)}.json`), JSON.stringify(okFor({ fingerprint: "a".repeat(16) })));
    const read = readGitState(dir).oks;
    assert.deepEqual([...read.keys()], ["a".repeat(16)], "an OK whose file name and `fingerprint` disagree was read");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("TRUST-32 (5.8.0): an OK never ends `W_ALERT_UNDELIVERED`, a deny record, a stop or a notice wait", () => {
  const oks = new Map([[FP, okFor()]]);
  const undelivered = boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: new Map([[FP, { ...runningWindow().get(FP), delivered_at: null }]]), oks });
  assert.equal(undelivered.wait?.code, "W_ALERT_UNDELIVERED");
  const unnamed = boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: new Map(), oks });
  assert.equal(unnamed.kind, "wait", "an OK before the alert was even raised published");
  assert.ok(unnamed.alert, "the alert is still named");
  const denied = boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: runningWindow(), oks, denied: new Set([FP]) });
  assert.deepEqual(codes(denied), ["P_OPERATOR_DENIED"], "an OK overrode a deny record");
  assert.equal(boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: runningWindow(), oks, stop: "stopped" }).kind, "none", "an OK overrode a stop");
  const notice = approvedRun({ windowHours: WINDOW_H, notice: { kind: "approved", status: "pending" }, alerts: runningWindow(), git: { oks } });
  assert.equal(notice.wait?.code, "W_NOTICE_PENDING", "an OK ended a notice wait");
});

test("§4.4 (5.8.0): `window_ends_at` rides every `W_OPERATOR_WINDOW` wait and no other code, with a hint at most 15 minutes out", () => {
  const plans = {
    window: boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: runningWindow() }),
    windowNearEnd: boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: alertsFor(approval().decided_at, hoursBefore(P.now, WINDOW_H - 0.1)) }),
    undelivered: boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: new Map([[FP, { ...runningWindow().get(FP), delivered_at: null }]]) }),
    named: boundRun({ ...renamed(), windowHours: WINDOW_H, alerts: new Map() }),
    notice: approvedRun({ windowHours: WINDOW_H, notice: { kind: "approved", status: "pending" } }),
    unreachable: decideWith({ ask: ask({ gates: null }) }),
    checks: decideWith({ facts: facts({ findings: [{ code: "E_PROBE_UNAVAILABLE", level: "error" }] }) }),
  };
  for (const [name, plan] of Object.entries(plans)) {
    assert.equal(plan.kind, "wait", `${name}: ${plan.kind}`);
    const body = resultBody(plan, { reportedAt: P.now });
    const isWindow = body.wait.code === "W_OPERATOR_WINDOW";
    assert.equal("window_ends_at" in body.wait, isWindow, `${name}: ${body.wait.code} ${JSON.stringify(body.wait)}`);
    assert.equal("window_ends_at" in plan.wait, isWindow, `${name}: the plan's wait`);
  }
  const end = plans.window.wait.window_ends_at;
  assert.equal(end, hoursBefore(P.now, 1 - WINDOW_H), "the window's end, from the delivery");
  const atReport = resultBody(plans.window, { reportedAt: "2026-09-26T12:02:00Z" });
  assert.equal(atReport.wait.earliest_retry_at, "2026-09-26T12:17:00Z", "the hint counts from the report");
  assert.equal(atReport.wait.window_ends_at, end);
  const near = resultBody(plans.windowNearEnd, { reportedAt: P.now });
  assert.equal(near.wait.earliest_retry_at, near.wait.window_ends_at, "never later than the window's end");
  // The first read of an approval: the composer turns the named alert into
  // the window from the delivery this run's alert job reported.
  const first = resultBody(plans.named, { deliveredAt: "2026-09-26T12:01:00Z", reportedAt: "2026-09-26T12:03:00Z" });
  assert.equal(first.wait.code, "W_OPERATOR_WINDOW");
  assert.equal(first.wait.window_ends_at, "2026-09-26T18:01:00Z");
  assert.equal(first.wait.earliest_retry_at, "2026-09-26T12:18:00Z");
  const lost = resultBody(plans.named, { deliveredAt: null, reportedAt: P.now });
  assert.equal(lost.wait.code, "W_ALERT_UNDELIVERED");
  assert.ok(!("window_ends_at" in lost.wait));
  // A forged member on another wait code never reaches the wire.
  const forged = resultBody({ ...plans.notice, wait: { ...plans.notice.wait, window_ends_at: end } }, { reportedAt: P.now });
  assert.ok(!("window_ends_at" in forged.wait), "`window_ends_at` reached the wire on a W_NOTICE_PENDING");
});

test("DEC-8 and TRUST-33: never before `publish_after`, and a deny record refuses", () => {
  const early = decideWith({
    lease: { claimed_from: "delayed" },
    git: git({ existing: existing(), records: [baseline()], queueEntry: { id: P.id, version: P.version, repo: P.repo, tag: P.tag, fingerprint: FP, queued_at: "2026-09-26T00:00:00Z", publish_after: "2026-09-27T00:00:00Z", delay_hours: 24, artifact_digests: DIGESTS } }),
  });
  assert.equal(early.kind, "wait");
  assert.equal(early.wait.earliest_retry_at, "2026-09-27T00:00:00Z");
  const denied = decideWith({ git: git({ existing: existing(), records: [baseline()], denied: new Set([FP]) }) });
  assert.equal(denied.state, "refused");
  // Contract 2.4.0: the deny is refused with its own code, whose `fix` is the
  // registry's, never `P_REFUSED`, whose `recheck` says an author can clear it.
  assert.deepEqual(denied.reasons.map((r) => r.code), ["P_OPERATOR_DENIED"]);
  assert.deepEqual(denied.record.reasons, ["P_OPERATOR_DENIED"]);
});

// Until contract 3.0.0: "an approved first listing with a delay reason is
// delayed, never waved through" (ROLL-49). Since 3.0.0 nothing on the service
// path is delayed or held for these reasons (DEC-19): each of 2.22.0's four
// triggers publishes at once, `unreviewed`, with `P_REVIEW_PRIORITY`, whose
// message names what the release met. ROLL-49's half that survives is the
// guard: no legacy shortcut code and no queue entry ever comes out of this path.
//
// Watched: with decide()'s service branch removed, the first case is held
// `R_FIRST_LISTING` and the third delayed `P_DELAY_WIDENED`.
test("DEC-19: each of 2.22.0's four triggers publishes at once with `P_REVIEW_PRIORITY`, and its message says which", () => {
  const withCaps = (capabilities) => listing({ version: { ...listing().version, capabilities } });
  const cases = [
    // `client`, not `dom_access`, which holds on this path for now (R_DOM_ACCESS_HOLD, below).
    ["a first listing holding a high-risk permission", { listing: withCaps(["client"]) }, [/a first listing/, /a high-risk permission held \(client\)/]],
    ["an update adding a high-risk permission", { listing: withCaps(["tools", "client"]), git: git({ existing: existing(), records: [baseline()] }) },
      [/a high-risk permission held \(client\)/, /a widened permission set \(client, which 0\.1\.0/]],
    ["an update widening outside the high-risk set", { listing: withCaps(["tools", "tts"]), git: git({ existing: existing(), records: [baseline()] }) },
      [/a widened permission set \(tts, which 0\.1\.0/]],
    ["a check's flag for a person", { facts: facts({ findings: [{ code: "E_DERIVED_LISTING_INVALID", level: "pass" }, { code: "R_TYPOSQUAT_NEAR", level: "review" }] }), git: git({ existing: existing(), records: [baseline()] }) },
      [/a check's flag for a person \(R_TYPOSQUAT_NEAR\)/]],
  ];
  for (const [what, over, messages] of cases) {
    const plan = decideWith(over);
    assert.equal(plan.state, "published", `${what}: ${plan.kind} ${plan.state} ${JSON.stringify(plan.reasons.map((r) => r.code))}`);
    assert.deepEqual(codes(plan), ["P_PUBLISHED", "P_REVIEW_PRIORITY"], what);
    assert.deepEqual(plan.reasons.map((r) => r.code).filter((c) => /^R_|^P_DELAY_|^P_FIRST_LISTING|^P_TRUSTED/.test(c)), [],
      `${what}: a hold, a delay or a legacy shortcut code reached the result`);
    const hint = plan.reasons.find((r) => r.code === "P_REVIEW_PRIORITY").message;
    for (const m of messages) assert.match(hint, m, `${what}: the message does not say which trigger it met`);
    assert.equal(plan.queue_entry, null, `${what}: a queue entry was composed`);
    assert.equal(plan.listing.version.review, "unreviewed", what);
  }
  // A routine update meets none of them: no hint, and nothing for moderators to put first.
  const routine = decideWith({ git: git({ existing: existing(), records: [baseline()] }) });
  assert.deepEqual(codes(routine), ["P_PUBLISHED"]);
});

// ── R_DOM_ACCESS_HOLD: dom_access holds for review until a fixed Astra ships ──
//
// The service path's half of the hold `decide()` raises (`DOM_ACCESS_HOLD` in
// bot/lib/policy/decision.mjs), asked through `decideSubmission`, which is the
// one place the certificate's ids are handed to it. This file's fixture
// certificate is `mihailinl/AstraPlugins`'s ids (P.rid, P.oid), which are the
// exempt ones, so a stranger's ids are given explicitly.
//
// Watched failing: with `sourceIds: identity` dropped from `decideSubmission`'s
// call, the first-party row is held; with the exemption compared by name, the
// stranger rows publish (`P.repo` is not the SDK repository's name, and the
// exemption must not care).
const DOM_STRANGER = { repository_id: "1343092393", repository_owner_id: "280318216" };
const domRun = ({ ids = DOM_STRANGER, previous = null, over = {} } = {}) => decideWith({
  lease: { service_repository_id: ids.repository_id, ...(over.lease ?? {}) },
  verified: verified(ids),
  listing: listing({ version: { ...listing().version, capabilities: ["tools", "dom_access"] } }),
  git: git({
    ...(previous ? { existing: { ...existing(), versions: [{ doc: versionDoc("0.1.0", { capabilities: previous }) }] }, records: [baseline(ids)] } : {}),
    ...(over.git ?? {}),
  }),
  ...(over.ask ? { ask: over.ask } : {}),
  ...(over.now ? { now: over.now } : {}),
  operatorWindowHours: over.windowHours,
});

test("R_DOM_ACCESS_HOLD: a release asking for dom_access is held on the service path — a first listing, a new version, newly or already", () => {
  for (const [what, previous] of [["a first listing", null], ["an update that already held it", ["tools", "dom_access"]], ["an update that newly asks for it", ["tools"]]]) {
    const plan = domRun({ previous });
    assert.equal(plan.kind, "state", what);
    assert.equal(plan.state, "held", `${what}: ${plan.state} ${JSON.stringify(plan.reasons.map((r) => r.code))}`);
    assert.deepEqual(codes(plan), ["R_DOM_ACCESS_HOLD"], `${what}: the record is held by something else`);
    const shown = plan.reasons.find((r) => r.code === "R_DOM_ACCESS_HOLD");
    assert.ok(shown, `${what}: the result does not carry the hold's code`);
    assert.equal(shown.stage, "policy");
    assert.match(shown.message, /until a fixed Astra ships/);
    assert.equal(plan.listing ?? null, null, `${what}: a held release composed a listing`);
  }
});

test("R_DOM_ACCESS_HOLD: the first-party SDK repository's ids are exempt on the service path, and a stranger's release without dom_access is untouched", () => {
  const firstParty = domRun({ ids: { repository_id: P.rid, repository_owner_id: P.oid } });
  assert.equal(firstParty.state, "published", `first-party: ${firstParty.state} ${JSON.stringify(firstParty.reasons.map((r) => r.code))}`);
  assert.ok(!firstParty.reasons.some((r) => r.code === "R_DOM_ACCESS_HOLD"));
  assert.match(firstParty.reasons.find((r) => r.code === "P_REVIEW_PRIORITY").message, /a high-risk permission held \(dom_access\)/);
  const sameOwnerOtherRepo = domRun({ ids: { repository_id: "1331417619", repository_owner_id: P.oid } });
  assert.equal(sameOwnerOtherRepo.state, "held", "another repository of the SDK repository's owner was exempted");
  const plain = decideWith({ lease: { service_repository_id: DOM_STRANGER.repository_id }, verified: verified(DOM_STRANGER) });
  assert.equal(plain.state, "published", `a stranger's release without dom_access: ${JSON.stringify(plain.reasons.map((r) => r.code))}`);
  assert.ok(!plain.reasons.some((r) => r.code === "R_DOM_ACCESS_HOLD"));
});

// An approval clears it exactly as it clears a change of hands, and every
// window an approval waits on this path still applies after it: BOT-28's
// notice and TRUST-14's operator alert and window. No `P_DELAY_*` (DEC-19).
test("R_DOM_ACCESS_HOLD: a moderator's approval clears it on the service path, after the windows every approval waits — its operator window stays 6 h (6.32.0)", async () => {
  // Contract 6.32.0 (review of #512, M3): the owner's 0 is for a change of
  // hands; an approval clearing R_DOM_ACCESS_HOLD keeps 6 h, at the module's
  // own table and no test override. Watched red: with the approval's window
  // not taken from the table, the run an hour after delivery publishes.
  const { OPERATOR_WINDOW_HOURS_BY_CODE, operatorWindowFor } = await import("../lib/service-decide.mjs");
  assert.equal(OPERATOR_WINDOW_HOURS_BY_CODE.R_DOM_ACCESS_HOLD, 6);
  assert.equal(operatorWindowFor(["R_DOM_ACCESS_HOLD"]), 6);
  assert.equal(operatorWindowFor(["R_IDENTITY_CHANGED", "R_DOM_ACCESS_HOLD"]), 6, "the longest window of the held codes");
  for (const code of ["R_IDENTITY_CHANGED", "R_BINDING_CHANGED", "R_FIRST_BINDING"]) assert.equal(operatorWindowFor([code]), 0, `${code} is a change of hands`);
  const held = domRun({ previous: ["tools", "dom_access"] });
  assert.equal(held.state, "held");
  const rec = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: approval().decided_at, delivered_at: "2026-09-26T11:00:00Z", run: "1/1" };
  const approvedRunOf = ({ alerts = new Map(), notice = { kind: "approved", status: "sent", accepted_at: "2026-09-20T00:00:00Z" }, now } = {}) => domRun({
    previous: ["tools", "dom_access"],
    over: {
      lease: { claimed_from: "approved" },
      ask: ask({ gates: { stop_status: "no_stop", decisions: [approval()] }, notice }),
      git: { records: [baseline(DOM_STRANGER), heldRecord({ ...DOM_STRANGER, reasons: ["R_DOM_ACCESS_HOLD"] })], alerts },
      now,
    },
  });
  assert.equal(approvedRunOf({ notice: null }).wait?.code, "W_NOTICE_PENDING", "an approved dom_access release skipped BOT-28's notice");
  const first = approvedRunOf();
  assert.equal(first.kind, "wait", `run 1 names the operator alert and publishes nothing: ${first.kind} ${first.state ?? ""}`);
  assert.equal(first.alert?.event, "approval");
  assert.equal(approvedRunOf({ alerts: new Map([[FP, rec]]) }).wait?.code, "W_OPERATOR_WINDOW");
  const approved = approvedRunOf({ alerts: new Map([[FP, rec]]), now: "2026-09-26T17:00:01Z" });
  assert.equal(approved.state, "published", `approved: ${approved.kind} ${approved.state ?? ""} ${JSON.stringify(approved.reasons.map((r) => r.code))} ${approved.wait?.code ?? ""}`);
  assert.ok(codes(approved).includes("P_APPROVED"), JSON.stringify(codes(approved)));
  assert.ok(!codes(approved).some((c) => /^P_DELAY_/.test(c)), "an approved dom_access release was delayed on the service path");
  assert.equal(approved.record.trigger, "approval");
  assert.equal(approved.listing.version.review, "unreviewed");
});

// ── BOT-92: shadow ──────────────────────────────────────────────────────────

test("BOT-92: a `shadow: true` answer commits nothing and posts nothing; the same fixture unshadowed publishes", () => {
  const g = git({ existing: existing(), records: [baseline()] });
  const real = decideWith({ git: g });
  assert.equal(real.state, "published");
  for (const [label, over] of [["claim", { shadow: true }], ["ask", { ask: ask({ shadow: true }) }], ["verdict", { ask: ask({ verdict: "shadow" }) }]]) {
    const plan = decideWith({ git: g, ...over });
    assert.equal(plan.kind, "none", label);
    assert.equal(plan.shadow, true);
    assert.equal(plan.record, null);
    assert.equal(plan.listing, null);
    assert.equal(plan.queue_entry, null);
    assert.deepEqual(plan.identity_records, []);
    assert.equal(plan.would.state, "published", "the plan is computed in full, then emptied");
  }
});

// ── B-T3.5: the result bodies, and the golden files ─────────────────────────

const GOLDEN_DIR = path.join(REPO, "tests", "results");

/** The plan each golden file is built from — one per result kind. */
function goldenPlans() {
  const line = { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null };
  const ident = { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid, token_hash: "1".repeat(16) };
  const plans = {
    published: decideWith({ git: git({ existing: existing(), records: [baseline()] }) }),
    // Since contract 3.0.0 only a change of hands holds (DEC-19): a transfer.
    // Until then this golden was a first listing held `R_FIRST_LISTING`.
    held: decideWith({ git: git({ existing: existing(), records: [transfer] }) }),
    "held-first-binding": decideWith({
      verified: verified({ binding: line, owner_file: { commit: "9".repeat(40), pull_request: false }, actor: { triggering_actor_id: P.oid } }),
      ask: ask({ verdict: "pass" }), git: git({ existing: existing(), records: [baseline()], listingState: { state: "grandfathered" } }),
    }),
    "held-binding-changed": decideWith({
      verified: verified({ binding: line, owner_file: { commit: "9".repeat(40), pull_request: true } }),
      ask: ask({ verdict: "pass" }), git: git({ existing: existing({ identity: ident }), records: [baseline()] }),
    }),
    // The service path makes no `delayed` since contract 3.0.0 (DEC-19), so
    // no fixture of `decideSubmission` can build this plan any more. The kind
    // stays: B.3 keeps the state (FLOW-76's canary lives in it), §4.4 keeps
    // its shape, and `tests/results/` is a shared vector the service vendors
    // (SCOPE-7's `shared_vector_paths`). So the plan is written out as the
    // one this module built for a widening before 3.0.0, and the golden's
    // bytes do not move: what is still asserted is the renderer.
    delayed: delayedPlan(),
    refused: decideWith({ facts: facts({ findings: [{ code: "E_LICENSE_NOT_ALLOWED", level: "error" }] }) }),
    "refused-flow67": decideWith({ lease: { trigger: "panel" }, git: git({ listingNamesRepo: false }) }),
    reported: decideWith({ git: git({ records: [mReject] }) }),
    // A wait that carries reasons, so the golden holds `location` on one: an
    // approved change of hands whose notice is pending (BOT-28). Until 3.0.0
    // it was an approved first listing, which no longer holds (DEC-19).
    wait: approvedRun({ notice: { kind: "approved", status: "pending" } }),
  };
  return plans;
}

/** The `delayed` plan `decideSubmission` built before contract 3.0.0, for the golden's renderer. */
function delayedPlan() {
  const publishAfter = "2026-09-27T12:00:00Z";
  const reasons = [
    reasonOf("P_DELAY_WIDENED", { message: "it asks for tts, which 0.1.0 did not" }),
    reasonOf("P_DELAY_WAITING", { message: `it publishes itself at ${publishAfter} — 24 h after ${P.now} — with nobody touching it` }),
  ];
  const derived = {
    plugin_id: P.id, version: P.version, tag: P.tag, commit: P.commit, artifact_digests: DIGESTS, fingerprint: FP,
    repository_id: P.rid, repository_owner_id: P.oid,
  };
  return {
    submission_id: P.sid, attempt: "att-1", kind: "state", state: "delayed", reasons, derived, publish_after: publishAfter,
    record: {
      submission_id: P.sid, actor: "bot", trigger: "poll", ...derived, repo: P.repo, decided_at: P.now, state: "delayed",
      reasons: reasons.map((r) => r.code), publish_after: publishAfter,
    },
    result_extra: {}, listing: null, queue_entry: null, identity_records: [], shadow: false, decided_at: P.now,
  };
}

/**
 * A registry tree whose commits are the same bytes on every machine: fixed
 * author, committer and dates, and no global or system git configuration, so
 * a commit id it makes can stand in a golden file. `records` land in its
 * second commit, under `writeDecisionRecord`'s layout.
 */
function fixedTree(records) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-fixed-"));
  const g = (...args) => execFileSync("git", ["-C", dir, ...args], {
    encoding: "utf8",
    env: {
      ...cleanEnv(), GIT_CEILING_DIRECTORIES: os.tmpdir(), GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1",
      GIT_AUTHOR_NAME: "registry fixture", GIT_AUTHOR_EMAIL: "fixture@example.invalid", GIT_AUTHOR_DATE: "2026-09-26T12:00:00Z",
      GIT_COMMITTER_NAME: "registry fixture", GIT_COMMITTER_EMAIL: "fixture@example.invalid", GIT_COMMITTER_DATE: "2026-09-26T12:00:00Z",
    },
  });
  g("init", "-q", "-b", "main");
  fs.mkdirSync(path.join(dir, "plugins"), { recursive: true });
  fs.writeFileSync(path.join(dir, "plugins", ".keep"), "");
  g("add", "-A");
  g("commit", "-q", "-m", "init");
  for (const r of records) {
    const rel = `log/decisions/2026/09/${r.decision_id}.json`;
    fs.mkdirSync(path.join(dir, path.dirname(rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), `${JSON.stringify({ schema: "astra.registry.decision/1", ...r }, null, 2)}\n`);
  }
  g("add", "-A");
  g("commit", "-q", "--allow-empty", "-m", "the records on main");
  return { dir, g, head: g("rev-parse", "HEAD").trim(), cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

/**
 * A `reported` body as the publish job composes it: over a tree that holds the
 * record it names, so `main_commit` is the commit that added that record
 * (BOT-23), never a value injected beside it.
 */
function composedBody(plan, records) {
  const t = fixedTree(records);
  const reportsDir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-golden-"));
  try {
    const { pending } = composePublication({ plans: [plan], root: t.dir, listingsDir: reportsDir, reportsDir, run: "1/1", now: P.now });
    return { body: pending[0].body, pending: pending[0], head: t.head };
  } finally {
    t.cleanup();
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
}

/**
 * `mReject` as the moderation run writes it on `main` (`terminalSubmissionRecord`,
 * BOT-30): the repository, its id and the tag beside the fingerprint, and no
 * plugin id, version, commit or digests. A `reported` result echoes exactly
 * these (BOT-23), whatever this run derived.
 */
const mRejectOnMain = () => ({ ...mReject, actor: "moderator", trigger: "moderation", repo: P.repo, repository_id: P.rid, tag: P.tag });

const goldenBody = (kind, plan) => kind === "reported"
  ? composedBody(plan, [mRejectOnMain()]).body
  : resultBody(plan, {
    decisionId: plan.kind === "state" ? "0".repeat(32) : null,
    mainCommit: plan.kind === "state" ? "7".repeat(40) : null,
  });

test("B-T3.5: one golden file per result kind, each the body this module builds for it", () => {
  const plans = goldenPlans();
  assert.deepEqual(Object.keys(plans).sort(), [...RESULT_KINDS].sort(), "a plan per kind, and a kind per plan");
  const files = fs.existsSync(GOLDEN_DIR) ? fs.readdirSync(GOLDEN_DIR).filter((n) => n.endsWith(".json")).sort() : [];
  assert.ok(files.length >= RESULT_KINDS.length, `${files.length} golden file(s) under tests/results/ and the floor is ${RESULT_KINDS.length}`);
  for (const kind of RESULT_KINDS) {
    const plan = plans[kind];
    const body = goldenBody(kind, plan);
    const file = path.join(GOLDEN_DIR, `${kind}.json`);
    assert.ok(fs.existsSync(file), `tests/results/${kind}.json is missing`);
    const golden = JSON.parse(fs.readFileSync(file, "utf8"));
    assert.deepEqual({ schema: "astra.plugins.bot-result/1", ...body }, golden, `tests/results/${kind}.json is not what this module builds for ${kind}`);
    // Each golden is a body the token file's schema admits, conditions included.
    assert.doesNotThrow(() => composeBody("astra.plugins.bot-result/1", body), kind);
    for (const r of golden.reasons) assert.ok("location" in r, `${kind}: a reason with no location carries \`"location": null\``);
    if (plan.kind === "state") {
      assert.deepEqual(recordAgreement(body, { ...plan.record, decision_id: "0".repeat(32) }), [], `${kind}: BOT-23`);
    }
  }
});

test("B-T3.5: the members that apply and no others — `publish_after`, `read_commit`, `objection_window`, the owner file, the actor", () => {
  const plans = goldenPlans();
  const b = (k) => goldenBody(k, plans[k]);
  assert.ok("publish_after" in b("delayed") && !("publish_after" in b("published")));
  assert.ok("read_commit" in b("refused-flow67") && !("decision_id" in b("refused-flow67")));
  assert.ok("objection_window" in b("held-binding-changed") && !("objection_window" in b("held-first-binding")));
  assert.ok("owner_file_commit" in b("held-first-binding") && "owner_file_pull_request" in b("held-binding-changed"));
  assert.ok("triggering_actor_id" in b("held-first-binding") && !("triggering_actor_id" in b("held-binding-changed")));
  assert.ok("wait" in b("wait") && !("state" in b("wait")));
  assert.throws(() => resultBody({ ...plans["held-binding-changed"], result_extra: { ...plans["held-binding-changed"].result_extra, bogus: 1 } }) && composeBody("astra.plugins.bot-result/1", { ...b("held"), bogus: 1 }));
});

// ── FLOW-11 against FLOW-13: the stage a result reports is its row's ───────
//
// The panel shows a reason's stage from the bot's result (FLOW-10; FLOW-11),
// and the same code's title, remedy and `fix` from FLOW-13's row. FLOW-13
// publishes one entry per code, with its stage, generated from the bot's code
// tables. So the two stages are one member, read in two places. Until
// 2026-09-24 `stageOf` answered `binding` for every `B_*` it did not find in
// `CODES`, which covered all five binding refusals, while their rows said
// `ownership` (ops couplings 161). The golden `refused-flow67.json`
// published the result's half to the service as a shared vector, and nothing
// compared the two halves.
import { reasonOf, stageOf } from "../lib/service-decide.mjs";

test("FLOW-11: every code the bot reports carries in its result the stage its FLOW-13 row publishes (ops couplings 161)", () => {
  const table = JSON.parse(fs.readFileSync(path.join(REPO, "tools", "codes-table.json"), "utf8")).flow13_table;
  const reported = table.filter((r) => !r.panel_only);
  assert.ok(reported.length >= 140,
    `${reported.length} FLOW-13 rows the bot may report; there were 145 on 2026-09-24, so fewer is a broken read`);
  const parted = reported
    .filter((r) => stageOf(r.code) !== r.stage)
    .map((r) => `${r.code}: row ${r.stage}, result ${stageOf(r.code)}`);
  assert.deepEqual(parted, [],
    "a result's reason and FLOW-13's row name two stages for one code, and the panel shows the one beside the other");
  // The five binding refusals by name, and through `reasonOf`, the function a
  // result is built with, so a filter that skipped them cannot pass.
  for (const code of ["B_UNBOUND", "B_BINDING_MALFORMED", "B_BINDING_UNUSABLE", "B_OWNER_CHANGED", "B_REPOSITORY_RECYCLED"]) {
    const row = table.find((r) => r.code === code);
    assert.ok(row && !row.panel_only, `${code} has no FLOW-13 row the bot reports`);
    assert.equal(reasonOf(code).stage, row.stage, `${code}: the result's stage is not the row's`);
  }
});

test("B-T3.5: a 600-character cause is cut to 512, and a result differing from its record fails before posting", () => {
  const plan = { ...goldenPlans().wait };
  plan.wait = { ...plan.wait, cause: "x".repeat(600) };
  assert.equal(resultBody(plan).wait.cause.length, 512);
  const pub = goldenPlans().published;
  const body = goldenBody("published", pub);
  assert.notDeepEqual(recordAgreement({ ...body, version: "9.9.9" }, { ...pub.record, decision_id: "0".repeat(32) }), []);
});

test("B-T3.5: retries send identical bytes, and nothing reads a clock at send time", async () => {
  const body = goldenBody("published", goldenPlans().published);
  assert.equal(resultBytes(body).bytes, resultBytes(structuredClone(body)).bytes);
  const s = await stub((call, n) => (n === 1 ? refusal("unavailable", "busy") : ok({ schema: "astra.plugins.bot-ack/1", shadow: false, outcome: "accepted" })));
  try {
    const out = await reportJob({ client: client(s), results: [{ submission_id: P.sid, kind: "published", shadow: false, unposted: null, body }] });
    assert.equal(out.posted.length, 1);
    assert.equal(s.calls.length, 2);
    assert.equal(s.calls[0].raw, s.calls[1].raw, "the retry re-sent the first attempt's bytes");
  } finally {
    await s.close();
  }
});

test("BOT-92 at the report job: a shadow result — a wait included — is posted not at all, and its hash is summarised", async () => {
  const s = await stub(() => ok({ schema: "astra.plugins.bot-ack/1", shadow: false, outcome: "accepted" }));
  try {
    const lines = [];
    const wait = goldenBody("wait", goldenPlans().wait);
    const held = goldenBody("held", goldenPlans().held);
    const out = await reportJob({
      client: client(s),
      results: [
        { submission_id: P.sid, kind: "wait", shadow: true, unposted: null, body: wait },
        { submission_id: P.sid2, kind: "held", shadow: true, unposted: null, body: held },
        { submission_id: P.sid, kind: "published", shadow: false, unposted: "dry_run", body: held },
      ],
      summary: (l) => lines.push(l),
    });
    assert.equal(s.calls.length, 0, "nothing reached the service");
    assert.equal(out.held.length, 3);
    assert.ok(lines.every((l) => /sha256:[0-9a-f]{64}/.test(l)), "each one's kind and body hash reach the summary");
  } finally {
    await s.close();
  }
});

// ── the token jobs against the stub ─────────────────────────────────────────

test("claim: at most three leases, each held to §4.3's grammar; the answer's shadow is handed on", async () => {
  const good = lease();
  const bad = { ...lease({ submission_id: P.sid2 }), repo: "not a repo" };
  const s = await stub(() => ok({ schema: "astra.plugins.bot-leases/1", shadow: true, leases: [good, bad] }));
  try {
    const errors = [];
    const out = await claimJob({ client: client(s), log: { log: () => {}, error: (l) => errors.push(l) } });
    assert.deepEqual(out.submissions, [P.sid]);
    assert.equal(out.shadow, true);
    assert.equal(out.refused.length, 1);
    assert.ok(errors.every((l) => !l.includes("not a repo")), "a bad lease's values are not printed");
    assert.ok(leaseProblems({ ...good, claimed_from: "published" }).length > 0);
  } finally {
    await s.close();
  }
  const four = await stub(() => ok({ schema: "astra.plugins.bot-leases/1", shadow: false, leases: [1, 2, 3, 4].map(() => lease()) }));
  try {
    await assert.rejects(claimJob({ client: client(four), log: { log: () => {}, error: () => {} } }), /BOT-59/);
  } finally {
    await four.close();
  }
});

test("claim: `answered` says what the service SAID — shadow, live, or none when there was no answer (registry fix No. 2)", async () => {
  // poll-run.mjs counts `shadow` runs in a row and pages the owner at three;
  // `none` must not count, because "no answer" pages through its own wait code
  // and is nothing the owner's acknowledgement could end.
  const cases = [
    [() => ok({ schema: "astra.plugins.bot-leases/1", shadow: true, leases: [lease()] }), "shadow"],
    [() => ok({ schema: "astra.plugins.bot-leases/1", shadow: false, leases: [lease()] }), "live"],
    [() => ok({ schema: "astra.plugins.bot-leases/1", shadow: false, leases: [] }), "live"],
    [() => refusal("unavailable"), "none"],
  ];
  for (const [answer, want] of cases) {
    const s = await stub(answer);
    try {
      const out = await claimJob({ client: client(s), log: { log: () => {}, error: () => {} } });
      assert.equal(out.answered, want);
    } finally {
      await s.close();
    }
  }
});

test("claim: an answer with no `shadow` is read as shadow and alerts (BOT-92; B-T3.6's canary)", async () => {
  const s = await stub(() => ok({ schema: "astra.plugins.bot-leases/1", leases: [lease()] }));
  try {
    const c = client(s);
    const out = await claimJob({ client: c, log: { log: () => {}, error: () => {} } });
    assert.equal(out.shadow, true, "a missing marker is never read as a real answer");
    assert.ok(out.alerts.length >= 1, "and it alerts");
    // What BOT-92 then makes of it: the lease's plan is emptied, whatever DRY_RUN says.
    const plan = decideWith({ shadow: out.shadow, git: git({ existing: existing(), records: [baseline()] }) });
    assert.equal(plan.kind, "none");
  } finally {
    await s.close();
  }
});

test("claim: W_SERVICE_UNREACHABLE is logged as ambiguous with a TRUST-31 hold, never guessed at", async () => {
  // A minimal fake client, not the HTTP stub: this is about the wording
  // claimJob logs for an answer it already has, not about the wire.
  const fakeClient = (answer) => ({ alerts: [], calls: [], async call(op) { return op === "claim" ? answer : { ok: true, body: {} }; } });
  const lines = [];
  const log = { log: (l) => lines.push(l), error: () => {} };

  await claimJob({ client: fakeClient({ ok: false, wait: W_SERVICE_UNREACHABLE }), log });
  assert.ok(lines.some((l) => l === "claim: no leases this run (unreachable or held for a TRUST-31 acknowledgement)"),
    `W_SERVICE_UNREACHABLE did not get the ambiguous wording: ${JSON.stringify(lines)}`);

  // A different wait or a refusal keeps its own word: the softened wording is
  // specific to W_SERVICE_UNREACHABLE, the one code TRUST-31's "not yet
  // judged" 503 and a plain outage are both folded into (service.mjs).
  lines.length = 0;
  await claimJob({ client: fakeClient({ ok: false, wait: "W_ELIGIBILITY_UNREADABLE" }), log });
  assert.ok(lines.some((l) => l === "claim: no leases this run (W_ELIGIBILITY_UNREADABLE)"),
    `a non-unreachable wait was rewritten too: ${JSON.stringify(lines)}`);
});

test("ask: ID-9 in four words, and no token state or eligibility value leaves the job (BOT-89)", async () => {
  const cases = [
    [{ token_state: "bound", minted_for_repository: true, eligibility: "eligible" }, "pass"],
    [{ token_state: "seen", minted_for_repository: true, eligibility: "eligible" }, "pass"],
    [{ token_state: "revoked", minted_for_repository: true, eligibility: "eligible" }, "B_BINDING_UNUSABLE"],
    [{ token_state: "bound", minted_for_repository: false, eligibility: "eligible" }, "B_BINDING_UNUSABLE"],
    [{ token_state: "bound", minted_for_repository: true, eligibility: "ineligible" }, "B_BINDING_UNUSABLE"],
    [{ token_state: "unknown", minted_for_repository: false, eligibility: "unreadable" }, "W_ELIGIBILITY_UNREADABLE"],
  ];
  for (const [b, word] of cases) {
    assert.equal(verdictOutcome({ ok: true, shadow: false, unreadable: false, body: b }), word, JSON.stringify(b));
  }
  assert.equal(verdictOutcome({ ok: true, shadow: true, body: {} }), "shadow");

  const v = verified({ binding: { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null } });
  const v2 = verified({ submission_id: P.sid2, fingerprint: "3".repeat(16) });
  const s = await stub((call) => {
    if (call.url.endsWith("/verdicts")) return ok({ schema: "astra.plugins.bot-verdict/1", shadow: false, token_state: "superseded", minted_for_repository: true, eligibility: "ineligible" });
    if (call.url.endsWith("/gates")) {
      return ok({ schema: "astra.plugins.bot-gates/1", shadow: false, items: [
        { submission_id: P.sid, fingerprint: FP, stop_status: "no_stop", decisions: [approval()] },
        { submission_id: P.sid2, fingerprint: "3".repeat(16), stop_status: "unavailable", decisions: [] },
      ] });
    }
    return ok({ schema: "astra.plugins.bot-notice-status/1", shadow: false, status: "sent", accepted_at: "2026-09-26T00:00:00Z" });
  });
  try {
    const out = await askJob({
      client: client(s), submissions: [P.sid, P.sid2],
      leases: { [P.sid]: lease({ claimed_from: "approved" }), [P.sid2]: lease({ submission_id: P.sid2 }) },
      verified: { [P.sid]: v, [P.sid2]: v2 },
      // The identity record names another token, so the line is ID-41 row 6
      // and this approved hold still reads a notice (BOT-28 since 5.8.0).
      identityHash: () => "1".repeat(16),
    });
    assert.equal(out.outcome[P.sid].verdict, "B_BINDING_UNUSABLE");
    assert.equal(out.outcome[P.sid2].verdict, null, "FLOW-74: no line, no verdict asked");
    assert.equal(out.outcome[P.sid2].gates.stop_status, "unavailable", "the unavailable item waits alone");
    assert.equal(out.outcome[P.sid].gates.stop_status, "no_stop");
    assert.equal(out.outcome[P.sid].notice.status, "sent");
    const text = JSON.stringify(out.outcome);
    for (const forbidden of ["token_state", "eligibility", "minted_for_repository", "superseded", "ineligible"]) {
      assert.ok(!text.includes(forbidden), `the ask output carries ${forbidden}`);
    }
    assert.deepEqual(leaksIn(text), [], "and the leak scan finds nothing in it");
  } finally {
    await s.close();
  }
});

// ── B-T3.4: the one commit, composed ────────────────────────────────────────

function registryTree() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-publish-"));
  const g = (...args) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", env: { ...cleanEnv(), GIT_CEILING_DIRECTORIES: os.tmpdir() } });
  g("init", "-q", "-b", "main");
  g("config", "user.email", "t@example.invalid");
  g("config", "user.name", "t");
  fs.mkdirSync(path.join(dir, "plugins"), { recursive: true });
  fs.writeFileSync(path.join(dir, "plugins", ".keep"), "");
  g("add", "-A");
  g("commit", "-q", "-m", "init");
  return { dir, g, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test("B-T3.4: a publication composes its record, listing and queue removal; a shadow plan composes nothing", () => {
  const t = registryTree();
  const reports = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-reports-"));
  try {
    const pub = goldenPlans().published;
    const shadowed = decideWith({ shadow: true, git: git({ existing: existing(), records: [baseline()] }) });
    const { pending } = composePublication({ plans: [pub, shadowed], root: t.dir, listingsDir: reports, reportsDir: reports, run: "123/1" });
    assert.equal(pending.length, 1, "the shadow plan composed nothing and has no result");
    const files = fs.readdirSync(path.join(reports, "report-0"), { recursive: true }).map(String).sort();
    assert.ok(files.some((f) => /^log\/decisions\/2026\/09\/[0-9a-f]{32}\.json$/.test(f)), files.join(" "));
    assert.ok(files.includes(`plugins/${P.id}/versions/${P.version}.json`));
    assert.equal(fs.readdirSync(reports).length, 1, "one report directory, for the one real plan");
    const rel = files.find((f) => /^log\/decisions\/.*\.json$/.test(f));
    const record = JSON.parse(fs.readFileSync(path.join(reports, "report-0", rel), "utf8"));
    assert.equal(record.run, "123/1");
    assert.equal(record.state, "published");
    assert.equal(pending[0].body.decision_id, record.decision_id);
    assert.equal(pending[0].needs_commit, true);
    assert.equal(commitTrailers({ pending, run: "123/1" }), `Run: 123/1\nSubmission: ${P.sid}\nDecision: ${record.decision_id}`);
  } finally {
    t.cleanup();
    fs.rmSync(reports, { recursive: true, force: true });
  }
});

test("BOT-36: a record already on main is not written again, and the result names the commit that holds it", () => {
  const t = registryTree();
  const reports = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-reports-"));
  try {
    const held = goldenPlans().held;
    const first = composePublication({ plans: [held], root: t.dir, listingsDir: reports, reportsDir: reports, run: "1/1" });
    const rel = first.pending[0].record_path;
    fs.mkdirSync(path.join(t.dir, path.dirname(rel)), { recursive: true });
    fs.copyFileSync(path.join(reports, "report-0", rel), path.join(t.dir, rel));
    t.g("add", "-A");
    t.g("commit", "-q", "-m", "the hold");
    const head = t.g("rev-parse", "HEAD").trim();
    fs.rmSync(reports, { recursive: true, force: true });
    fs.mkdirSync(reports);
    const again = composePublication({ plans: [held], root: t.dir, listingsDir: reports, reportsDir: reports, run: "2/1" });
    assert.equal(again.pending[0].needs_commit, false);
    assert.equal(again.pending[0].body.main_commit, head, "the result names the commit that added the record");
    assert.equal(fs.readdirSync(path.join(reports, "report-0"), { recursive: true }).length, 0, "nothing was written a second time");
  } finally {
    t.cleanup();
    fs.rmSync(reports, { recursive: true, force: true });
  }
});

// ── BOT-34/BOT-35: the historical re-hold records, read and never written ──
//
// From contract 3.10.0 to 5.7.0 BOT-26 (4) sent a submission whose approval
// had aged back into `held`, and BOT-34 gave that re-entry a record of its
// own, keyed after the approval it overrode (`submission:<id>:<fp>:held:
// after:<decided_at>`, BOT-35). Before 3.10.0 the re-hold derived the first
// hold's id, BOT-36 dropped it as already on `main`, and the result named the
// first hold; #409's test passed only because its fixture tree held no
// earlier record. Contract 5.8.0 removed the age limit (OD-28): no hold
// returns for an approval's age, and the bot derives no `held:after:` id. The
// records already on `main` keep the ids they were written with, so the
// tests that wrote aged re-holds are now fixtures that READ one: every tree
// below already holds the first hold and a historical re-hold, committed,
// before the run under test.
//
// Watched red (each by hand, restored after):
//   * the age check restored in `honourApproval`: the approved run re-holds
//     instead of publishing, and writes a third `held` record — red at the
//     approved run;
//   * service-publish deriving the key with an `after` again: red where the
//     re-run of the hold must name A;
//   * the hold `honourApproval` counts from read as the newest `held` record
//     of the fingerprint (the historical re-hold): the second test's floor
//     restarts — red there.

import { honourApproval, okAnswers, okRecordProblems, operatorWindow, readGitState } from "../lib/service-decide.mjs";
import { decisionId, keyDomain as keyDomainOf, submissionKey } from "../lib/decisions.mjs";

/** A registry tree whose `main` already holds MIG-20's baseline for the listing, which TRUST-23 holds against. */
function treeWithBaseline() {
  const t = registryTree();
  const rec = { schema: "astra.registry.decision/1", ...transfer };
  const rel = `log/decisions/2026/09/${rec.decision_id}.json`;
  fs.mkdirSync(path.join(t.dir, path.dirname(rel)), { recursive: true });
  fs.writeFileSync(path.join(t.dir, rel), `${JSON.stringify(rec, null, 2)}\n`);
  t.g("add", "-A");
  t.g("commit", "-q", "-m", "the baseline");
  return t;
}

/**
 * One run's publish leg against the tree, as `plugins-ingest.yml` runs it:
 * compose into a fresh report directory, apply it to `main` as one commit
 * with `bot/publish-apply.mjs` when there is anything to commit, and finish the
 * result with the commit that landed.
 */
function publishOnto(t, plan, run) {
  const reportsDir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-reports-"));
  try {
    const { pending } = composePublication({ plans: [plan], root: t.dir, listingsDir: reportsDir, reportsDir, run });
    const report = path.join(reportsDir, "report-0");
    const files = fs.readdirSync(report, { recursive: true }).map(String).filter((f) => fs.statSync(path.join(report, f)).isFile());
    const before = t.g("rev-parse", "HEAD").trim();
    const applied = publishApply({
      root: t.dir, reports: reportsDir, watchState: path.join(reportsDir, "none"), base: before,
      skipChecks: true, push: false, servicePath: true, message: "registry: publish (plugins ingest)",
      trailer: commitTrailers({ pending, run }), log: () => {},
    });
    const head = t.g("rev-parse", "HEAD").trim();
    const [result] = finalizeResults({
      pending, applied: { outcome: applied.outcome, refused: (applied.refusals ?? []).map((r) => r.report), pushed: applied.outcome === "committed" }, mainCommit: head,
    });
    return { result, body: result.body, files, applied, committed: head !== before ? head : null };
  } finally {
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
}

/** A record as `main` holds it at a commit, read through git rather than the working tree. */
const recordAt = (t, commit, rel) => JSON.parse(t.g("show", `${commit}:${rel}`));

test("BOT-35: a historical `held:after:` re-hold on main is read, the approval that follows it publishes, and no run writes another", async () => {
  const { loadSchemas, REPO_ROOT } = await import("../../tools/lib/sources.mjs");
  const { validate } = await import("../../tools/lib/jsonschema.mjs");
  const decisionSchema = loadSchemas(REPO_ROOT).decision;
  assert.ok(decisionSchema, "schema/decision-v1.json is not loaded, so the record checks below would check nothing");
  const t = treeWithBaseline();
  try {
    const T0 = "2026-09-02T12:00:00Z"; // the first hold
    const T1 = "2026-09-03T12:00:00Z"; // an approval, which aged under 5.7.0
    const T2 = "2026-09-11T12:00:00Z"; // the re-hold 5.7.0 wrote for it
    const T3 = "2026-09-12T12:00:00Z"; // a second approval, older than 7 days by T4
    const T4 = "2026-09-26T12:00:00Z"; // the run under test
    const onTree = (over = {}) => git({ existing: existing(), records: readGitState(t.dir).records, ...over });

    // The fixture: A, the first hold, written by today's code; and B, the
    // re-hold a 5.7.0 run wrote, keyed after T1, committed as it was.
    const firstPlan = decideWith({ git: onTree(), now: T0 });
    assert.equal(firstPlan.state, "held", `${firstPlan.kind} ${JSON.stringify(firstPlan.wait ?? firstPlan.why ?? codes(firstPlan))}`);
    const A = publishOnto(t, firstPlan, "1/1");
    assert.ok(A.committed, `the first hold committed nothing: ${JSON.stringify(A.applied.refusals ?? A.applied.outcome)}`);
    assert.equal(A.body.decision_id, decisionId(`submission:${P.sid}:${FP}:held`), "a first hold keeps today's key");
    const aPath = `log/decisions/2026/09/${A.body.decision_id}.json`;
    const aRecord = recordAt(t, A.committed, aPath);
    const bId = decisionId(submissionKey({ submission_id: P.sid, fingerprint: FP, state: "held", after: T1 }));
    assert.equal(keyDomainOf(submissionKey({ submission_id: P.sid, fingerprint: FP, state: "held", after: T1 })), "submission",
      "the historical shape is the first domain's second shape (BOT-35: exactly five domains)");
    const bRecord = { ...aRecord, decision_id: bId, decided_at: T2, reasons: ["R_IDENTITY_CHANGED", "P_APPROVAL_STALE"], run: "2/1" };
    assert.deepEqual(validate(decisionSchema, bRecord), [], "the historical re-hold is a DEC-7 record like any other");
    const bPath = `log/decisions/2026/09/${bId}.json`;
    fs.writeFileSync(path.join(t.dir, bPath), `${JSON.stringify(bRecord, null, 2)}\n`);
    t.g("add", "-A");
    t.g("commit", "-q", "-m", "a 5.7.0 run's re-hold (BOT-26 (4), BOT-34)");
    const bBytes = t.g("show", `HEAD:${bPath}`);
    const aBytes = t.g("show", `HEAD:${aPath}`);
    const heldOnMain = () => readGitState(t.dir).records.filter((r) => r.state === "held" && r.submission_id === P.sid);
    assert.equal(heldOnMain().length, 2, "the fixture holds the first hold and one historical re-hold");

    // 1. The hold decided again over that tree names A — the first key — and
    //    writes nothing: no run derives a `held:after:` id any more.
    const again = publishOnto(t, decideWith({ git: onTree(), now: T4 }), "3/1");
    assert.equal(again.body.decision_id, A.body.decision_id, "a hold re-decided over a tree holding a re-hold named another record");
    assert.equal(again.committed, null, "a re-run of the hold committed something");
    assert.deepEqual(again.files, [], "nothing was written");

    // 2. A second approval, older than the withdrawn 7 days, clears the hold:
    //    it publishes, writes no third `held` record, and leaves A and B as
    //    they were.
    const alert = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: T3, delivered_at: "2026-09-25T00:00:00Z", run: "4/1" };
    const approvedPlan = decideWith({
      lease: { claimed_from: "approved" },
      ask: ask({ gates: { stop_status: "no_stop", decisions: [approval({ decided_at: T1 }), approval({ decided_at: T3, moderator: "mod-9" })] }, notice: { kind: "approved", status: "sent", accepted_at: T0 } }),
      git: onTree({ alerts: new Map([[FP, alert]]) }),
      now: T4,
    });
    assert.equal(approvedPlan.state, "published", `${approvedPlan.kind} ${JSON.stringify(approvedPlan.wait ?? codes(approvedPlan))}`);
    assert.equal(approvedPlan.record.moderator, "mod-9", "the newest approval cleared the hold");
    assert.ok(!("reentry" in approvedPlan), "a plan names a re-entry into `held`");
    const P1 = publishOnto(t, approvedPlan, "5/1");
    assert.ok(P1.committed, `the publication committed nothing: ${JSON.stringify(P1.applied.refusals ?? P1.applied.outcome)}`);
    assert.equal(heldOnMain().length, 2, "a run wrote another `held` record for the submission");
    assert.ok(!P1.files.some((f) => f.startsWith("log/decisions/") && recordAt(t, P1.committed, f).state === "held"),
      "the publication wrote a `held` record");
    assert.equal(t.g("show", `HEAD:${aPath}`), aBytes, "A is untouched");
    assert.equal(t.g("show", `HEAD:${bPath}`), bBytes, "B is untouched");
  } finally {
    t.cleanup();
  }
});

test("BOT-34: with a re-hold on main, TRUST-27's wait and MIG-31's floor still count from the submission's first hold", () => {
  // Until re-holds wrote records, the only `held` record of a fingerprint was
  // the first hold, and TRUST-27's wait and MIG-31's 14-day floor counted from
  // it (`honourApproval`'s `heldRecord`). A re-hold written beside it from
  // 3.10.0 to 5.7.0, and still on `main`, must not restart either: each is the
  // owner's time to see a first binding somebody else started, counted from
  // when the hold became public, and both have passed here. B below is such a
  // historical record, read and never written (BOT-35).
  const line = { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null };
  const firstAt = hoursBefore(P.now, (ACTOR_MISMATCH_FLOOR_DAYS + WITHDRAWN_APPROVAL_MAX_DAYS + 4) * 24);
  const lapsedAt = hoursBefore(P.now, (ACTOR_MISMATCH_FLOOR_DAYS + WITHDRAWN_APPROVAL_MAX_DAYS + 3) * 24);
  const reheldAt = hoursBefore(P.now, 48);
  const givenAt = hoursBefore(P.now, 24);
  const A = { schema: "astra.registry.decision/1", ...HELD_FACTS, submission_id: P.sid, fingerprint: FP, state: "held", reasons: ["R_FIRST_BINDING"], decided_at: firstAt,
    decision_id: decisionId(submissionKey({ submission_id: P.sid, fingerprint: FP, state: "held" })) };
  const B = { ...A, reasons: ["R_FIRST_BINDING", "P_APPROVAL_STALE"], decided_at: reheldAt,
    decision_id: decisionId(submissionKey({ submission_id: P.sid, fingerprint: FP, state: "held", after: lapsedAt })) };
  const run = (records) => decideWith({
    lease: { claimed_from: "approved" },
    verified: verified({ binding: line, owner_file: { commit: "9".repeat(40), pull_request: false }, actor: { triggering_actor_id: "700000555", floor_days: ACTOR_MISMATCH_FLOOR_DAYS } }),
    ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [approval({ decided_at: givenAt })] }, notice: { kind: "approved", status: "sent", accepted_at: firstAt } }),
    git: git({ existing: existing(), listingState: { state: "grandfathered" }, records }),
  });
  const before = run([baseline(), A]);
  assert.notEqual(before.state, "held", `the fixture is wrong: with the first hold alone the approval is deferred (${JSON.stringify(codes(before))})`);
  const after = run([baseline(), A, B]);
  assert.notEqual(after.state, "held",
    `the re-hold restarted the wait counted from the hold's record: ${JSON.stringify(after.reasons?.find((r) => r.code === "P_APPROVAL_STALE")?.message ?? codes(after))}`);
  // Both runs honour the approval and name TRUST-14's alert, as a cleared
  // change of hands does (DEC-6); since 6.32.0 (no window) beside publishing.
  assert.equal(before.state, "published", `${before.kind} ${before.wait?.code ?? ""}`);
  assert.equal(before.alert?.event, "approval", "the fixture's approval was not honoured with the first hold alone");
  assert.equal(after.kind, before.kind);
  assert.deepEqual(after.wait?.code, before.wait?.code);
  assert.deepEqual(after.alert, before.alert);
});

// ── a deferred approval is a wait (MIG-31; TRUST-27) ────────────────────────
//
// An approval TRUST-27's wait or MIG-31's 14-day floor defers was planned as
// `state: held` under the first hold's key, naming the first hold's record.
// The approval came before the claim of the lease that run held, so under
// contract 3.9.0 BOT-17's act clause made that result a NEW transition
// `approved → held`: the approval was taken back, and since the bot never
// claims `held`, nothing ever looked at it again. That is the opposite of
// MIG-31's "deferred, not lost". Under 3.10.0's narrowing the same result is
// a suppressed repeat, which BOT-15's brake counts toward a park, so a 14-day
// floor would park the submission. A deferral is a wait: it writes no record
// and no commit, and its earliest retry is the time the approval takes effect.
//
// Watched red: with the deferral planned `held` again (main's plan), the
// first two tests are red on `kind`; with `P_APPROVAL_STALE` still pushed
// for a deferral, the reasons assertions are red; with TRUST-27's 7-day end
// answered while MIG-31's floor still runs past it, the first test is red on
// `earliest_retry_at`; with MIG-31's age counted from `decided_at` alone, the
// third test is red on `published`.

const bindingLine = { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null };
/** An approved first binding, held at `heldAt` and approved at `givenAt`; `mig31` puts it behind MIG-31's floor. */
const firstBindingRun = ({ heldAt, givenAt, mig31, now = P.now, alerts = new Map() }) => decideWith({
  lease: { claimed_from: "approved" },
  verified: verified({
    binding: bindingLine, owner_file: { commit: "9".repeat(40), pull_request: false },
    actor: mig31 ? { triggering_actor_id: "700000555", floor_days: ACTOR_MISMATCH_FLOOR_DAYS } : null,
  }),
  ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [approval({ decided_at: givenAt })] }, notice: { kind: "approved", status: "sent", accepted_at: heldAt } }),
  git: git({
    existing: existing(), listingState: mig31 ? { state: "grandfathered" } : null, alerts,
    records: [baseline(), heldRecord({ reasons: ["R_FIRST_BINDING"], decided_at: heldAt })],
  }),
  now,
});
const plusDays = (at, d) => hoursBefore(at, -d * 24);

test("MIG-31 (6.7.0): a non-owner's approved first binding is not deferred: no floor, no `W_APPROVAL_DEFERRED`", () => {
  const heldAt = hoursBefore(P.now, 3 * 24);
  const givenAt = hoursBefore(P.now, 2 * 24);
  const plan = firstBindingRun({ heldAt, givenAt, mig31: true });
  assert.notEqual(plan.wait?.code, "W_APPROVAL_DEFERRED", `a moderator's approval of a non-owner's first binding was deferred: ${JSON.stringify(plan.wait)}`);
  assert.ok(!(plan.reasons ?? []).some((r) => /^MIG-31\b/.test(r.message ?? "")), "a reason still cites MIG-31's floor");
  assert.ok(!(plan.reasons ?? []).some((r) => r.code === "P_APPROVAL_STALE"), JSON.stringify(plan.reasons?.map((r) => r.code)));
});

test("TRUST-27 at 0: an owner-built first binding's approval is never deferred, and since 6.7.0 neither is a non-owner's", () => {
  const heldAt = hoursBefore(P.now, 24);
  const givenAt = hoursBefore(P.now, 4);
  // Watched failing at FIRST_BINDING_WAIT_DAYS = 7, which deferred this run to
  // the seventh day after the hold.
  const owner = firstBindingRun({ heldAt, givenAt, mig31: false });
  assert.notEqual(owner.wait?.code, "W_APPROVAL_DEFERRED", `${owner.kind} ${owner.state ?? ""} ${owner.wait?.code ?? ""}`);
  assert.ok(!(owner.reasons ?? []).some((r) => r.code === "P_APPROVAL_STALE"), JSON.stringify(owner.reasons));
  // Since 6.7.0 MIG-31 defers nothing either.
  const other = firstBindingRun({ heldAt, givenAt, mig31: true });
  assert.notEqual(other.wait?.code, "W_APPROVAL_DEFERRED", `${other.kind} ${other.state ?? ""} ${other.wait?.code ?? ""}`);
});

test("MIG-31: after the floor ends the same approval publishes, however old it is by its own clock", () => {
  const heldAt = hoursBefore(P.now, 16 * 24);
  const givenAt = hoursBefore(P.now, 15 * 24); // fifteen days old by its own clock
  const floorEnd = plusDays(heldAt, ACTOR_MISMATCH_FLOOR_DAYS); // two days ago
  assert.ok(floorEnd < P.now && givenAt < hoursBefore(P.now, WITHDRAWN_APPROVAL_MAX_DAYS * 24), "the fixture is wrong");
  // TRUST-14's alert for this approval went out and its window has run.
  const alert = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: givenAt, delivered_at: hoursBefore(P.now, OPERATOR_WINDOW_HOURS + 1), run: "1/1" };
  const after = firstBindingRun({ heldAt, givenAt, mig31: true, alerts: new Map([[FP, alert]]) });
  assert.equal(after.state, "published", `${after.kind} ${after.wait?.code ?? ""} ${JSON.stringify(after.reasons?.find((r) => r.code === "P_APPROVAL_STALE")?.message ?? codes(after))}`);
  assert.equal(after.record.moderator, "mod-7", "the approval given fifteen days ago cleared the hold");
  assert.ok(!codes(after).includes("P_APPROVAL_STALE"));
  // Until contract 5.8.0 the same approval with no floor in front of it was
  // counted from `decided_at` and had aged, and the contrast was what the
  // floor bought. With no age limit both publish.
  const unfloored = firstBindingRun({ heldAt, givenAt, mig31: false, alerts: new Map([[FP, alert]]) });
  assert.equal(unfloored.state, "published", `${unfloored.kind} ${JSON.stringify(codes(unfloored))}`);
  assert.ok(!codes(unfloored).includes("P_APPROVAL_STALE"));
});

// ── the triggering actor's id reaches only its typed field (MIG-31) ────────
//
// `honourApproval` (bot/lib/service-decide.mjs ~599) builds a `why` that
// NAMES the account for its MIG-31 branch ("this first binding's build was
// started by account …"). That string only ever leaves paired with
// `earliest` (`deferred = Boolean(honoured.earliest)` is then true), so
// `decideSubmission`'s `push("P_APPROVAL_STALE", {message: honoured.why})`
// (~1253), gated on `!deferred`, never posts it — the one place the id-
// bearing string is built is also the one place it is withheld. This test
// does not take that for granted: it drives every MIG-31 shape through
// `decideSubmission` with its own account id and walks the WHOLE plan, and
// the body `resultBody` composes from it, for that id — so an edit that
// drops the `!deferred` guard, or that threads the id into `cause` the way
// TRUST-27's and MIG-31's `cause` deliberately do not, is a red test here
// rather than a person's GitHub id sitting in a public run log or a
// committed `log/decisions/*.json`.

const LEAK_ACTOR = "424242424242";

/** Every string reachable from `value`; `triggering_actor_id` is the one typed field allowed to carry the account id, so it is not walked into. */
function stringsOf(value, keyPath = "$") {
  const out = [];
  const walk = (v, p) => {
    if (v == null) return;
    if (typeof v === "string") { out.push([p, v]); return; }
    if (Array.isArray(v)) { v.forEach((x, i) => walk(x, `${p}[${i}]`)); return; }
    if (typeof v === "object") {
      for (const [k, x] of Object.entries(v)) {
        if (k === "triggering_actor_id") continue;
        walk(x, `${p}.${k}`);
      }
    }
  };
  walk(value, keyPath);
  return out;
}

/** `plan`, and the body `resultBody` composes from it, carry `id` in no string outside `triggering_actor_id`. */
function assertNoAccountLeak(plan, id, label) {
  for (const [p, s] of stringsOf(plan)) assert.ok(!s.includes(id), `${label}: plan${p} leaks the account id: ${JSON.stringify(s)}`);
  const body = resultBody(plan, {});
  for (const [p, s] of stringsOf(body)) assert.ok(!s.includes(id), `${label}: body${p} leaks the account id: ${JSON.stringify(s)}`);
}

/** A first-binding run behind (or past, or never behind) MIG-31's floor, with its own account id and floor days. */
const actorRun = ({ heldAt, givenAt, actorId, floorDays = ACTOR_MISMATCH_FLOOR_DAYS, now = P.now, alerts = new Map(), approvalOver = {} }) => decideWith({
  lease: { claimed_from: "approved" },
  verified: verified({
    binding: bindingLine, owner_file: { commit: "9".repeat(40), pull_request: false },
    actor: { triggering_actor_id: actorId, floor_days: floorDays },
  }),
  ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [approval({ decided_at: givenAt, ...approvalOver })] }, notice: { kind: "approved", status: "sent", accepted_at: heldAt } }),
  git: git({
    existing: existing(), listingState: { state: "grandfathered" }, alerts,
    records: [baseline(), heldRecord({ reasons: ["R_FIRST_BINDING"], decided_at: heldAt })],
  }),
  now,
});

test("MIG-31: the triggering actor's id reaches only the typed `triggering_actor_id` field, never a reason, a wait's cause or a record — non-owner, approval stale, actor unreadable, actor == owner", () => {
  const heldAt1 = hoursBefore(P.now, 3 * 24);
  const givenAt1 = hoursBefore(P.now, 2 * 24);
  const alert = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: givenAt1, delivered_at: hoursBefore(P.now, OPERATOR_WINDOW_HOURS + 1), run: "1/1" };
  const other = actorRun({ heldAt: heldAt1, givenAt: givenAt1, actorId: LEAK_ACTOR, floorDays: 0, alerts: new Map([[FP, alert]]) });
  assert.equal(other.state, "published", JSON.stringify(codes(other)));
  assertNoAccountLeak(other, LEAK_ACTOR, "non-owner, approved");
  assert.ok(!("triggering_actor_id" in resultBody(other, {})), "a published plan carries no hold extras at all");

  const stale = actorRun({ heldAt: heldAt1, givenAt: givenAt1, actorId: LEAK_ACTOR, floorDays: 0, approvalOver: { decided_at: "not a time" } });
  assert.ok(stale.reasons?.some((r) => r.code === "P_APPROVAL_STALE"), JSON.stringify(stale.reasons?.map((r) => r.code)));
  assertNoAccountLeak(stale, LEAK_ACTOR, "approval stale");

  const unreadable = actorRun({ heldAt: heldAt1, givenAt: givenAt1, actorId: null, floorDays: 0 });
  assert.notEqual(unreadable.wait?.code, "W_APPROVAL_DEFERRED", "an unread actor imposed a floor");
  assertNoAccountLeak(unreadable, LEAK_ACTOR, "actor unreadable");

  const owner = actorRun({ heldAt: heldAt1, givenAt: givenAt1, actorId: P.oid, floorDays: 0 });
  assert.notEqual(owner.wait?.code, "W_APPROVAL_DEFERRED", JSON.stringify(owner.wait));
  assertNoAccountLeak(owner, LEAK_ACTOR, "actor == owner");

  // `compareActor` never names the account in any outcome since 6.7.0.
  for (const permission of [{ status: "found", permission: "admin" }, { status: "unreadable" }, { status: "transient", reason: "HTTP 502" }]) {
    const cmp = compareActor({ identity: { repository_owner_id: P.oid }, actor: { status: "found", triggering_actor_id: LEAK_ACTOR }, permission, membership: { status: "not_found" } });
    assert.ok(!cmp.reason.includes(LEAK_ACTOR), `compareActor's reason names the account: ${cmp.reason}`);
  }
});

test("TRUST-14: the alert record lands with the delivery the channel reported, and not without one", () => {
  const t = registryTree();
  const reports = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-reports-"));
  try {
    const plan = approvedRun({ windowHours: WINDOW_H });
    const delivered = composePublication({ plans: [plan], root: t.dir, listingsDir: reports, reportsDir: reports, run: "5/1", deliveredAt: "2026-09-26T12:00:05Z" });
    const doc = JSON.parse(fs.readFileSync(path.join(reports, "report-0", "state", "alerts", `${FP}.json`), "utf8"));
    assert.deepEqual(alertProblems(doc), []);
    assert.equal(delivered.pending[0].body.wait.code, "W_OPERATOR_WINDOW");
    assert.equal(delivered.pending[0].body.wait.earliest_retry_at, "2026-09-26T18:00:05Z");
    fs.rmSync(reports, { recursive: true, force: true });
    fs.mkdirSync(reports);
    const none = composePublication({ plans: [plan], root: t.dir, listingsDir: reports, reportsDir: reports, run: "6/1" });
    assert.equal(none.pending[0].body.wait.code, "W_ALERT_UNDELIVERED");
    assert.ok(!fs.existsSync(path.join(reports, "report-0", "state")), "no delivery, no record");
    // 6.32.0 (no window): the publication carries the alert, and its record
    // lands beside the listing when the channel reported delivery; without
    // one the release still publishes and no alert record is written.
    const published = approvedRun();
    assert.equal(published.state, "published");
    fs.rmSync(reports, { recursive: true, force: true });
    fs.mkdirSync(reports);
    const landed = composePublication({ plans: [published], root: t.dir, listingsDir: reports, reportsDir: reports, run: "7/1", deliveredAt: "2026-09-26T12:00:05Z" });
    const rec = JSON.parse(fs.readFileSync(path.join(reports, "report-0", "state", "alerts", `${FP}.json`), "utf8"));
    assert.deepEqual(alertProblems(rec), []);
    assert.deepEqual([rec.digest, rec.held_decision_id, rec.delivered_at], [FULL, "1".repeat(32), "2026-09-26T12:00:05Z"], "the record the deny and revert buttons read");
    assert.equal(landed.pending[0].kind, "published");
    assert.ok(!("wait" in landed.pending[0].body), "a published result carries a wait");
    fs.rmSync(reports, { recursive: true, force: true });
    fs.mkdirSync(reports);
    const unsent = composePublication({ plans: [published], root: t.dir, listingsDir: reports, reportsDir: reports, run: "8/1" });
    assert.equal(unsent.pending[0].kind, "published", "an undelivered alert held the publication");
    assert.ok(!fs.existsSync(path.join(reports, "report-0", "state", "alerts")), "no delivery, no alert record");
  } finally {
    t.cleanup();
    fs.rmSync(reports, { recursive: true, force: true });
  }
});

test("TRUST-14: schema/alert-v1.json types exactly the record the composer writes, and tools/validate.mjs judges it (contract 2.4.0)", async () => {
  const { loadSchemas, REPO_ROOT } = await import("../../tools/lib/sources.mjs");
  const { validate } = await import("../../tools/lib/jsonschema.mjs");
  const { runValidation } = await import("../../tools/validate.mjs");
  const schema = loadSchemas(REPO_ROOT).alert;
  assert.ok(schema, "schema/alert-v1.json is not loaded by loadSchemas");
  assert.deepEqual([...schema.required].sort(), [...ALERT_REQUIRED].sort(), "the schema's required members are ALERT_REQUIRED");
  assert.deepEqual(Object.keys(schema.properties).sort(), [...ALERT_MEMBERS].sort(), "and its properties are exactly them");
  const good = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: "2026-09-26T11:00:00Z", delivered_at: "2026-09-26T12:00:05Z", run: "5/1" };
  const cases = [
    ["an approval", good],
    // Contract 3.0.0 (DEC-19): nothing on the service path is delayed, so the
    // second event went, and a record naming it is refused by both.
    ["an elapsed delay, the event 3.0.0 removed", { ...good, event: "delay_elapsed", approval_decided_at: null }],
    ["a run with no attempt", { ...good, run: "5" }],
    ["an unnamed member", { ...good, chat_id: "1234567" }],
    ["no delivered_at", (({ delivered_at, ...rest }) => rest)(good)],
    ["an event TRUST-14 does not raise", { ...good, event: "stop" }],
    ["an approval with no decided_at", { ...good, approval_decided_at: null }],
    ["an elapsed delay carrying a decided_at", { ...good, event: "delay_elapsed" }],
    ["a fingerprint in capitals", { ...good, fingerprint: FP.toUpperCase() }],
    ["a delivered_at with a fraction", { ...good, delivered_at: "2026-09-26T12:00:05.5Z" }],
    ["a run that is not a run id", { ...good, run: "five" }],
    ["another schema", { ...good, schema: "astra.registry.alert/2" }],
    // 6.7.0: the whole digest and the held record, written on every new record.
    ["a 6.7.0 record", { ...good, digest: FULL, held_decision_id: "1".repeat(32) }],
    ["a digest cut to the label", { ...good, digest: FP, held_decision_id: "1".repeat(32) }],
  ];
  for (const [what, doc] of cases) {
    const bySchema = validate(schema, doc).length === 0;
    const byComposer = alertProblems(doc).length === 0;
    assert.equal(bySchema, byComposer, `${what}: the schema says ${bySchema ? "valid" : "invalid"} and alertProblems says ${byComposer ? "valid" : "invalid"}`);
  }
  assert.equal(cases.filter(([, d]) => alertProblems(d).length === 0).length, 3, "the table holds three valid records and eleven refusals");
  // The validator on a tree: the good record passes, an unnamed member and a
  // day that does not exist are refused, each by name.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-alert-schema-"));
  try {
    fs.mkdirSync(path.join(dir, "state", "alerts"), { recursive: true });
    const put = (fp, doc) => fs.writeFileSync(path.join(dir, "state", "alerts", `${fp}.json`), JSON.stringify(doc));
    put(FP, good);
    put("1".repeat(16), { ...good, fingerprint: "1".repeat(16), chat_id: "1234567" });
    put("2".repeat(16), { ...good, fingerprint: "2".repeat(16), delivered_at: "2026-02-31T00:00:00Z" });
    const { report } = await runValidation({ root: dir, allowStaging: true, allowDirect: false, online: false, artifactsDir: null, index: false });
    const on = (fp) => report.errors.filter((e) => e.where === `state/alerts/${fp}.json`);
    assert.equal(on(FP).length, 0, `a good alert record was refused: ${JSON.stringify(on(FP))}`);
    assert.ok(on("1".repeat(16)).some((e) => /chat_id|additional/i.test(e.message)), `an unnamed member passed: ${JSON.stringify(on("1".repeat(16)))}`);
    assert.ok(on("2".repeat(16)).length > 0, "a delivered_at on 31 February passed");
    assert.ok(!report.items.some((i) => i.where === "state/alerts" && i.level === "note"), "the not-schema-checked note is gone with the gap");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("BOT-6: under DRY_RUN, and for a refused report, a result naming this run's commit is held back", () => {
  const pending = [
    { submission_id: P.sid, kind: "published", report: "report-0", needs_commit: true, body: { submission_id: P.sid } },
    { submission_id: P.sid2, kind: "wait", report: "report-1", needs_commit: false, body: { submission_id: P.sid2 } },
  ];
  const dry = finalizeResults({ pending, applied: { outcome: "dry-run", refused: [], pushed: false, dry_run: true }, mainCommit: null });
  assert.equal(dry[0].unposted, "dry_run");
  assert.equal(dry[1].unposted, null, "a wait names no commit and is posted under DRY_RUN");
  const pushed = finalizeResults({ pending, applied: { outcome: "committed", refused: [], pushed: true }, mainCommit: "8".repeat(40) });
  assert.equal(pushed[0].body.main_commit, "8".repeat(40));
  const refused = finalizeResults({ pending, applied: { outcome: "committed", refused: ["report-0"], pushed: true }, mainCommit: "8".repeat(40) });
  assert.equal(refused[0].unposted, "refused");
});

// ── the alert job's composer, and the log scan ──────────────────────────────

test("TRUST-14's composer turns decide's names into the one verdict the channel sends", () => {
  const roots = { schema: "astra.registry.alert-verdict/1", check: "plugins-ingest", status: "green" };
  assert.deepEqual(mergeAlerts(roots, {}), roots, "nothing named, nothing changed");
  const merged = mergeAlerts(roots, { trust14: [{ fingerprint: FP, event: "approval" }], operator: [{ code: "BOT15_FACTS_DISAGREE" }] });
  assert.equal(merged.status, "red");
  assert.deepEqual(merged.codes, ["BOT15_FACTS_DISAGREE", TRUST14_CODES.approval].sort());
  assert.deepEqual(merged.hexes, [FP]);
  assert.throws(() => mergeAlerts(roots, { trust14: [{ fingerprint: FP, event: "whim" }] }));
  // Contract 3.0.0 (DEC-19): nothing on the service path is delayed, so the
  // drained-delay event is gone from both ends. A `decide` that named one is a
  // defect, refused here rather than paged; and `decide` names none. Watched:
  // `delay_elapsed` put back in TRUST14_CODES or ALERT_EVENTS.
  assert.throws(() => mergeAlerts(roots, { trust14: [{ fingerprint: FP, event: "delay_elapsed" }] }),
    /no code for/, "the channel still has a code for a drained delay");
  assert.deepEqual(Object.keys(TRUST14_CODES), ["approval"]);
  assert.deepEqual([...ALERT_EVENTS], ["approval"], "decide still names a drained delay as a TRUST-14 event");
});

test("BOT-89's scan fails on each planted value, and not on the four outcomes or the decoys", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-leaks-"));
  try {
    // The floor, written before anything else: ten values, one line each.
    assert.equal(VERDICT_VALUES.length, 10);
    // Three shapes: keyed, keyed-and-quoted, and a bare JSON array element.
    const planted = VERDICT_VALUES.map((v, i) => [`  token_state: ${v}`, `{"eligibility":"${v}"}`, `["${v}"]`][i % 3]);
    const decoys = [...ACTED_OUTCOMES.map((o) => `outcome=${o}`), "state/releases-seen.json updated", "direction: outbound", "code: W_ELIGIBILITY_UNREADABLE"];
    fs.writeFileSync(path.join(dir, "log.txt"), [...planted, ...decoys].join("\n"));
    const out = scanFiles([path.join(dir, "log.txt")]);
    assert.equal(out.leaks.length, VERDICT_VALUES.length, JSON.stringify(out.leaks));
    assert.ok(out.leaks.every((l) => l.line <= VERDICT_VALUES.length), "no decoy line was reported");
    fs.writeFileSync(path.join(dir, "clean.txt"), decoys.join("\n"));
    assert.deepEqual(scanFiles([path.join(dir, "clean.txt")]).leaks, []);
    assert.ok(scanFiles([]).problems.length > 0, "a scan of nothing is not green");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ── reg.61a's service-path half: the numbers and the sentence ───────────────

test("docs/POLICY.md §3.2 states the numbers bot/lib/service-decide.mjs enforces", () => {
  const doc = fs.readFileSync(path.join(REPO, "docs", "POLICY.md"), "utf8");
  const at = doc.indexOf("### 3.2 On the plugins-service path");
  assert.ok(at >= 0, "docs/POLICY.md has no §3.2 for the service path");
  const section = doc.slice(at, doc.indexOf("\n## ", at));
  // Contract 5.8.0: no approval maximum, and the section says an approval
  // does not expire (bot/tests/policy.test.mjs refuses the old sentence).
  assert.ok(section.includes("**An approval does not expire.**"), "the approval maximum's withdrawal");
  assert.ok(section.includes(`**${UPDATE_WINDOW_HOURS} hours** earlier`), "the update window");
  assert.ok(section.includes(`the operator window is **${OPERATOR_WINDOW_HOURS} hours**`), "the operator window");
  assert.ok(section.includes(`**${FIRST_BINDING_WAIT_DAYS} days** after the record`), "TRUST-27's wait");
  // MIG-31 since contract 6.7.0: a check, not a floor. The section must say
  // so and must not state the 14 days as a rule any more.
  assert.ok(section.includes("**Who built a first binding is checked, not waited out**"), "MIG-31's check");
  assert.ok(!section.includes(`**${ACTOR_MISMATCH_FLOOR_DAYS} days** after the record`), "the section still states MIG-31's withdrawn floor");
});

// A hash, not a byte count, so this reads the same whatever the checker's
// locale: the set of files this section depends on, to make an accidental
// deletion of one visible.
test("the service-path modules this section drives are all on the tree", () => {
  for (const f of ["service-decide.mjs", "service-jobs.mjs", "service-publish.mjs", "service-results.mjs", "trust14.mjs", "scan-verdict-leaks.mjs"]) {
    assert.ok(fs.existsSync(path.join(REPO, "bot", "lib", f)), f);
  }
  assert.ok(crypto.createHash("sha256").update("x").digest("hex").length === 64);
});

// ── the whole path, once, as a run would take it ────────────────────────────
//
// claim → verify → check → ask → decide → compose → publish-apply → finalize
// → report, over a real temporary registry tree, real fixture bundles, the
// real manifest probe, and the stub above standing in for the service. The
// one thing not real is `gh`, which answers from the fixture's certificate.

import { checkFacts, verifyFacts } from "../ingest.mjs";
import { decideJob } from "../lib/service-decide.mjs";
import { run as publishApply } from "../publish-apply.mjs";
import { loadRootKeys } from "../lib/attestation.mjs";
import { makeBundle, fakeGitHub, fakeGh, FIXTURE_REPOSITORY_ID, FIXTURE_OWNER_ID } from "../fixtures/ingest/make.mjs";

function e2eWorld() {
  const t = registryTree();
  const w = (rel, doc) => {
    fs.mkdirSync(path.join(t.dir, path.dirname(rel)), { recursive: true });
    fs.writeFileSync(path.join(t.dir, rel), typeof doc === "string" ? doc : `${JSON.stringify(doc, null, 2)}\n`);
  };
  w(`plugins/${P.id}/plugin.json`, {
    schema: "astra.registry.plugin/1", id: P.id, name: "Dice Roller", summary: "Rolls dice when you ask it to.",
    license: "MIT", source: { kind: "github", repo: P.repo }, added_at: "2026-01-01",
  });
  w(`plugins/${P.id}/versions/0.1.0.json`, {
    schema: "astra.registry.version/1", id: P.id, version: "0.1.0", published_at: "2026-01-01T00:00:00Z",
    release: { kind: "github_release", repo: P.repo, tag: "v0.1.0" }, capabilities: ["tools"], staging: true,
    staging_reason: "Test fixture: the release this points at is a fake, so there is no digest to pin.",
    artifacts: { "linux-x64": { url: `https://github.com/${P.repo}/releases/download/v0.1.0/${P.id}-0.1.0-linux-x64.astraplugin`, filename: `${P.id}-0.1.0-linux-x64.astraplugin` } },
  });
  // MIG-20's baseline for the id, and its marker, so BOT-34's commit rule is on.
  w(`log/decisions/2026/09/${"e".repeat(32)}.json`, {
    schema: "astra.registry.decision/1", decision_id: "e".repeat(32), decided_at: "2026-09-01T00:00:00Z", actor: "system",
    trigger: "migration", plugin_id: P.id, version: "0.1.0", repo: P.repo, repository_id: FIXTURE_REPOSITORY_ID,
    repository_owner_id: FIXTURE_OWNER_ID, tag: "v0.1.0", state: "published", fingerprint: "0123456789abcdef",
  });
  w("log/baseline.json", {
    schema: "astra.registry.baseline/1", written_at: "2026-09-01T00:00:00Z", source_commit: "1".repeat(40), version_count: 1, record_count: 1,
  });
  t.g("add", "-A");
  t.g("commit", "-q", "-m", "a listed plugin, its baseline and the marker");
  return t;
}

function testRootKeys() {
  const keys = ["root-a", "root-b"].map((n) =>
    JSON.parse(fs.readFileSync(path.join(REPO, "tools", "testkeys", `TEST-ONLY-DO-NOT-TRUST-${n}.pub.json`), "utf8")));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-roots-"));
  const file = path.join(dir, "root.json");
  fs.writeFileSync(file, JSON.stringify({
    schema: "astra.registry.root/1", status: "provisioned",
    roots: keys.map((k) => ({ key_id: k.key_id, public_key: k.public_key, role: k.role })),
  }));
  const loaded = loadRootKeys(file);
  fs.rmSync(dir, { recursive: true, force: true });
  return loaded;
}

async function e2eRun({ shadow = false } = {}) {
  const t = e2eWorld();
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-e2e-"));
  const cleanup = () => { t.cleanup(); fs.rmSync(work, { recursive: true, force: true }); };
  const name = `${P.id}-${P.version}-linux-x64.astraplugin`;
  const bytes = makeBundle({});
  const posted = [];
  const s = await stub((call) => {
    if (call.url.endsWith("/leases")) return ok({ schema: "astra.plugins.bot-leases/1", shadow, leases: [lease({ attempt: "att-9" })] });
    if (call.url.endsWith("/gates")) {
      return ok({ schema: "astra.plugins.bot-gates/1", shadow, items: [{ submission_id: P.sid, fingerprint: JSON.parse(call.raw).items[0].fingerprint, stop_status: "no_stop", decisions: [] }] });
    }
    if (call.url.endsWith("/results")) {
      posted.push(JSON.parse(call.raw));
      return ok({ schema: "astra.plugins.bot-ack/1", shadow, outcome: "accepted" });
    }
    return { status: 500, body: {} };
  });
  try {
    // claim
    const claimed = await claimJob({ client: client(s), log: { log: () => {}, error: () => {} } });
    // verify
    const github = fakeGitHub({ repo: P.repo, tag: P.tag, assets: [{ name, bytes }] });
    const assetsDir = path.join(work, "assets");
    const verifiedAll = {};
    for (const id of claimed.submissions) {
      verifiedAll[id] = await verifyFacts({
        lease: claimed.leases[id], root: t.dir, assetsDir,
        trustFile: path.join(REPO, "tools", "testkeys", "fixtures", "trust-active-signed.json"),
      }, {
        rootKeys: testRootKeys(),
        fetchRelease: github.fetchRelease.bind(github), headAsset: github.headAsset.bind(github), downloadAsset: github.downloadAsset.bind(github),
        ghRunner: (args) => fakeGh({ repo: P.repo, signerDigest: "0".repeat(40), tag: P.tag, subjectDigest: crypto.createHash("sha256").update(fs.readFileSync(args[2])).digest("hex") })(args),
        fetchRepositoryIds: async () => ({ status: "found", id: FIXTURE_REPOSITORY_ID, owner_id: FIXTURE_OWNER_ID, full_name: P.repo }),
        binding: { commitInRepository: async () => ({ status: "found", reason: "ok" }), fileAtCommit: async () => ({ status: "not_found", reason: "HTTP 404" }) },
      });
    }
    // check, laid out the way the two artifacts download
    const factsDir = path.join(work, "facts");
    const listingsDir = path.join(work, "listings");
    const pubListings = path.join(work, "pub-listings");
    for (const id of claimed.submissions) {
      const out = path.join(work, `check-${id}`);
      await checkFacts({ submissionId: id, assetsDir: path.join(assetsDir, id), verified: verifiedAll[id], out, root: t.dir });
      fs.mkdirSync(path.join(factsDir, `facts-${id}`), { recursive: true });
      fs.copyFileSync(path.join(out, "facts.json"), path.join(factsDir, `facts-${id}`, "facts.json"));
      fs.cpSync(path.join(out, "listing"), path.join(listingsDir, `listing-${id}`), { recursive: true });
      fs.cpSync(path.join(out, "listing"), pubListings, { recursive: true });
    }
    // ask
    const asked = await askJob({ client: client(s), submissions: claimed.submissions, leases: claimed.leases, verified: verifiedAll });
    // decide
    const decided = decideJob({
      root: t.dir, submissions: claimed.submissions, leases: claimed.leases, claimShadow: claimed.shadow,
      verified: verifiedAll, outcome: asked.outcome, factsDir, listingsDir, now: P.now, startedAt: P.now,
      readCommit: t.g("rev-parse", "HEAD").trim(),
    });
    // publish
    const reportsDir = path.join(work, "reports");
    fs.mkdirSync(reportsDir, { recursive: true });
    const { pending } = composePublication({ plans: decided.plans, root: t.dir, listingsDir: pubListings, reportsDir, run: "77/1" });
    const applied = publishApply({
      root: t.dir, reports: reportsDir, watchState: path.join(work, "none"), base: t.g("rev-parse", "HEAD").trim(),
      skipChecks: true, push: false, servicePath: true, message: "registry: publish (plugins ingest)", trailer: commitTrailers({ pending, run: "77/1" }), log: () => {},
    });
    const head = t.g("rev-parse", "HEAD").trim();
    const results = finalizeResults({
      pending, applied: { outcome: applied.outcome, refused: (applied.refusals ?? []).map((r) => r.report), pushed: applied.outcome === "committed" }, mainCommit: head,
    });
    // report
    await reportJob({ client: client(s), results: results.map((r) => ({ ...r, shadow: false })) });
    return { t, decided, pending, applied, head, results, posted, verifiedAll, cleanup };
  } catch (e) {
    cleanup();
    throw e;
  } finally {
    await s.close();
  }
}

test("end to end: one lease becomes one commit holding the listing and its record, and one result naming both", async () => {
  const r = await e2eRun();
  try {
    assert.equal(r.verifiedAll[P.sid].outcome, "ok", JSON.stringify(r.verifiedAll[P.sid].findings.filter((f) => f.level === "error")));
    const plan = r.decided.plans[0];
    assert.equal(plan.state, "published", `${plan.kind} ${plan.state ?? ""} ${JSON.stringify(plan.reasons?.map((x) => x.code) ?? plan.why)}`);
    assert.equal(r.applied.outcome, "committed", JSON.stringify(r.applied.refusals));
    const files = r.t.g("show", "--name-only", "--format=", "HEAD").trim().split("\n");
    assert.ok(files.includes(`plugins/${P.id}/versions/${P.version}.json`), files.join(" "));
    const rec = files.find((f) => /^log\/decisions\/2026\/09\/[0-9a-f]{32}\.json$/.test(f));
    assert.ok(rec, "the record is in the same commit (BOT-34, BOT-73)");
    const message = r.t.g("log", "-1", "--format=%B").trim();
    assert.match(message, new RegExp(`Submission: ${P.sid}`), "BOT-37's trailers");
    assert.equal(r.posted.length, 1, "one result posted");
    const body = r.posted[0];
    assert.equal(body.state, "published");
    assert.equal(body.main_commit, r.head, "the result names the commit that landed");
    assert.equal(`log/decisions/2026/09/${body.decision_id}.json`, rec, "and the record in it");
    assert.equal(body.attempt, "att-9", "BOT-12: the attempt identity is echoed");
    const version = JSON.parse(fs.readFileSync(path.join(r.t.dir, "plugins", P.id, "versions", `${P.version}.json`), "utf8"));
    assert.equal(version.release.repo, P.repo, "BOT-21: the committed repo is the certificate's");
  } finally {
    r.cleanup();
  }
});

test("end to end, in shadow: the same lease commits nothing and posts nothing", async () => {
  const r = await e2eRun({ shadow: true });
  try {
    assert.equal(r.decided.plans[0].kind, "none");
    assert.equal(r.decided.plans[0].would.state, "published", "the shadow run still decided what it would do");
    assert.equal(r.pending.length, 0);
    assert.equal(r.applied.outcome, "nothing");
    assert.equal(r.posted.length, 0, "BOT-92: no result of any kind");
  } finally {
    r.cleanup();
  }
});

// ── §4.4's bound on a wait's earliest retry (contract 3.12.0) ───────────────

import {
  FIRST_BINDING_WAIT_DAYS as TRUST27_DAYS_FOR_BOUND,
  MAX_WAIT_DAYS,
  boundedEarliest,
} from "../lib/service-decide.mjs";

test("§4.4: a wait's earliest retry is at most 15 days after the run's start, and past it the run fails", () => {
  const start = "2026-10-05T12:00:00Z";
  assert.equal(boundedEarliest(start, "2026-10-19T12:00:00Z"), "2026-10-19T12:00:00Z", "MIG-31's 14 days pass");
  assert.equal(boundedEarliest(start, "2026-10-20T12:00:00Z"), "2026-10-20T12:00:00Z", "exactly 15 days passes");
  assert.throws(() => boundedEarliest(start, "2026-10-20T12:00:01Z"), /at most 15 days/, "one second past refuses");
  assert.throws(() => boundedEarliest(start, "2027-10-05T12:00:00Z"), /at most 15 days/, "a year out refuses");
  assert.throws(() => boundedEarliest(start, "not a time"), /at most 15 days/, "an unreadable time refuses");
});

test("§4.4's 15 days stays the wire bound with MIG-31's floor gone (6.7.0), and covers TRUST-27's wait", () => {
  // It was MIG-31's 14-day floor plus a day. 6.7.0 removed the floor and kept
  // the bound, which the service enforces on every wait; moving it is a wire
  // change, so it is pinned here as a number.
  assert.equal(MAX_WAIT_DAYS, 15);
  assert.ok(TRUST27_DAYS_FOR_BOUND < MAX_WAIT_DAYS);
});

import { resultBody as resultBodyForBound } from "../lib/service-results.mjs";

test("§4.4: the result composer refuses to post a wait past the bound, whatever moved its time", () => {
  const plan = {
    kind: "wait", submission_id: "01J9Z3W5Q8R2T4V6X8Z0A2C4E6", attempt: 1, reasons: [], derived: null,
    wait: { code: "W_APPROVAL_DEFERRED", started_at: "2026-10-05T12:00:00Z", cause: "x", earliest_retry_at: "2026-10-19T12:00:00Z" },
  };
  assert.equal(resultBodyForBound(plan).wait.earliest_retry_at, "2026-10-19T12:00:00Z");
  assert.throws(() => resultBodyForBound({ ...plan, wait: { ...plan.wait, earliest_retry_at: "2026-10-21T12:00:00Z" } }), /at most 15 days/);
  // The operator window's time is the composer's own: since contract 5.8.0 a
  // retry hint from the report time, capped at the window's end (which runs
  // from the reported delivery). Either moved far enough is past the bound.
  assert.throws(() => resultBodyForBound({ ...plan, alert: true }, { deliveredAt: "2026-10-25T12:00:00Z", reportedAt: "2026-10-25T12:00:00Z" }), /at most 15 days/);
});


// ── BOT-23: a `reported` result names the commit that holds its record ─────
//
// The adversarial review of #461: `composePublication` set `main_commit` only
// for a `state` plan's BOT-36 dedupe, so every BOT-19, BOT-74 and
// pre-fingerprint `reported` result posted a `decision_id` with no commit, and
// the service could not confirm it under BOT-24 — ae402306 kept looping. The
// publish job now finds the record where `writeDecisionRecord` puts it and
// names the commit that added it, and holds a result back when it cannot.
// Watched red: with the `reported` branch in `composePublication` removed, the
// first test and the `reported` golden are red; with the hold-back removed,
// the second is red.
test("BOT-23: a pre-fingerprint refusal reported over a tree carries the commit that added its record", () => {
  const refusedId = decisionId(submissionKey({ submission_id: P.sid, fingerprint: null, state: "refused" }));
  const onMain = { submission_id: P.sid, actor: "bot", trigger: "panel", decided_at: "2026-10-16T09:00:00Z",
    state: "refused", reasons: ["E_ATTESTATION_MISSING"], decision_id: refusedId, run: "1/1" };
  const t = registryTree();
  try {
    const rel = `log/decisions/2026/10/${refusedId}.json`;
    fs.mkdirSync(path.join(t.dir, path.dirname(rel)), { recursive: true });
    fs.writeFileSync(path.join(t.dir, rel), `${JSON.stringify({ schema: "astra.registry.decision/1", ...onMain }, null, 2)}\n`);
    t.g("add", "-A");
    t.g("commit", "-q", "-m", "ae402306's refusal");
    const added = t.g("rev-parse", "HEAD").trim();
    t.g("commit", "-q", "--allow-empty", "-m", "a later commit");
    const later = { submission_id: P.sid, outcome: "refuse", code: "E_RELEASE_NOT_FOUND", findings: [] };
    const plan = decideWith({ verified: later, git: git({ records: readGitState(t.dir).records }) });
    assert.equal(plan.kind, "reported");
    const out = publishOnto(t, plan, "2/1");
    assert.equal(out.committed, null, "a reported refusal committed something");
    assert.equal(out.result.unposted, null, `the result was held back: ${out.result.unposted}`);
    assert.equal(out.body.decision_id, refusedId);
    assert.equal(out.body.main_commit, added, "the result does not name the commit that added the record on main");
    assert.deepEqual(out.body.reasons.map((r) => r.code), ["E_ATTESTATION_MISSING"]);
    assert.deepEqual(recordAgreement(out.body, onMain), [], "BOT-23, as posted");
  } finally {
    t.cleanup();
  }
});

test("BOT-23: a `reported` result whose record is not on main is held back, never posted without its commit", () => {
  const t = fixedTree([]);
  const reportsDir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-held-"));
  try {
    const plan = decideWith({ git: git({ records: [mReject] }) }); // the record is in `git`, not on this tree
    assert.equal(plan.kind, "reported");
    const { pending } = composePublication({ plans: [plan], root: t.dir, listingsDir: reportsDir, reportsDir, run: "1/1" });
    assert.equal(pending[0].held_back, "record_not_on_main");
    assert.ok(!("main_commit" in pending[0].body), "a result named a commit for a record that is not on main");
    const [r] = finalizeResults({ pending, applied: { outcome: "nothing", refused: [], pushed: false }, mainCommit: null });
    assert.equal(r.unposted, "record_not_on_main", "finalize let it through to `report`");
    assert.ok(HELD_BACK.includes(r.unposted));
  } finally {
    t.cleanup();
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});

// ── BOT-28: `ask` and `decide` read the same held reasons ───────────────────
//
// The review of #461: `heldReasonsOnTree` kept whichever held record
// `readdir` returned last, while `decide` read this submission's first hold,
// so beside a historical re-hold the two could disagree about
// `R_BINDING_CHANGED` — `ask` skipping the notice `decide` then waited for.
// One rule now, `heldReasonsFor`: the union over every held record of the
// fingerprint. Watched red: with `decide` reading the first hold again, the
// decide half is red; with `heldReasonsOnTree` keeping the last file read, the
// order half is red.
test("BOT-28: `ask` and `decide` read one union of every held record of the fingerprint, whatever order the tree lists them in", () => {
  const firstId = decisionId(submissionKey({ submission_id: P.sid, fingerprint: FP, state: "held" }));
  const A = { ...HELD_FACTS, submission_id: P.sid, fingerprint: FP, state: "held", reasons: ["R_IDENTITY_CHANGED"], decided_at: "2026-09-20T00:00:00Z", decision_id: firstId };
  const B = { ...A, reasons: ["R_IDENTITY_CHANGED", "R_BINDING_CHANGED"], decided_at: "2026-09-22T00:00:00Z", decision_id: "0".repeat(32) };
  const C = { ...A, decision_id: "f".repeat(32) };
  const expected = ["R_BINDING_CHANGED", "R_IDENTITY_CHANGED"];
  assert.deepEqual(heldReasonsFor([A, B], FP), expected);
  assert.deepEqual(heldReasonsFor([B, A], FP), expected, "the union depends on the order");
  assert.deepEqual(heldReasonsFor([A, B], "0".repeat(16)), [], "another fingerprint's holds");
  for (const records of [[A, B], [B, C], [C, B, A]]) {
    const t = fixedTree(records);
    try {
      assert.deepEqual(heldReasonsOnTree(t.dir)(FP), heldReasonsFor(readGitState(t.dir).records, FP),
        `ask and decide read different held reasons over ${records.map((r) => r.decision_id.slice(0, 4)).join(", ")}`);
      assert.deepEqual(heldReasonsOnTree(t.dir)(FP), expected);
    } finally {
      t.cleanup();
    }
  }
  // Decide: the first hold alone would exempt this approved row-5 rename; a
  // second hold of the same bytes naming a changed binding keeps the wait.
  const plan = decideWith({
    lease: { claimed_from: "approved" },
    verified: verified({ binding: lineOf(H_OLD), owner_file: { commit: "9".repeat(40), pull_request: false } }),
    ask: ask({ verdict: "pass", gates: { stop_status: "no_stop", decisions: [approval()] }, notice: { kind: "approved", status: "pending" } }),
    git: git({ existing: existing({ identity: renamed().identity }), records: [baseline(), A, B], alerts: alertsFor() }),
  });
  assert.equal(plan.wait?.code, "W_NOTICE_PENDING", `${plan.kind} ${plan.state ?? ""}: decide read the first hold alone`);
});

// ── ID-60: an incoming-account notice never counts, for a run-only change ───
//
// BOT-28's run-only `R_BINDING_CHANGED` case was tested on `pending`; ID-60's
// "an incoming-account notice never counts" was tested only with the code on
// the held record. Watched red: with `noticeElapsed`'s `bindingChanged` read
// off the held record alone, a `sent` notice seven hours old publishes.
test("ID-60: with `R_BINDING_CHANGED` in this run alone, a `sent` notice older than the window still never counts", () => {
  const { identity, heldReasons } = renamed();
  const plan = boundRun({
    identity, line: lineOf("2".repeat(16)), heldReasons,
    notice: { kind: "binding_changed", status: "sent", accepted_at: hoursBefore(P.now, UPDATE_WINDOW_HOURS + 1) },
  });
  assert.equal(plan.wait?.code, "W_NOTICE_PENDING", `${plan.kind} ${plan.state ?? ""}`);
  assert.match(plan.wait.cause, /ID-60/);
});

// ── BOT-23: a `reported` result's DEC-7 members are the record's ───────────
//
// BOT-23: a result's DEC-7 members — state, reason codes, `decision_id`,
// `plugin_id`, `version`, `tag`, `commit`, `artifact_digests`, `fingerprint`,
// both ids, `publish_after` — equal the decision record at the main commit it
// names, a result reporting a record already on `main` included. BOT-74
// posted `[P_PUBLISHED]` and this run's derived facts, and BOT-19 the record's
// reasons with this run's facts: against a published record carrying
// `P_PUBLISHED, P_REVIEW_PRIORITY`, a re-tag of identical bytes, or a
// moderator's refusal that names no plugin id, each was a `record_mismatch`
// once the result named its commit. The publish job now reads the record at
// that commit and the result echoes it; only `submission_id` and `attempt`
// stay the result's own. Watched red: with `resultBody` taking this run's
// facts again, all three are red; with the record read from the plan rather
// than from the commit, the re-tag is red.
const SID_EARLIER = "0192f1c2-3b4a-7c5d-8e6f-1a2b3c4d5e00";
/** A `published` record as the publish job writes it, for the listed 0.2.0 with these bytes. */
const publishedOnMain = (over = {}) => ({
  actor: "bot", trigger: "panel", submission_id: SID_EARLIER, plugin_id: P.id, version: P.version, repo: P.repo,
  repository_id: P.rid, repository_owner_id: P.oid, tag: P.tag, commit: P.commit, artifact_digests: DIGESTS, fingerprint: FP,
  decided_at: "2026-09-25T00:00:00Z", state: "published", reasons: ["P_PUBLISHED", "P_REVIEW_PRIORITY"],
  decision_id: "c".repeat(32), run: "1/1", ...over,
});
const listedWithBytes = () => {
  const listed = existing({ versions: ["0.1.0"] });
  listed.versions.push({ doc: versionDoc(P.version, { artifacts: { "linux-x64": { sha256: P.sha } } }) });
  return listed;
};

test("BOT-23: BOT-74's result carries the published record's codes, `P_REVIEW_PRIORITY` included, and the record's members", () => {
  // The same bytes, published from an earlier commit of the same tag: another
  // fingerprint, so BOT-19 finds nothing and BOT-74 answers.
  const fpEarlier = submissionFingerprint({ repo: P.repo, tag: P.tag, id: P.id, version: P.version, commit: "c".repeat(40), digests: DIGESTS });
  const rec = publishedOnMain({ commit: "c".repeat(40), fingerprint: fpEarlier });
  const plan = decideWith({ git: git({ existing: listedWithBytes(), records: [baseline(), rec] }) });
  assert.equal(plan.kind, "reported");
  assert.match(plan.why, /^BOT-74\b/, plan.why);
  assert.deepEqual(plan.reasons.map((r) => r.code), ["P_PUBLISHED"], "the fixture: decide's own answer is `[P_PUBLISHED]`");
  assert.equal(plan.decision_id, rec.decision_id);
  const { body, head, pending } = composedBody(plan, [rec]);
  assert.equal(pending.held_back, undefined, "held back");
  assert.deepEqual(body.reasons.map((r) => r.code), ["P_PUBLISHED", "P_REVIEW_PRIORITY"], "the result's codes are not the record's");
  assert.equal(body.main_commit, head);
  assert.equal(body.submission_id, P.sid, "the result's own submission, not the record's");
  assert.deepEqual(recordAgreement(body, rec), [], "BOT-23");
});

test("BOT-23: a re-tag of identical bytes reports the record's tag, commit and fingerprint, not this run's", () => {
  const fpEarlier = submissionFingerprint({ repo: P.repo, tag: "v0.2.0-rc1", id: P.id, version: P.version, commit: "c".repeat(40), digests: DIGESTS });
  const rec = publishedOnMain({ tag: "v0.2.0-rc1", commit: "c".repeat(40), fingerprint: fpEarlier, reasons: ["P_PUBLISHED"] });
  const plan = decideWith({ git: git({ existing: listedWithBytes(), records: [baseline(), rec] }) });
  assert.equal(plan.kind, "reported", `${plan.kind} ${plan.state ?? ""}`);
  assert.match(plan.why, /^BOT-74\b/, plan.why);
  assert.equal(plan.derived.tag, P.tag, "the fixture: this run is the re-tag");
  const { body } = composedBody(plan, [rec]);
  assert.equal(body.tag, "v0.2.0-rc1");
  assert.equal(body.commit, "c".repeat(40));
  assert.equal(body.fingerprint, fpEarlier);
  assert.deepEqual(recordAgreement(body, rec), [], "BOT-23");
});

test("BOT-23: BOT-19's result reports the terminal record's members, and none it does not carry", () => {
  const rec = mRejectOnMain();
  const plan = decideWith({ git: git({ records: [rec] }) });
  assert.equal(plan.kind, "reported");
  assert.match(plan.why, /^BOT-19\b/, plan.why);
  assert.ok(plan.derived?.plugin_id, "the fixture: this run derived a plugin id the record does not carry");
  const { body } = composedBody(plan, [rec]);
  assert.equal(body.state, "refused");
  assert.deepEqual(body.reasons.map((r) => r.code), ["M_REJECT"]);
  for (const m of ["plugin_id", "version", "commit", "artifact_digests", "repository_owner_id"]) {
    assert.ok(!(m in body), `the result carries ${m}, which the moderator's record does not`);
  }
  assert.equal(body.tag, rec.tag);
  assert.equal(body.repository_id, rec.repository_id);
  assert.equal(body.fingerprint, rec.fingerprint);
  assert.deepEqual(recordAgreement(body, rec), [], "BOT-23");
});

test("BOT-23: a record that cannot be read at the commit that added it is held back", () => {
  const t = fixedTree([]);
  const reportsDir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-unreadable-"));
  try {
    const rel = `log/decisions/2026/09/${"a".repeat(32)}.json`;
    fs.mkdirSync(path.join(t.dir, path.dirname(rel)), { recursive: true });
    fs.writeFileSync(path.join(t.dir, rel), "{ not json");
    t.g("add", "-A");
    t.g("commit", "-q", "-m", "a broken record");
    const plan = decideWith({ git: git({ records: [mReject] }) });
    const { pending } = composePublication({ plans: [plan], root: t.dir, listingsDir: reportsDir, reportsDir, run: "1/1" });
    assert.equal(pending[0].held_back, "record_unreadable");
    assert.equal(finalizeResults({ pending, applied: { outcome: "nothing", refused: [], pushed: false }, mainCommit: null })[0].unposted, "record_unreadable");
  } finally {
    t.cleanup();
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});

// ── BOT-23 on a BOT-36 dedupe: a `state` result over a record already on main ─
//
// The final adversarial check of #461: when a `state` plan's key is already
// on `main`, the composer named that record's commit but built the body from
// THIS run's record, and checked BOT-23 against this run's record too. Since
// contract 5.8.0 every re-hold reuses the first hold's key, so a re-leased
// submission holding again with other codes, or a fingerprinted refusal
// re-decided with other codes, posted this run's codes against the first
// record's commit: `record_mismatch`, re-leased for ever. The body is now the
// record on `main`, read at the commit that added it, and a record with no
// such commit is held back. Watched red: with the dedupe branch reading no
// record, the first two tests are red (this run's codes) and the third posts
// with no commit; with BOT-23 checked against `plan.record` again, the first
// two throw.
test("BOT-23: a re-hold whose codes differ from the first hold's echoes the first hold's record", () => {
  const ident = { repo: P.repo, repository_id: P.rid, repository_owner_id: P.oid, token_hash: "1".repeat(16) };
  const plan = decideWith({
    verified: verified({ binding: lineOf("2".repeat(16)), owner_file: { commit: "9".repeat(40), pull_request: true } }),
    ask: ask({ verdict: "pass" }),
    git: git({ existing: existing({ identity: ident }), records: [baseline()] }),
  });
  assert.equal(plan.state, "held");
  assert.deepEqual(plan.record.reasons, ["R_BINDING_CHANGED"], "the fixture: this run holds a changed binding");
  assert.ok("objection_window" in plan.result_extra);
  const first = {
    submission_id: P.sid, actor: "bot", trigger: "poll", plugin_id: P.id, version: P.version, repo: P.repo,
    repository_id: P.rid, repository_owner_id: P.oid, tag: P.tag, commit: P.commit, artifact_digests: DIGESTS, fingerprint: FP,
    decided_at: "2026-09-20T00:00:00Z", state: "held", reasons: ["R_FIRST_BINDING"],
    decision_id: decisionId(submissionKey({ submission_id: P.sid, fingerprint: FP, state: "held" })), run: "1/1",
  };
  const { body, head, pending } = composedBody(plan, [first]);
  assert.equal(pending.held_back, undefined, `held back: ${pending.held_back}`);
  assert.equal(pending.needs_commit, false, "a dedupe needs no commit of this run");
  assert.equal(body.decision_id, first.decision_id);
  assert.equal(body.main_commit, head);
  assert.deepEqual(body.reasons.map((r) => r.code), ["R_FIRST_BINDING"], "the result carries this run's codes, not the record's");
  assert.deepEqual(recordAgreement(body, first), [], "BOT-23 against the record on main");
  assert.ok(!("objection_window" in body), "an `R_BINDING_CHANGED` member rode a result whose record holds none");
  assert.equal(body.owner_file_commit, "9".repeat(40), "the owner file of a binding hold rides with it");
});

test("BOT-23: a fingerprinted refusal re-decided with other codes echoes the refusal on main", () => {
  const plan = decideWith({ facts: facts({ findings: [{ code: "E_LICENSE_NOT_ALLOWED", level: "error" }] }) });
  assert.equal(plan.state, "refused");
  assert.equal(plan.record.fingerprint, FP);
  assert.ok(plan.record.reasons.includes("E_LICENSE_NOT_ALLOWED"), "the fixture: this run refuses for the licence");
  const onMain = {
    ...plan.record, decided_at: "2026-09-20T00:00:00Z", reasons: ["E_ATTESTATION_INVALID"],
    decision_id: decisionId(submissionKey({ submission_id: P.sid, fingerprint: FP, state: "refused" })), run: "1/1",
  };
  const { body, head } = composedBody(plan, [onMain]);
  assert.equal(body.main_commit, head);
  assert.deepEqual(body.reasons.map((r) => r.code), ["E_ATTESTATION_INVALID"]);
  assert.deepEqual(recordAgreement(body, onMain), [], "BOT-23 against the record on main");
});

test("BOT-23: a deduped `state` result whose record no commit added is held back", () => {
  const plan = decideWith({ facts: facts({ findings: [{ code: "E_LICENSE_NOT_ALLOWED", level: "error" }] }) });
  const onMain = { ...plan.record, decision_id: decisionId(submissionKey({ submission_id: P.sid, fingerprint: FP, state: "refused" })), run: "1/1" };
  const t = fixedTree([]);
  const reportsDir = fs.mkdtempSync(path.join(os.tmpdir(), "astra-svc-nocommit-"));
  try {
    // On the tree, and so found by the walk, but added by no commit.
    const rel = `log/decisions/2026/09/${onMain.decision_id}.json`;
    fs.mkdirSync(path.join(t.dir, path.dirname(rel)), { recursive: true });
    fs.writeFileSync(path.join(t.dir, rel), `${JSON.stringify({ schema: "astra.registry.decision/1", ...onMain }, null, 2)}\n`);
    const { pending } = composePublication({ plans: [plan], root: t.dir, listingsDir: reportsDir, reportsDir, run: "1/1" });
    assert.equal(pending[0].held_back, "record_unreadable");
    assert.ok(!("main_commit" in pending[0].body), "a result named a commit for a record no commit added");
    const [r] = finalizeResults({ pending, applied: { outcome: "nothing", refused: [], pushed: false }, mainCommit: null });
    assert.equal(r.unposted, "record_unreadable");
  } finally {
    t.cleanup();
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});

// ── the plugins friction plan's WP5: E_ATTESTATION_MISSING says what to do ──
//
// Until 2026-10-17 the remedy named only `actions/attest-build-provenance`,
// and an author who read it had no command to run and did not learn that
// this tag stays refused. It names `astra-plugin init-ci`, which writes the
// reusable release workflow, and a new tag, which is what its `fix` says.
// Watched red by restoring the old remedy.
test("WP5: `E_ATTESTATION_MISSING`'s remedy names `astra-plugin init-ci` and a new tag, as its `fix` does", async () => {
  const { CODES } = await import("../lib/codes.mjs");
  const c = CODES.E_ATTESTATION_MISSING;
  assert.equal(c.fix, "new_tag");
  assert.match(c.remedy, /`astra-plugin init-ci`/, c.remedy);
  assert.match(c.remedy, /\bnew tag\b/, c.remedy);
  const table = JSON.parse(fs.readFileSync(path.join(REPO, "tools", "codes-table.json"), "utf8"));
  const row = (table.flow13_table ?? []).find((r) => r.code === "E_ATTESTATION_MISSING");
  assert.equal(row?.remedy, c.remedy, "tools/codes-table.json carries another remedy than bot/lib/codes.mjs (node tools/gen-codes-table.mjs)");
});

// ── the 2026-10-24 incident: no clause id reaches a reader ──────────────────
//
// An author got `B_BINDING_UNUSABLE` three times over eight days by e-mail
// and in the panel, and the row and the bot's own message both cited a
// clause id (ID-9, FLOW-67...) nobody outside this repository has read.
//
// FLOW-13 carries no member that marks a row "moderator-only", and that is
// not an oversight to work around here: `B_BINDING_INVALID` and
// `B_ACCOUNT_INELIGIBLE` are panel-only, but still read by the token's OWNER
// — an author — and every `M_*`/`P_OPERATOR_DENIED`/`W_REGISTRY_UNACKNOWLEDGED`
// row reports what happened to THE AUTHOR's own plugin, in a moderator's
// tone. T1 (2026-10-23) stripped every one of those rows' clause ids too, for
// exactly this reason. So rather than invent a filter this table cannot
// justify, this holds every row to the same floor, and the FLOW-67
// no-listing message (T2) to it as well.
//
// Watched red: restore a clause id to any row's `remedy` in `bot/lib/codes.mjs`
// or `bot/lib/policy/constants.mjs`, regenerate with
// `node tools/gen-codes-table.mjs --out tools/codes-table.json`, and this
// fails naming that code; put back a `readCommit`-shaped sentence in
// `noListingNoBinding`'s `record.message` and this fails naming it too.
const CLAUSE_ID_RE = /\b(?:ID|DEC|FLOW|BOT|MIG|MOD|TRUST|SCOPE|ROLL|CLIENT|SERVE|PRIV|OD|INV)-\d+|§/;

test("T1/T3: no FLOW-13 row, and no FLOW-67 no-listing message, cites a contract clause id", async () => {
  const table = JSON.parse(fs.readFileSync(path.join(REPO, "tools", "codes-table.json"), "utf8")).flow13_table;
  assert.ok(Array.isArray(table) && table.length >= 151,
    `${table?.length} FLOW-13 row(s); there were 151 on 2026-10-24, so fewer is a broken read`);
  const violations = table
    .filter((r) => CLAUSE_ID_RE.test(r.title) || CLAUSE_ID_RE.test(r.remedy))
    .map((r) => r.code);
  assert.deepEqual(violations, [], "a clause id reached a FLOW-13 row a reader — an author, or a binding token's owner — sees");

  const { noListingNoBinding } = await import("../decide.mjs");
  const out = noListingNoBinding({
    source: "panel", listingNamesRepo: false, binding: { present: false },
    readCommit: "f".repeat(40), repo: "stranger/thing", authorCommit: "a".repeat(40),
  });
  assert.ok(!CLAUSE_ID_RE.test(out.record.message), `a clause id reached the FLOW-67 no-listing message: ${out.record.message}`);
});

// ── the owner's approval by passkey, at the ingest (operator-acts design §4.7) ──
//
// An approve act on `main` that verifies under a pinned key that is active NOW
// clears the held record it names — by `held_decision_id`, the whole digest
// and the repository id — and ends the operator window: no alert, no
// `W_OPERATOR_WINDOW`. A deny is still read first, and BOT-28's author window
// and MIG-12 still stand. A key revoked after the act was applied is not
// honoured: the release falls back to a moderator's approval with its window,
// or stays held.

import { firstBindingCleared, ownerApproval } from "../lib/service-decide.mjs";
import * as OwnerAuth from "./fixtures/authenticator.mjs";
import { ACT_CODES, actRecord } from "../lib/operator-act.mjs";

const OWNER_HELD = "1".repeat(32);
const ownerTarget = (over = {}) => ({
  held_decision_id: OWNER_HELD, digest: FULL, fingerprint: FP, plugin_id: P.id, version: P.version, tag: P.tag,
  repo: P.repo, repository_id: P.rid, commit: P.commit, ...over,
});
const ownerAct = (over = {}) => ({ jti: "9".repeat(32), kid: "owner-phone", at: "2026-09-26T09:00:00Z", target: ownerTarget(over) });
const ownerRun = ({ acts = [ownerAct()], decisions = [], held = {}, denied = new Set(), alerts = new Map(), notice, now } = {}) => decideWith({
  lease: { claimed_from: "approved" },
  ask: ask({ gates: { stop_status: "no_stop", decisions }, notice: notice === undefined ? { kind: "approved", status: "sent", accepted_at: "2026-09-26T05:00:00Z" } : notice }),
  git: git({ existing: existing(), records: [transfer, heldRecord(held)], alerts, denied, ownerApprovals: acts }),
  now,
});

test("§4.7: the owner's approve act publishes the held release at once, with no alert and no operator window, as the operator's record", () => {
  const plan = ownerRun();
  assert.equal(plan.kind, "state", JSON.stringify(plan.wait ?? plan.alert ?? null));
  assert.equal(plan.state, "published");
  assert.ok(plan.alert == null, "an operator alert was raised for the operator's own approval");
  assert.equal(plan.record.actor, "operator");
  assert.equal(plan.record.trigger, "approval");
  assert.equal(plan.record.moderator, undefined, "a moderator handle rode on the owner's approval");
  // With a moderator's approval beside it, the owner's is the one honoured.
  const both = ownerRun({ decisions: [approval()] });
  assert.equal(both.state, "published");
  assert.equal(both.record.actor, "operator");
});

test("§4.7: an owner act for another digest under the same 16-hex label, another held record or another repository clears nothing", () => {
  for (const [what, over] of [
    ["another digest, the same label", { digest: `${FP}${"0".repeat(48)}` }],
    ["another held record", { held_decision_id: "2".repeat(32) }],
    ["another repository id", { repository_id: "999" }],
  ]) {
    const plan = ownerRun({ acts: [ownerAct(over)] });
    assert.equal(plan.state, "held", `${what}: ${plan.kind} ${plan.state ?? ""} ${JSON.stringify(plan.wait ?? null)}`);
  }
  assert.equal(ownerApproval({ ownerApprovals: [ownerAct()], records: [heldRecord({ state: "published" })], fingerprint: FP, digest: FULL, now: P.now }), null,
    "a record that is not `held` was cleared");
});

test("§4.7: a deny beside the owner's approve withholds; R_BINDING_CHANGED still waits for the previous account's notice", () => {
  const denied = ownerRun({ denied: new Set([FP]) });
  assert.equal(denied.state, "refused");
  assert.deepEqual(codes(denied), ["P_OPERATOR_DENIED"]);
  const changed = ownerRun({ held: { reasons: ["R_BINDING_CHANGED"] }, notice: null });
  assert.equal(changed.kind, "wait", "the owner's approval skipped BOT-28's author window for a change of hands");
  assert.equal(changed.wait.code, "W_NOTICE_PENDING");
});

test("§4.7: a key revoked after its act was applied is not honoured; a moderator's approval then raises the operator alert", () => {
  const t = fs.mkdtempSync(path.join(os.tmpdir(), "owner-approval-"));
  try {
    const key = OwnerAuth.makeKey("ES256", { kid: "owner-phone" });
    const pin = OwnerAuth.pinOf([key], {});
    const item = OwnerAuth.act(key, OwnerAuth.body({ act: "approve", target: ownerTarget(), now: Date.parse("2026-09-26T09:00:00Z") }));
    const put = (rel, doc) => { fs.mkdirSync(path.dirname(path.join(t, rel)), { recursive: true }); fs.writeFileSync(path.join(t, rel), `${JSON.stringify(doc)}\n`); };
    put(`state/acts/${item.jti}.json`, actRecord(item, { run: "https://github.com/o/r/actions/runs/1", at: "2026-09-26T09:01:00Z" }));
    const live = readGitState(t, { pin, markersOverride: {} }).ownerApprovals;
    assert.deepEqual(live.map((a) => a.kid), ["owner-phone"]);
    assert.equal(ownerRun({ acts: live }).state, "published");

    put("state/passkeys/revoked/owner-phone.json", { schema: "astra.registry.passkey-revoked/1", kid: "owner-phone", at: "2026-09-26T10:00:00Z", run: "https://github.com/o/r/actions/runs/2" });
    const after = readGitState(t, { pin, markersOverride: {} }).ownerApprovals;
    assert.deepEqual(after, [], "an approve signed by a revoked key is still honoured");
    assert.equal(ownerRun({ acts: after }).state, "held");
    const fallback = ownerRun({ acts: after, decisions: [approval()] });
    // 6.32.0: no window, so it publishes, and the operator alert still goes.
    assert.equal(fallback.state, "published", `${fallback.kind} ${fallback.wait?.code ?? ""}`);
    assert.ok(fallback.alert, "the moderator's approval raised no operator alert");
    assert.equal(ownerRun({ acts: live }).alert, null, "the owner's own approval raised an alert");

    // Revoked by status in the pin, and an act record that does not verify.
    assert.deepEqual(readGitState(t, { pin: OwnerAuth.pinOf([{ ...key.pinKey, status: "revoked" }]), markersOverride: {} }).ownerApprovals, []);
    fs.rmSync(path.join(t, "state/passkeys"), { recursive: true });
    put(`state/acts/${item.jti}.json`, actRecord({ ...item, body: item.body.replace(P.version, "0.2.1") }, { run: "https://github.com/o/r/actions/runs/1", at: "2026-09-26T09:01:00Z" }));
    assert.deepEqual(readGitState(t, { pin, markersOverride: {} }).ownerApprovals, [], "a record that does not verify was honoured");
  } finally {
    fs.rmSync(t, { recursive: true, force: true });
  }
});

test("MIG-10 (review finding 9): the owner's approve of the alert's held record ends the window for later tags of the binding, as an OK does", () => {
  const lineHash = "ab".repeat(8);
  const alert = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: "2026-09-26T08:00:00Z", delivered_at: "2026-09-26T09:00:00Z", run: "1/1", token_hash: lineHash, held_decision_id: OWNER_HELD, digest: FULL };
  const held = heldRecord({ reasons: ["R_FIRST_BINDING"] });
  const args = { verdict: "pass", lineHash, records: [held], alerts: new Map([[FP, alert]]), denied: new Set(), ids: { repository_id: P.rid, repository_owner_id: P.oid }, pluginId: P.id, fingerprint: "f".repeat(16), windowHours: WINDOW_H };
  const before = firstBindingCleared(args);
  assert.equal(before.by, "approved");
  assert.notEqual(before.windowEndsAt, alert.delivered_at);
  const after = firstBindingCleared({ ...args, ownerApprovals: [ownerAct()] });
  assert.equal(after.windowEndsAt, alert.delivered_at, "the owner's approve did not end the MIG-10 window");
  const other = firstBindingCleared({ ...args, ownerApprovals: [ownerAct({ digest: `${FP}${"0".repeat(48)}` })] });
  assert.notEqual(other.windowEndsAt, alert.delivered_at, "an approve of another digest ended the window");
});

test("TRUST-32 (re-review of #512, nit 3): a binding approved together with R_DOM_ACCESS_HOLD keeps its 6 h for later tags, though the window is 0", () => {
  const lineHash = "ab".repeat(8);
  const alert = { schema: ALERT_SCHEMA, fingerprint: FP, event: "approval", approval_decided_at: "2026-09-26T08:00:00Z", delivered_at: "2026-09-26T09:00:00Z", run: "1/1", token_hash: lineHash, held_decision_id: OWNER_HELD };
  const args = (reasons) => ({ verdict: "pass", lineHash, records: [heldRecord({ reasons })], alerts: new Map([[FP, alert]]), denied: new Set(), ids: { repository_id: P.rid, repository_owner_id: P.oid }, pluginId: P.id, fingerprint: "f".repeat(16), windowHours: 0 });
  assert.equal(firstBindingCleared(args(["R_FIRST_BINDING"])).windowEndsAt, alert.delivered_at, "a plain first binding kept a window at 0");
  assert.equal(firstBindingCleared(args(["R_FIRST_BINDING", "R_DOM_ACCESS_HOLD"])).windowEndsAt, "2026-09-26T15:00:00Z", "R_DOM_ACCESS_HOLD's 6 h was dropped for a later tag");
});

test("MIG-10 (review finding 2): the owner's approve of a first binding covers a later tag, which waits for it to land instead of being held again", () => {
  const line = { outcome: "one", token: "t".repeat(24), token_hash: "2".repeat(16), code: null, alert: false, reason: null };
  const aFacts = { repo: P.repo, tag: "v0.1.9", id: P.id, version: "0.1.9", commit: P.commit, digests: DIGESTS };
  const aDigest = submissionDigest(aFacts);
  const A = { schema: "astra.registry.decision/1", ...HELD_FACTS, tag: aFacts.tag, version: aFacts.version, submission_id: P.sid2,
    fingerprint: aDigest.slice(0, 16), state: "held", reasons: ["R_FIRST_BINDING"], decided_at: "2026-09-25T00:00:00Z", decision_id: OWNER_HELD };
  const act = { jti: "9".repeat(32), kid: "owner-phone", at: "2026-09-26T09:00:00Z",
    target: { held_decision_id: OWNER_HELD, digest: aDigest, fingerprint: A.fingerprint, plugin_id: P.id, version: "0.1.9", tag: "v0.1.9", repo: P.repo, repository_id: P.rid, commit: P.commit } };
  const run = (acts, records = [baseline(), A]) => decideWith({
    verified: verified({ binding: line }),
    ask: ask({ verdict: "pass" }),
    git: git({ existing: existing(), records, ownerApprovals: acts }),
  });
  const held = run([]);
  assert.equal(held.state, "held", `${held.kind} ${JSON.stringify(held.wait ?? null)}`);
  assert.ok(codes(held).includes("R_FIRST_BINDING"));
  const covered = run([act]);
  assert.equal(covered.kind, "wait", `the later tag was not covered: ${covered.kind} ${JSON.stringify(codes(covered))}`);
  assert.equal(covered.wait.code, "W_APPROVAL_DEFERRED");
  const cleared = firstBindingCleared({ verdict: "pass", lineHash: "2".repeat(16), records: [A], ids: { repository_id: P.rid, repository_owner_id: P.oid }, pluginId: P.id, fingerprint: FP, ownerApprovals: [act] });
  assert.deepEqual([cleared.by, cleared.windowEndsAt], ["owner_approved", act.at]);
  // Not for another digest, another plugin's hold, a denied or a stopped release.
  assert.equal(run([{ ...act, target: { ...act.target, digest: `${A.fingerprint}${"0".repeat(48)}` } }]).state, "held");
  assert.equal(run([act], [baseline(), { ...A, repository_owner_id: "999" }]).state, "held");
  assert.equal(decideWith({ verified: verified({ binding: line }), ask: ask({ verdict: "pass" }), git: git({ existing: existing(), records: [baseline(), A], ownerApprovals: [act], denied: new Set([A.fingerprint]) }) }).state, "held");
  assert.equal(run([act], [baseline(), A, { ...A, state: "stopped", decision_id: "3".repeat(32) }]).state, "held");
});

test("§4.7 (review finding 8): under a pin that fails its own rules the ingest honours no owner approval", () => {
  const t = fs.mkdtempSync(path.join(os.tmpdir(), "owner-approval-pin-"));
  try {
    const key = OwnerAuth.makeKey("ES256", { kid: "owner-phone" });
    const item = OwnerAuth.act(key, OwnerAuth.body({ act: "approve", target: ownerTarget(), now: Date.parse("2026-09-26T09:00:00Z") }));
    fs.mkdirSync(path.join(t, "state", "acts"), { recursive: true });
    fs.writeFileSync(path.join(t, "state", "acts", `${item.jti}.json`), JSON.stringify(actRecord(item, { run: "https://github.com/o/r/actions/runs/1", at: "2026-09-26T09:01:00Z" })));
    assert.equal(readGitState(t, { pin: OwnerAuth.pinOf([key]), markersOverride: {} }).ownerApprovals.length, 1);
    assert.deepEqual(readGitState(t, { pin: OwnerAuth.pinOf([{ ...key.pinKey, enrolment: null }]), markersOverride: {} }).ownerApprovals, []);
  } finally {
    fs.rmSync(t, { recursive: true, force: true });
  }
});

// ── ID-64's siblings after an identity reset ───────────────────────────────
//
// `siblingsOf` read MIG-20's `migration` records raw, so a listing whose
// identity an `M_IDENTITY_RESET` had deleted was still a sibling of its old
// repository through the baseline record the reset ended: the next
// publication from that repository rebound it in the same commit and undid the
// reset. The baseline counts only while `effectiveBaseline` says it does.
import { siblingsOf } from "../lib/service-decide.mjs";
import { composeVoidingRecord } from "../lib/decisions.mjs";

test("ID-64: siblingsOf drops a baseline-named listing once an identity reset ended its baseline", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "siblings-"));
  try {
    fs.mkdirSync(path.join(root, "plugins", "alpha"), { recursive: true });
    fs.writeFileSync(path.join(root, "plugins", "alpha", "identity.json"),
      `${JSON.stringify({ schema: "astra.registry.identity/1", plugin_id: "alpha", repository_id: "111", repository_owner_id: "222", repo: "example/alpha", token_hash: "c".repeat(16) })}\n`);
    const baseline = (id, at = "2026-08-01T00:00:00Z") => ({
      decided_at: at, actor: "system", trigger: "migration", plugin_id: id, version: "1.0.0",
      repo: "example/alpha", tag: "v1.0.0", state: "published", repository_id: "111", repository_owner_id: "222",
    });
    const reset = (id, at) => composeVoidingRecord({
      service_decision_id: "123e4567-e89b-42d3-a456-426614174000", plugin_id: id, decided_at: at, moderator: "mod-1",
    }).record;

    assert.deepEqual(siblingsOf(root, [baseline("beta")], "111"), ["alpha", "beta"],
      "the control: a baseline-named listing with no reset is a sibling");
    assert.deepEqual(siblingsOf(root, [baseline("beta"), reset("beta", "2026-10-01T00:00:00Z")], "111"), ["alpha"],
      "a reset listing was still a sibling through the baseline the reset ended");
    assert.deepEqual(siblingsOf(root, [baseline("beta"), reset("beta", "2026-10-01T00:00:00Z"), baseline("beta", "2026-11-01T00:00:00Z")], "111"),
      ["alpha", "beta"], "a baseline written after the reset counts again");
    assert.deepEqual(siblingsOf(root, [baseline("beta"), reset("gamma", "2026-10-01T00:00:00Z")], "111"), ["alpha", "beta"],
      "another id's reset ended beta's baseline");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("MOD-16: the decide job reads the staging id off the tree's own policy/reserved-ids.json", () => {
  const t = registryTree();
  try {
    assert.equal(readGitState(t.dir).stagingId, null, "a tree with no policy file has no staging listing");
    fs.mkdirSync(path.join(t.dir, "policy"), { recursive: true });
    fs.writeFileSync(path.join(t.dir, "policy", "reserved-ids.json"), JSON.stringify({ staging_listing_id: "astra-withdrawal-canary" }));
    t.g("add", "-A");
    t.g("commit", "-q", "-m", "policy");
    assert.equal(readGitState(t.dir).stagingId, "astra-withdrawal-canary");
  } finally {
    t.cleanup();
  }
});

// Review of #521, finding 1, reproduced the way the reviewer did: on a full
// copy of the committed tree. The decide job and the validator must agree on
// which renames land, or a rename decide publishes fails the publish run. So
// both are run here, through the real apply, on the real listings.
test("F7 on the full tree: a same-account rename decide publishes passes validate; an org rename and an unbound rename are held", async () => {
  const { runValidation } = await import("../../tools/validate.mjs");
  const { applyReport } = await import("../publish-apply.mjs");
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "astra-f7-tree-"));
  try {
    const clone = path.join(work, "tree");
    execFileSync("git", ["clone", "-q", "--no-hardlinks", "--shared", REPO, clone], { stdio: "pipe", env: cleanEnv() });
    const errorsOf = async () => (await runValidation({ root: clone, allowStaging: true, allowDirect: false, online: false, artifactsDir: null, index: false }))
      .report.errors.map((e) => `${e.where}: ${e.message}`);
    const before = await errorsOf();
    const decideRename = (id, toRepo) => {
      const ex = serviceDecide.readListingOnMain(clone, id);
      const ident = ex.identity;
      const ids = ident ?? { repository_id: "1454409322", repository_owner_id: "114572819" };
      const tag = "v9.9.9";
      const digests = [`noarch:${"e".repeat(64)}`];
      const fp = submissionFingerprint({ repo: toRepo, tag, id, version: "9.9.9", commit: P.commit, digests });
      const v = verified({
        plugin_id: id, version: "9.9.9", tag, repo: toRepo, repository_id: ids.repository_id, repository_owner_id: ids.repository_owner_id,
        fingerprint: fp, artifact_digests: digests,
        assets: [{ name: `${id}-9.9.9-noarch.astraplugin`, platform: "noarch", sha256: "e".repeat(64), size: 10, url: `https://github.com/${toRepo}/releases/download/${tag}/${id}-9.9.9-noarch.astraplugin` }],
        binding: ident ? { outcome: "one", token: "t".repeat(24), token_hash: ident.token_hash, code: null, alert: false, reason: null } : verified().binding,
        owner_file: { commit: "9".repeat(40), pull_request: false },
      });
      const latest = ex.versions.map((x) => x.doc).sort((a, b) => String(a.version).localeCompare(String(b.version))).at(-1);
      const card = { plugin: { ...ex.doc }, version: { ...latest, version: "9.9.9", artifacts: { noarch: { url: null, filename: `${id}-9.9.9-noarch.astraplugin`, sha256: "e".repeat(64), size: 10 } } } };
      return decideSubmission({
        lease: lease({ repo: toRepo, tag, service_repository_id: ids.repository_id }), shadow: false, verified: v,
        facts: facts({ plugin_id: id, version: "9.9.9", platforms: ["noarch"] }), listing: card,
        ask: ask({ verdict: "pass" }), git: { ...readGitState(clone), existing: ex, queueEntry: null, listingState: null, listingNamesRepo: true, siblings: [], track: undefined },
        now: "2026-11-19T12:00:00Z", startedAt: "2026-11-19T12:00:00Z", readCommit: "f".repeat(40),
      });
    };

    // The positive case: office-files, bound, KnlCE (first party), renamed under KnlCE.
    const plan = decideRename("office-files", "KnlCE/office-files-renamed");
    assert.equal(plan.state, "published", JSON.stringify(plan.reasons.map((r) => r.code)));
    const reportsDir = path.join(work, "reports");
    const listings = path.join(work, "listings");
    fs.mkdirSync(listings, { recursive: true });
    composePublication({ plans: [plan], root: clone, listingsDir: listings, reportsDir, run: "1/1" });
    const state = { changed: false, touchedIds: new Set(), removals: [], queued: [], records: [], refusals: [], watchState: false, servicePath: true };
    applyReport(clone, path.join(reportsDir, "report-0"), state);
    const after = await errorsOf();
    const fresh = after.filter((e) => !before.includes(e));
    assert.deepEqual(fresh, [], "the publication decide approved is refused by validate");
    assert.equal(JSON.parse(fs.readFileSync(path.join(clone, "plugins", "office-files", "plugin.json"), "utf8")).source.repo, "KnlCE/office-files-renamed");

    // An organisation rename of the same bound listing: held, so nothing reaches validate.
    execFileSync("git", ["-C", clone, "checkout", "-q", "--", "."], { env: cleanEnv() });
    execFileSync("git", ["-C", clone, "clean", "-qfd"], { env: cleanEnv() });
    const org = decideRename("office-files", "MINICE-AI/office-files");
    assert.equal(org.state, "held", "an organisation rename was published");
    assert.ok(org.record.reasons.includes("R_IDENTITY_CHANGED"));
    // The reviewer's own case: text-utils has no identity record, so its rename is TRUST-23's hold.
    const unbound = decideRename("text-utils", "mihailinl/AstraPlugins-renamed");
    assert.equal(unbound.state, "held", "an unbound listing's rename was published");
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
});
