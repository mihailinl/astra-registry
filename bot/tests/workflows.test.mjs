// What the workflow files may and may not say.
//
// The other suites test code. This one tests the YAML, because several of the
// properties this registry depends on are properties of the workflows and of
// nothing else: which job can reach a signing key, whether a shell re-derives a
// predicate that already has one implementation, and whether a dispatch can
// name a submitter. A reviewer checks those by reading; this file checks them
// every run.
//
// Line-oriented, with no YAML parser, for the same reason the rest of the
// repository has no dependencies: the gate has to still run when a lockfile is
// being argued about (registry plan B-T0.3 creates this file; B-T0.5 and B-T0.6
// extend it).

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { execFileSync, spawn, spawnSync } from "node:child_process";

import { OPTIONAL_SECRETS, REQUIRED_SECRETS } from "../alert.mjs";
import { CHECKS, alertsEnvironmentSecrets, optionalAlertsSecrets, secretName, stateAlertsSecrets } from "../lib/alert-checks.mjs";
import { cleanEnv, fixtureEnv } from "../../tools/lib/git-env.mjs";

/**
 * Every channel secret `bot/alert.mjs` names: the required two and the
 * optional copy chat (optional since the owner's one-group decision of
 * 2026-09-23). An alert job maps all of them, and the alert action counts all
 * of them when it decides whether a channel exists at all.
 */
const CHANNEL_SECRETS = [...REQUIRED_SECRETS, ...OPTIONAL_SECRETS].map(([name]) => name);

const REPO = path.resolve(import.meta.dirname, "..", "..");
const DIR = path.join(REPO, ".github", "workflows");
const files = fs.readdirSync(DIR).filter((n) => n.endsWith(".yml") || n.endsWith(".yaml"));
const read = (n) => fs.readFileSync(path.join(DIR, n), "utf8");

/**
 * Every job in every workflow, as `{file, job, line, body}`.
 *
 * Line-oriented like the rest of this file: two-space keys under `jobs:`,
 * each running to the next one or to the next top-level key. Written as a
 * first pass over the STARTS rather than as one scan, because a comment
 * indented two spaces between two jobs ended the earlier job's body in the
 * scanning version and matched no job name either, so the rest of that job
 * vanished from every check below — a silent false green in a file whose
 * whole subject is silent false greens.
 */
function allJobs() {
  const out = [];
  for (const file of files) {
    const lines = read(file).split("\n");
    const at = lines.findIndex((l) => /^jobs:\s*$/.test(l));
    if (at < 0) continue;
    const starts = [];
    for (let i = at + 1; i < lines.length; i++) {
      if (/^\S/.test(lines[i])) break;
      const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(lines[i]);
      if (m) starts.push([i, m[1]]);
    }
    for (let k = 0; k < starts.length; k++) {
      const [i, job] = starts[k];
      let end = k + 1 < starts.length ? starts[k + 1][0] : lines.length;
      for (let j = i + 1; j < end; j++) {
        if (/^\S/.test(lines[j])) { end = j; break; }
      }
      out.push({ file, job, line: i + 1, body: lines.slice(i, end) });
    }
  }
  return out;
}

/** Is this job pinned to environment `name`? Both spellings YAML allows. */
function inEnvironment(job, name) {
  const bare = new RegExp(`^\\s+environment:\\s*${name}\\s*$`);
  const named = new RegExp(`^\\s+name:\\s*${name}\\s*$`);
  for (let i = 0; i < job.body.length; i++) {
    if (bare.test(job.body[i])) return true;
    if (/^\s+environment:\s*$/.test(job.body[i]) && named.test(job.body[i + 1] ?? "")) return true;
  }
  return false;
}

/** Is this job pinned to environment `alerts`? */
const inAlerts = (job) => inEnvironment(job, "alerts");

const code = (job) => job.body.filter((l) => !l.trim().startsWith("#"));
const where = (job) => `${job.file}:${job.line} (job ${job.job})`;

/**
 * A job's whole `if:` expression, folded block scalar or not.
 *
 * Line-oriented like everything else here, and for a reason this file learned
 * the hard way: a regex over the joined body stops at the end of the `if: >-`
 * line and reports the marker as the condition, which reads as a condition
 * that satisfies every rule asked of it. The continuation lines are the ones
 * indented deeper than the `if:` itself.
 */
function condition(job) {
  const lines = code(job);
  const i = lines.findIndex((l) => /^\s+if:/.test(l));
  if (i < 0) return "";
  const indent = lines[i].search(/\S/);
  const parts = [lines[i].replace(/^\s*if:\s*/, "").replace(/^[>|][-+]?$/, "")];
  for (let k = i + 1; k < lines.length; k++) {
    if (lines[k].trim() === "") continue;
    if (lines[k].search(/\S/) <= indent) break;
    parts.push(lines[k].trim());
  }
  return parts.join(" ").trim();
}

test("there are workflows to check at all", () => {
  assert.ok(files.length >= 5, `only ${files.length} workflow(s) found; this suite would prove nothing`);
});

// B-T0.5 (ROLL-51, ID-65). A plugin id becomes a directory name on a stranger's
// disk. `tools/lib/ids.mjs` is the one place that decides what one is, and the
// copy that used to live in `ingest.yml` was wrong: its second character group
// was optional, so it accepted a one-character id the rest of the registry
// refuses. A second copy of a predicate is a second answer waiting to happen.
test("no workflow carries its own plugin-id pattern", () => {
  const offenders = [];
  for (const name of files) {
    read(name).split("\n").forEach((line, i) => {
      if (line.includes("tools/lib/ids.mjs")) return;
      if (/\[a-z0-9\][^\n]*\{0,\d\d\}/.test(line)) offenders.push(`${name}:${i + 1}`);
    });
  }
  assert.equal(offenders.join(", "), "", "a workflow re-derives what a plugin id is");
});

// The publish path asks `tools/lib/ids.mjs` what a plugin id is. Where that
// question is asked moved in B-T0.3 — out of a shell block in `ingest.yml` and
// into `bot/publish-apply.mjs`, which imports the module rather than shelling
// out to it — so this test moved with it rather than being deleted. A coupling
// test that is removed because the code it watched was refactored is how a
// coupling stops being checked without anybody deciding that it should.
test("the publish path asks ids.mjs, wherever it lives", () => {
  const applier = fs.readFileSync(path.join(REPO, "bot", "publish-apply.mjs"), "utf8");
  assert.match(
    applier,
    /from "\.\.\/tools\/lib\/ids\.mjs"/,
    "bot/publish-apply.mjs no longer asks the one id predicate what an id is",
  );
  // `ingest.yml` was the workflow this asked about until cutover commit E
  // deleted it (registry plan B-T5.2); the service path's publish job is the
  // one that commits a listing now.
  assert.match(
    read("plugins-ingest.yml"),
    /node bot\/publish-apply\.mjs/,
    "plugins-ingest.yml's publish job no longer goes through publish-apply.mjs",
  );
});

// B-T0.3. The `publish` job had `concurrency: { group: registry-publish }`,
// which serialised commits and in exchange let a stranger's release ping
// replace another author's PENDING publish — GitHub kept one pending job per
// group. Racing publishes are handled in `publish-apply.mjs`, and since fix
// No. 2 the job is in a group again, one that QUEUES (`queue: max`, GitHub
// since 2026-05-07: up to 100 waiting, first in first out), so a third publish
// waits behind the second instead of cancelling it. The group without the
// queue is the B-T0.3 hazard, and this is red on it; the full rule for every
// job of both bot workflows is the BOT-5 test below.
test("the publish job's group queues, so no pending publish is dropped", () => {
  const job = allJobs().find((j) => j.file === "plugins-ingest.yml" && j.job === "publish");
  assert.ok(job, "plugins-ingest.yml has no publish job");
  const group = jobGroup(job);
  assert.ok(group, "the publish job is in no concurrency group: two pushes to main could run at once (BOT-5)");
  assert.equal(group.queue, "max", "the publish job's group keeps one pending job, so a third publish cancels the second (B-T0.3)");
});

// B-T1.5 (BOT-7). `ingest.yml`'s first job compares the published root.json
// with the keys `bot/lib/roots.mjs` compiles in, and the value of putting it
// first is entirely in the edge from it to everything else: a run that reaches
// `publish` while the registry's anchor is in dispute commits a listing on a
// trust set nobody can name.
//
// Two rules, because the second is how the first stops being true without
// anybody deciding that it should. `always()` in an `if:` runs a job over a
// dependency that FAILED, so `needs: roots` alone says nothing about the two
// jobs that carry one — and those two are `comment`, which talks to the
// author, and `publish`, which is the only job that commits.
//
// **Written over every workflow that HAS a roots job, not over `ingest.yml`**
// (B-T3.1). `plugins-ingest.yml` is the second, and the rule is the same one
// for the same reason — it is the file whose `publish` job commits and whose
// `claim` job speaks for this registry to the plugins service. A rule scoped
// to one file is a rule the next file does not inherit, and the next file
// arrived three weeks later written by somebody who never read this one.
test("every job in a workflow that has a roots check waits for it", () => {
  const withRoots = files.filter((f) => allJobs().some((j) => j.file === f && j.job === "roots"));
  // The floor. Two on 2026-09-20 — `ingest.yml` and `plugins-ingest.yml` — and
  // one since cutover commit E deleted `ingest.yml` (registry plan B-T5.2).
  // Without it a renamed job leaves this test looping over nothing and green.
  assert.ok(
    withRoots.length >= 1,
    `only ${withRoots.length} workflow(s) have a roots job (${withRoots.join(", ") || "none"}); there has been ` +
    `one since cutover commit E. A file that lost its roots job lost the edge this rule is about, silently`,
  );
  assert.ok(withRoots.includes("plugins-ingest.yml"),
    `the file this rule is held to is plugins-ingest.yml, and the files with a roots job are ${withRoots.join(", ")}`);

  const jobs = allJobs().filter((j) => withRoots.includes(j.file));
  for (const file of withRoots) {
    const n = jobs.filter((j) => j.file === file).length;
    assert.ok(n >= 8, `only ${n} job(s) in ${file}; this check would prove little`);
  }

  const problems = [];
  for (const job of jobs) {
    if (job.job === "roots") continue;
    const body = code(job).join("\n");
    const needs = /^\s+needs:\s*(.+)$/m.exec(body)?.[1] ?? "";
    if (!/\broots\b/.test(needs)) {
      problems.push(`${where(job)} does not need the roots job, so it can run on an anchor nobody checked`);
      continue;
    }
    // `alert` is the one job that MUST run when roots failed: it is the job
    // that says so.
    if (job.job === "alert") continue;
    const cond = condition(job);
    // The floor, and it is not decoration. The first spelling of this read
    // the condition with `/^\s+if:\s*([\s\S]*?)(?=…|$)/m` over the joined
    // body and captured the two characters ">-" — `$` under /m matches at the
    // end of the `if: >-` line, and `publish`'s whole condition is on the two
    // lines below it. So the rule reported as satisfied over the one job in
    // this file that commits, having never seen its condition. Found by
    // deleting the gate and watching this test stay green.
    if (/^\s+if:/m.test(body)) {
      assert.ok(cond.length > 2 && !/^[>|]/.test(cond),
        `${where(job)}: this test read ${JSON.stringify(cond)} as an if-condition, which it is not`);
    }
    if (/always\(\)/.test(cond) && !/needs\.roots\.result\s*==\s*'success'/.test(cond)) {
      problems.push(
        `${where(job)} runs on always() and never asks whether the roots check passed, so it runs anyway when ` +
        `the published root keys and the compiled ones disagree`,
      );
    }
  }
  assert.equal(problems.join("\n"), "", "a job can outrun the check that says the anchor is sound");
});

// B-T1.5. A sparse checkout that forgot one module fails four lines later with
// a Node resolver error about a file nobody asked for, and it fails that way
// only when the job runs — which for `roots` and `alert` is on a schedule,
// where the first reader is whoever eventually looks. The composite alert
// action says this in its own first step for its own five files; these two
// jobs run scripts of their own, and this is the same assertion for those.
//
// Scoped to one file on purpose. The rule is general — every job with a sparse
// checkout owes it — and it was written for `ingest.yml`; cutover commit E
// deleted that file (registry plan B-T5.2), so it is held to
// `plugins-ingest.yml`, the service path's, whose sparse jobs run the bot too.
test("plugins-ingest.yml's sparse checkouts hold everything the scripts they run import", () => {
  const REPO_FILE = /^(?:\.\.\/|\.\/)/;
  const closure = (entry) => {
    const seen = new Set();
    const stack = [entry];
    while (stack.length) {
      const file = stack.pop();
      if (seen.has(file)) continue;
      seen.add(file);
      const src = fs.readFileSync(path.join(REPO, file), "utf8");
      for (const m of src.matchAll(/^import\s+[\s\S]*?from\s+"([^"]+)";/gm)) {
        if (!REPO_FILE.test(m[1])) continue;
        stack.push(path.relative(REPO, path.resolve(path.dirname(path.join(REPO, file)), m[1])));
      }
    }
    return seen;
  };

  const problems = [];
  let checked = 0;
  for (const job of allJobs().filter((j) => j.file === "plugins-ingest.yml")) {
    const body = code(job).join("\n");
    if (!/sparse-checkout-cone-mode:\s*false/.test(body)) continue;
    const listed = new Set(
      [...body.matchAll(/^\s{12}(\S+)\s*$/gm)].map((m) => m[1]).filter((p) => !p.endsWith(":")),
    );
    // The floor: a list this test could not read is a list every assertion
    // below agrees with.
    if (listed.size < 3) {
      problems.push(`${where(job)}: this test read ${listed.size} sparse-checkout path(s), which cannot be right`);
      continue;
    }
    for (const m of body.matchAll(/node\s+(bot\/[\w./-]+\.mjs)/g)) {
      checked++;
      for (const file of closure(m[1])) {
        if (!listed.has(file)) {
          problems.push(`${where(job)} runs ${m[1]}, which imports ${file}, and its sparse checkout omits it`);
        }
      }
    }
  }
  assert.ok(checked >= 2, `only ${checked} script(s) checked; plugins-ingest.yml's sparse jobs run more than that`);
  assert.equal(problems.join("\n"), "", "a job will die on a module its checkout did not fetch");
});

// B-T0.6 (AV-5, INV-6, OPEN-OPS-6). A dispatch that names a submitter lets
// whoever may dispatch decide whose ownership gets re-proved. The submitter is
// resolved from the release instead, and nothing in the workflows may hand one
// in.
test("no workflow lets a caller name the submitter", () => {
  const offenders = [];
  for (const name of files) {
    read(name).split("\n").forEach((line, i) => {
      // Comments are excluded on purpose: the rule is about what a workflow
      // reads, not about what it says. `ingest.yml` names the field in a comment
      // precisely to record that it is NOT read, and a test that forbade the
      // words would delete the explanation and keep the behaviour.
      if (line.trim().startsWith("#")) return;
      if (/inputs\.submitter|client_payload\.submitter|INPUT_SUBMITTER|DISPATCH_SUBMITTER/.test(line)) {
        offenders.push(`${name}:${i + 1}`);
      }
    });
  }
  assert.equal(offenders.join(", "), "", "a workflow takes the submitter from its caller");
});

// Ops register entry 102 (1). Three workflow steps gate a commit on
// `tools/validate.mjs`, and they are one rule: the tree `main` may hold. Until
// 2026-09-22 two passed `--allow-staging` and the moderation run's gate passed
// nothing — and on that day `main` held ten staging records, so the validator
// exited 1 there on a tree the other two accept, and every moderation commit
// would have stopped at its gates. Nothing compared the three lines.
//
// **The reference is `build-index.yml`'s step**, because it runs on every push
// to `main` and so decides what `main` holds: a gate stricter than it refuses a
// tree `main` already carries, and a gate looser than it lets a bot commit what
// a person's pull request could not land. A step that has a real reason to
// differ declares it below, with the reason, and the declaration itself goes red
// when the step it names stops existing or stops differing that way.
const VALIDATE_REFERENCE = "build-index.yml";
const WRITER_MODERATION_WHY =
  "the moderation run writes a deny, a hold's confirm or cancel, a passkey revocation and an operator revert only " +
  "for an owner's passkey act it verified; `--writer moderation` holds its tree to that (operator-acts design " +
  "§4.6) and asks nothing else, so the tree main may hold is the reference's. operator.yml's and every other " +
  "gate's writer is not the moderation run";
const VALIDATE_DIFFERENCES = Object.freeze({
  // "<file>: <step name>": { flags: ["--flag", ...], why: "..." },
  "plugins-moderation.yml: Every registry rule, over the staged tree": {
    flags: ["--allow-staging", "--writer moderation"], why: WRITER_MODERATION_WHY,
  },
  "plugins-moderation.yml: Commit once, with a Service-Decision: trailer per decision, and push": {
    flags: ["--allow-staging", "--writer moderation"], why: WRITER_MODERATION_WHY,
  },
});

/** The flags `tools/validate.mjs` documents, and which of them take a value, out of its own usage line. */
function validateUsage() {
  const src = fs.readFileSync(path.join(REPO, "tools", "validate.mjs"), "utf8");
  const usage = /usage: node tools\/validate\.mjs ((?:\[--[a-z-]+(?: [A-Z]+)?\] ?)+)/.exec(src);
  assert.ok(usage, "tools/validate.mjs no longer prints a usage line this test can read its flags from");
  const flags = new Map();
  for (const m of usage[1].matchAll(/\[(--[a-z-]+)( [A-Z]+)?\]/g)) flags.set(m[1], Boolean(m[2]));
  assert.ok(flags.has("--allow-staging"), "the usage line lost --allow-staging, so what it is read for has changed");
  return flags;
}

/** Every workflow line that runs `tools/validate.mjs`, with the step it is in and the flags it passes. */
function validateInvocations() {
  const known = validateUsage();
  const out = [];
  for (const file of files) {
    const lines = read(file).split("\n");
    lines.forEach((line, i) => {
      if (line.trim().startsWith("#")) return;
      const m = /\bnode\s+(?:\.\/)?tools\/validate\.mjs\b(.*)$/.exec(line);
      if (!m) return;
      let step = null;
      for (let k = i; k >= 0; k--) {
        const named = /^\s+- name:\s*(.+?)\s*$/.exec(lines[k]);
        if (named) { step = named[1].replace(/^(["'])(.*)\1$/, "$2"); break; }
      }
      const tokens = m[1].trim().split(/\s+/).filter(Boolean);
      const flags = [];
      const unknown = [];
      for (let t = 0; t < tokens.length && tokens[t].startsWith("--"); t++) {
        if (!known.has(tokens[t])) unknown.push(tokens[t]);
        flags.push(known.get(tokens[t]) && t + 1 < tokens.length ? `${tokens[t]} ${tokens[++t]}` : tokens[t]);
      }
      out.push({ file, line: i + 1, step, flags: flags.sort(), unknown, where: `${file}:${i + 1} (step "${step}")` });
    });
  }
  return out;
}

test("every workflow step that gates on tools/validate.mjs passes the same flags, or declares why not", () => {
  const calls = validateInvocations();
  // The floor, counted 2026-09-22: baseline.yml, build-index.yml and
  // plugins-moderation.yml. A loop over fewer is a rule about fewer gates.
  assert.ok(calls.length >= 3,
    `found ${calls.length} workflow line(s) running tools/validate.mjs and there were 3 on 2026-09-22; either a ` +
    `gate was removed — lower this floor in that commit — or the line changed shape and this stopped seeing it`);
  const problems = [];
  for (const c of calls) {
    if (c.unknown.length) problems.push(`${c.where} passes ${c.unknown.join(", ")}, which tools/validate.mjs's usage line does not name`);
  }
  const refs = calls.filter((c) => c.file === VALIDATE_REFERENCE);
  assert.equal(refs.length, 1, `${VALIDATE_REFERENCE} runs tools/validate.mjs ${refs.length} times; the reference is one gate`);
  const want = refs[0].flags.join(" ");
  const used = new Set();
  for (const c of calls) {
    if (c === refs[0]) continue;
    const got = c.flags.join(" ");
    const declared = VALIDATE_DIFFERENCES[`${c.file}: ${c.step}`];
    if (declared) {
      used.add(`${c.file}: ${c.step}`);
      if ([...declared.flags].sort().join(" ") !== got) {
        problems.push(`${c.where} declares the flags [${declared.flags.join(", ")}] and passes [${c.flags.join(", ")}]`);
      }
      if (!String(declared.why ?? "").trim()) problems.push(`${c.where} declares a difference and gives no reason`);
      continue;
    }
    if (got !== want) {
      problems.push(
        `${c.where} runs tools/validate.mjs with [${c.flags.join(", ")}] and ${refs[0].where}, the gate every push ` +
        `to main passes, runs it with [${refs[0].flags.join(", ")}]. A gate stricter than main's refuses a tree main ` +
        `already holds — on 2026-09-22 ten staging records, so every moderation commit stopped there (ops entry ` +
        `102) — and a looser one lands what a pull request could not. Pass the same flags, or declare the ` +
        `difference in VALIDATE_DIFFERENCES with why`,
      );
    }
  }
  for (const key of Object.keys(VALIDATE_DIFFERENCES)) {
    if (!used.has(key)) problems.push(`VALIDATE_DIFFERENCES declares ${key}, and no workflow step by that name runs tools/validate.mjs`);
  }
  assert.equal(problems.join("\n"), "", "the gates on tools/validate.mjs do not agree on what main may hold");
});

// B-T0.3. `bot/publish-apply.mjs` takes `--skip-checks` so its own tests can run
// against a toy repository with no catalogue in it. That flag turns off
// `validate.mjs`, `build-index.mjs --check` and `selftest.mjs` — every rule this
// registry holds a publication to. An escape hatch CI can reach is not an escape
// hatch, it is the behaviour, so the one place it may appear is a test file.
// Contract 6.32.0 (the owner's report; review of #512, M5): the registry's
// own test suite gates pull requests (`registry-selftest`, build-index.yml)
// and never a job that lands a publication, a takedown, a revert or an
// operator act, where one red case would hold every author's work.
// Watched red: the line restored in operator.yml's rules step.
test("no job that pushes to main runs tools/selftest.mjs; build-index.yml's registry-selftest does", () => {
  const offenders = [];
  for (const name of ["operator.yml", "plugins-moderation.yml", "plugins-ingest.yml", "systems-backfill.yml"]) {
    read(name).split("\n").forEach((line, i) => {
      if (line.trim().startsWith("#")) return;
      if (/node\s+(\S*\/)?tools\/selftest\.mjs/.test(line)) offenders.push(`${name}:${i + 1}`);
    });
  }
  assert.deepEqual(offenders, [], "a job that pushes to main runs the registry's own test suite");
  const gate = read("build-index.yml");
  assert.match(gate, /\n {4}name: registry-selftest\n/, "build-index.yml's check job is not named registry-selftest");
  assert.match(gate, /node tools\/selftest\.mjs/, "registry-selftest does not run the selftest");
});

test("no workflow turns the publish path's own checks off", () => {
  const offenders = [];
  for (const name of files) {
    read(name).split("\n").forEach((line, i) => {
      if (line.trim().startsWith("#")) return;
      if (line.includes("--skip-checks") || line.includes("--no-push")) offenders.push(`${name}:${i + 1}`);
    });
  }
  assert.equal(offenders.join(", "), "", "a workflow passes publish-apply.mjs a flag meant for its tests");
});

// B-T0.3. `bot/publish-apply.mjs`'s `record()` writes the step outputs and
// `ingest.yml` reads them as `steps.apply.outputs.*`. Two files, one vocabulary,
// nothing comparing them — so a renamed key would leave the workflow reading an
// empty string, and an empty string is what every one of those reads means
// "nothing happened". That is the failure mode this whole change was about: a
// job that says a publication landed when it did not.
//
// The check is deliberately one-directional. A key the YAML reads and nobody
// writes fails silently and is a defect; a key written and nobody reads is
// information in the step log and is not. The test names the second set rather
// than forbidding it.
test("every step output the workflow reads is one publish-apply writes", () => {
  const applier = fs.readFileSync(path.join(REPO, "bot", "publish-apply.mjs"), "utf8");
  const written = new Set(
    [...applier.matchAll(/`([a-z_]+)=\$\{/g)].map((m) => m[1]),
  );
  assert.ok(written.size >= 4, `record() writes ${written.size} keys; this suite would prove little`);

  // `plugins-ingest.yml` since cutover commit E deleted `ingest.yml`, the file
  // this was written against.
  const ingest = read("plugins-ingest.yml");
  const readKeys = new Set([...ingest.matchAll(/steps\.apply\.outputs\.([a-z_]+)/g)].map((m) => m[1]));
  assert.ok(readKeys.size >= 3, `plugins-ingest.yml reads ${readKeys.size} of them; the publish job lost its outputs`);

  const missing = [...readKeys].filter((k) => !written.has(k));
  assert.equal(
    missing.join(", "),
    "",
    "plugins-ingest.yml reads a step output publish-apply.mjs never writes; it will always be empty",
  );
});

// ─────────────────────────────────────────────────────────────────────────────
// Environment `alerts` (registry plan RC-R1-0; BOT-46, BOT-85).
//
// `alerts` holds the only credential in this repository that reaches a person:
// the registry's own Telegram bot token, the two chat ids, and one whole ping
// URL per dead-man check. BOT-46's rule is that the credential sits in an
// environment admitting only `main`, in jobs that run no submitter code — and
// "no submitter code" is not a property a reviewer can check by reading a job
// once, because the way it stops being true is a step added later.
//
// So the shape is asserted instead: an alert job reads a verdict its own
// workflow computed, sends it, posts a heartbeat, and can do nothing else. It
// cannot write to the repository, cannot mint an OIDC token, cannot pull an
// artifact or a cache (both are bytes another job produced, and a cache is
// bytes a pull request can poison), and cannot read the releases feed.
// ─────────────────────────────────────────────────────────────────────────────

const ALERTS_FORBIDDEN = [
  [/:\s*write\s*$/, "a write permission; an alert job commits nothing and mints no token"],
  [/actions\/download-artifact/, "an artifact download; those are bytes another job produced"],
  [/actions\/cache/, "a cache; a cache is bytes a pull request can poison"],
  [/releases\.atom/, "the releases feed, which is a stranger's bytes"],
  [/secrets\.GITHUB_TOKEN|github\.token/, "the GitHub token"],
  [/^\s+token:\s*\S/, "a `token:` input"],
  [/\.github\/actions\/alert-state/, "R4's cache action; the state reaches an alert job only as a job output"],
];

test("every job in environment `alerts` can do nothing but alert", () => {
  const alertJobs = allJobs().filter(inAlerts);
  // The floor, written before the mutation: with none found, every loop below
  // runs over nothing and the whole section is green about a rule it never
  // applied.
  assert.ok(alertJobs.length >= 1, "no job in environment `alerts` was found; this section would prove nothing");

  const offenders = [];
  for (const job of alertJobs) {
    code(job).forEach((line, i) => {
      for (const [pattern, what] of ALERTS_FORBIDDEN) {
        if (pattern.test(line)) offenders.push(`${job.file}:${job.line + i} (job ${job.job}) holds ${what}`);
      }
    });
  }
  assert.equal(offenders.join("\n"), "", "a job holding the alarm channel's credential can do more than alert");
});

// ── R4 (2026-10-29): the once-per-state memory, and where it may live ──────
//
// About twenty pages an hour across the estate, and Deadline watch's same
// message daily for nine days, because every red run paged. bot/alert.mjs
// pages a state once (e10a6c0); its memory can only live in the Actions cache,
// and a job holding the alarm credential restores none (above). So every
// alert job whose page is a STATE is flanked by two jobs that hold nothing:
// `<job>-state` restores the cache and hands the state on as an output, and
// `<job>-save` saves what the alert job hands back. The alert job takes the
// state only as `needs.<job>-state.outputs.state`.
//
// An EVENT pages every time and is never handed a state. The list is closed:
// a new alert job is a state job unless it is added here with its reason.
const ALERT_EVENTS = new Map([
  ["plugins-ingest.yml/alert", "TRUST-14 and TRUST-32 gate publication on its `delivered_at`: every page is an event"],
  ["plugins-moderation.yml/alert", "MOD-8 alerts every advisory and hold before the push, and gates the push on it"],
  ["alarm-drill.yml/drill", "BOT-86's weekly drill pages every week, and its start signal follows a delivered alarm"],
  ["operator.yml/alert", "each refused operator act is somebody with dispatch access trying; each one pages"],
  // passkey-pins.yml/alert left this list with contract 6.48.0: it sends through its own root sender
  // (tools/lib/passkey-pins-send.mjs), never the alert action, and holds no state.
  ["plugins-moderation.yml/takedown-alert", "TRUST-26 since 6.32.0: every run that takes the day past three withdrawals pages, with the ids a revert names"],
]);
const STATE_SPARSE = [".github/actions/alert-state", "bot/alert.mjs", "bot/lib/alert-verdict.mjs", "bot/lib/alert-checks.mjs", "tools/lib/ids.mjs"];

// Contract 6.32.0 (review of #512, M6): TRUST-26's takedown alarm pages on
// every run that takes the day past three withdrawals — its own event job,
// after the push, and nothing of it rides `settled`, whose once-per-state
// memory would swallow the second page. Watched red: the env line moved back
// into `settled`.
test("TRUST_26's takedown alarm is its own event job after the push, never `settled`'s", () => {
  const jobs = allJobs();
  const own = jobs.find((j) => j.file === "plugins-moderation.yml" && j.job === "takedown-alert");
  assert.ok(own, "plugins-moderation.yml has no takedown-alert job");
  const lines = code(own).join("\n");
  assert.match(lines, /needs: commit\b/);
  assert.match(lines, /ASTRA_TAKEDOWN_ALERT: \$\{\{ needs\.commit\.outputs\.takedown_alert \}\}/);
  assert.match(lines, /needs\.commit\.outputs\.takedown_alert != '\[\]'/, "it runs on a run that withdrew nothing past the alarm");
  assert.doesNotMatch(lines, /^\s+state:\s/m, "an event is handed a state");
  const settled = jobs.find((j) => j.file === "plugins-moderation.yml" && j.job === "settled");
  assert.doesNotMatch(code(settled).join("\n"), /TAKEDOWN_ALERT/, "settled still carries the takedown alarm");
  assert.ok(ALERT_EVENTS.has("plugins-moderation.yml/takedown-alert"));
});

// One alert job reads its state through a step of its own before the alert
// action does: sign.yml's export-alert, whose memory step
// (tools/signer/export-memory.mjs) keeps when export-assert last compared
// anything, in the same signed state, so that a service answering 404 to
// everything raises SIGNER_EXPORT_NOT_COMPARED instead of staying green. The
// state still comes only from `<job>-state`'s output and goes back only to
// `<job>-save`; what the exception allows is that one step between them, by
// file and job, with each line spelled out below.
const STATE_VIA_MEMORY = new Map([
  ["sign.yml/export-alert", "the comparison memory, tools/signer/export-memory.mjs (Phase 2 step 2)"],
]);

test("R4: every alert job but the events takes its state only from a secret-less job's output, and hands it back to one", () => {
  const jobs = allJobs();
  const callers = jobs.filter((j) => code(j).some((l) => /^\s+- uses:\s*\.\/\.github\/actions\/alert\s*$/.test(l)));
  assert.ok(callers.length >= 18, `${callers.length} jobs call the alert action, and 18 did on 2026-10-29; this would prove nothing`);
  const problems = [];
  const keys = new Map();
  for (const ev of ALERT_EVENTS.keys()) {
    if (!callers.some((j) => `${j.file}/${j.job}` === ev)) problems.push(`ALERT_EVENTS names ${ev}, which calls no alert action: a stale exemption`);
  }
  const named = (file, name) => jobs.find((j) => j.file === file && j.job === name);
  for (const job of callers) {
    const id = `${job.file}/${job.job}`;
    const lines = code(job);
    const stateLines = lines.filter((l) => /^\s+state:\s/.test(l));
    if (ALERT_EVENTS.has(id)) {
      if (stateLines.length) problems.push(`${where(job)} is an event (${ALERT_EVENTS.get(id)}) and is handed a state`);
      continue;
    }
    const pre = `${job.job}-state`;
    const post = `${job.job}-save`;
    const viaMemory = STATE_VIA_MEMORY.has(id);
    const wantState = viaMemory ? "state: ${{ steps.memory.outputs.state }}" : `state: \${{ needs.${pre}.outputs.state }}`;
    if (stateLines.length !== 1 || stateLines[0].trim() !== wantState) {
      problems.push(`${where(job)} does not hand the alert action exactly \`${wantState}\`: ${stateLines.map((l) => l.trim()).join(" | ") || "none"}`);
    }
    if (viaMemory) {
      const memoryAt = lines.findIndex((l) => /^\s+id:\s*memory\s*$/.test(l));
      const memory = memoryAt < 0 ? [] : lines.slice(memoryAt, lines.findIndex((l, i) => i > memoryAt && /^\s+- /.test(l)));
      for (const want of [`ASTRA_ALERT_STATE: \${{ needs.${pre}.outputs.state }}`, "run: node tools/signer/export-memory.mjs --verdict verdict.json"]) {
        if (!memory.some((l) => l.trim() === want)) problems.push(`${where(job)}'s memory step does not say \`${want}\``);
      }
    }
    const needs = /^ {4}needs:\s*\[?([^\]\n]+)\]?\s*$/m.exec(lines.join("\n"))?.[1] ?? "";
    if (!needs.split(",").map((n) => n.trim()).includes(pre)) problems.push(`${where(job)} does not wait for ${pre}`);
    const alarmStep = lines.findIndex((l) => /^\s+- uses:\s*\.\/\.github\/actions\/alert\s*$/.test(l));
    const stepId = /^\s+id:\s*(\S+)\s*$/.exec(lines.slice(alarmStep + 1, alarmStep + 3).find((l) => /^\s+id:/.test(l)) ?? "")?.[1];
    const handOn = viaMemory
      ? { next_state: `\${{ steps.${stepId}.outputs.next-state || steps.memory.outputs.state }}`,
        state_changed: `\${{ steps.${stepId}.outputs.state-changed == 'true' || steps.memory.outputs.changed == 'true' }}` }
      : null;
    for (const [out, from] of [["next_state", "next-state"], ["state_changed", "state-changed"]]) {
      const want = handOn ? `${out}: ${handOn[out]}` : `${out}: \${{ steps.${stepId}.outputs.${from} }}`;
      if (!lines.some((l) => l.trim() === want)) {
        problems.push(`${where(job)} does not hand on \`${out}\` from its alert step (\`${stepId}\`)`);
      }
    }
    const key = `${job.file.replace(/\.yml$/, "")}-${job.job}`;
    if (keys.has(key)) problems.push(`${where(job)} shares the state key ${key} with ${keys.get(key)}`);
    keys.set(key, where(job));
    for (const [name, mode, extra] of [
      [pre, "restore", (j) => code(j).some((l) => l.trim() === "state: ${{ steps.state.outputs.state }}")],
      [post, "save", (j) => code(j).some((l) => l.trim() === `state: \${{ needs.${job.job}.outputs.next_state }}`) &&
        condition(j).includes(`needs.${job.job}.outputs.state_changed == 'true'`)],
    ]) {
      const j = named(job.file, name);
      if (!j) { problems.push(`${where(job)} has no \`${name}\` job beside it`); continue; }
      const body = code(j);
      if (inAlerts(j) || body.some((l) => /secrets\.|environment:/.test(l))) problems.push(`${where(j)} holds an environment or a secret; the state jobs hold nothing`);
      if (body.some((l) => /:\s*write\s*$/.test(l))) problems.push(`${where(j)} holds a write permission`);
      if (!body.some((l) => /^\s+- uses:\s*\.\/\.github\/actions\/alert-state\s*$/.test(l))) problems.push(`${where(j)} does not use the alert-state action`);
      if (!body.some((l) => l.trim() === `mode: ${mode}`) || !body.some((l) => l.trim() === `key: ${key}`)) problems.push(`${where(j)} is not \`mode: ${mode}\` under \`key: ${key}\``);
      if (!extra(j)) problems.push(`${where(j)} does not take or hand on the state the way the chain needs`);
      const sparse = body.slice(body.findIndex((l) => /sparse-checkout: \|/.test(l)) + 1).map((l) => l.trim());
      const listed = sparse.slice(0, sparse.findIndex((l) => l.startsWith("sparse-checkout-cone-mode")));
      if (JSON.stringify(listed) !== JSON.stringify(STATE_SPARSE)) problems.push(`${where(j)}'s sparse checkout is not the state action's: ${listed.join(" ")}`);
      if (name === post && !new RegExp(`^ {4}needs:.*\\b${job.job}\\b`, "m").test(body.join("\n"))) problems.push(`${where(j)} does not wait for ${job.job}`);
    }
  }
  assert.equal(problems.join("\n"), "", "R4's memory is not wired as the guard above allows");
});

// Review of #480: the key that signs the state is mapped nowhere but the
// alert jobs that take one — not into the secret-less state/save jobs, not
// into any job outside environment `alerts`, not into the composite actions.
test("R4: the alert state's signing key reaches only the alert jobs that take a state", () => {
  const key = stateAlertsSecrets()[0];
  const holders = allJobs().filter((j) => code(j).some((l) => new RegExp(`secrets\\.${key}\\b`, "i").test(l)));
  assert.ok(holders.length >= 14, `${holders.length} jobs map ${key}; 14 state alert jobs did on 2026-10-29`);
  const wrong = holders.filter((j) => !inAlerts(j) || /-(state|save)$/.test(j.job) || ALERT_EVENTS.has(`${j.file}/${j.job}`));
  assert.deepEqual(wrong.map(where), [], `${key} is mapped into a job that takes no state or holds no alarm credential`);
  for (const rel of [".github/actions/alert/action.yml", ".github/actions/alert-state/action.yml"]) {
    const lines = fs.readFileSync(path.join(REPO, rel), "utf8").split("\n").filter((l) => !l.trim().startsWith("#"));
    assert.deepEqual(lines.filter((l) => /\$\{\{[^}]*secrets\./.test(l)), [], `${rel} reads a secret itself`);
  }
});

test("the alert-state action holds no secret and sends nothing", () => {
  const src = fs.readFileSync(path.join(REPO, ".github", "actions", "alert-state", "action.yml"), "utf8");
  const lines = src.split("\n").filter((l) => !l.trim().startsWith("#"));
  for (const bad of [/secrets\./, /github\.token/, /ASTRA_ALERT_(TELEGRAM_TOKEN|CHAT_ID|COPY_CHAT_ID|OWNER_CHAT_ID)/, /ASTRA_DEADMAN_URL_/, /--verdict/, /heartbeat/]) {
    assert.equal(lines.filter((l) => bad.test(l)).join("\n"), "", `the alert-state action reaches for ${bad}`);
  }
});

test("the alert-state action's save is looked up under its own key, and a save the cache refused is red (2026-12-15)", () => {
  const src = fs.readFileSync(path.join(REPO, ".github", "actions", "alert-state", "action.yml"), "utf8");
  const block = (name) => {
    const i = src.indexOf(`    - name: ${name}\n`);
    assert.ok(i >= 0, `the alert-state action has no step ${JSON.stringify(name)}`);
    const rest = src.slice(i + 1);
    const j = rest.search(/\n\n {4}(#|- name:)/);
    return j < 0 ? rest : rest.slice(0, j);
  };
  const save = block("Save it under a new key");
  const look = block("Was it saved?");
  const red = block("A save the cache refused is red");
  const keyOf = (b) => /\n\s+key: (.+)\n/.exec(`${b}\n`)?.[1];
  assert.ok(keyOf(save), "the save names its key");
  assert.equal(keyOf(look), keyOf(save), "the lookup asks for the key the save wrote");
  assert.match(look, /uses: actions\/cache\/restore@[0-9a-f]{40} /);
  assert.match(look, /lookup-only: true/, "a lookup, not a restore that would overwrite the file just saved");
  assert.match(look, /if: inputs\.mode == 'save' && steps\.write\.outputs\.saved == 'true'/);
  assert.doesNotMatch(look, /continue-on-error/);
  assert.match(red, /if: inputs\.mode == 'save' && steps\.write\.outputs\.saved == 'true' && steps\.saved\.outputs\.cache-hit != 'true'/);
  assert.match(red, /::error::[^\n]*\n\s+exit 1/);
  assert.ok(src.indexOf("    - name: Save it under a new key") < src.indexOf("    - name: Was it saved?") && src.indexOf("    - name: Was it saved?") < src.indexOf("    - name: A save the cache refused is red"), "save, then look, then judge");
});

// ── Which ping URLs an alert job may map ────────────────────────────────────
//
// **Its own, and the table says whose each one is (sprint lane S19,
// 2026-09-25).** Until then the test below had this title and checked only
// that each secret a job mapped was one environment `alerts` holds. Every
// registry ping URL is one, so the "not its own" half asked nothing. Lane S17
// mapped `ASTRA_DEADMAN_URL_SIGNER` into the coverage canary's alert job on
// 2026-09-25 and the test stayed green.
//
// "Own" is the `workflow` key on each registry row of `CHECKS`
// (bot/lib/alert-checks.mjs), and not the job's own `check:`. Ownership read
// off the job moves with the job. A poster re-pointed at another workflow's
// check, with that check's URL mapped beside it, would then be its own
// evidence, and every test in this section would pass it. So the row and the
// workflow are two statements of who posts where, and the two tests below hold
// them to agree in both directions.
//
// An alert job maps exactly: the channel's secrets, and, for each check it
// posts to through the alert action (`check:`, `ack-check:`) whose row names
// its file, that row's secret for each of its `signals` (so `_START` where the
// row has one). A job in the same workflow that posts nothing maps no ping URL.
// It has no use for one, and one mapped there is reach and nothing else.
//
// The one exception is RC-R1-0's reach step in `reach-assertion.yml`, which
// maps every registry ping URL because checking each one is its job.
// `bot/tests/alert.test.mjs` holds that step to exactly `credentials()` and the
// rest of its file to none. Here the exception is that step and nothing more:
// found by the anchor that test reads, in that file only, so the same step
// copied into another workflow is not exempt. Inside it every other clause
// still applies.
//
// Two ways past a regex over `secrets.NAME` are closed here too. GitHub
// resolves a secret's name case-insensitively ("Are case insensitive when
// referenced", its secrets reference, read 2026-09-25), so
// `secrets.astra_deadman_url_signer` is the signer's URL and is read as that.
// And `secrets['NAME']` (documented index syntax) or `toJSON(secrets)` names
// no secret this test can read, so in an alert job it is refused outright.

/** The one workflow holding the one step allowed every registry ping URL. */
const REACH_WORKFLOW = "reach-assertion.yml";

/**
 * The indexes into `job.body` of RC-R1-0's reach step, or an empty set. The
 * step is the list item that carries `id: reach` and runs `node
 * tools/reach-assertion.mjs --out verdict.json` (the anchor
 * `bot/tests/alert.test.mjs` reads), from its `- ` line to the next line
 * indented no deeper than that dash. Empty for every job outside
 * `REACH_WORKFLOW`.
 */
function reachStepLines(job) {
  const out = new Set();
  if (job.file !== REACH_WORKFLOW) return out;
  for (let i = 0; i < job.body.length; i++) {
    const dash = /^( +)- /.exec(job.body[i]);
    if (!dash) continue;
    const indent = dash[1].length;
    let end = i + 1;
    while (end < job.body.length && (job.body[end].trim() === "" || job.body[end].search(/\S/) > indent)) end++;
    const step = job.body.slice(i, end);
    const key = (k, v) => new RegExp(`^ {${indent + 2}}${k}:\\s*${v}\\s*$`);
    if (step.some((l) => key("id", "reach").test(l)) &&
      step.some((l) => key("run", "node tools/reach-assertion\\.mjs --out verdict\\.json").test(l))) {
      for (let k = i; k < end; k++) out.add(k);
    }
  }
  return out;
}

test("an `alerts` job maps the channel's secrets and no ping URL that is not its own", () => {
  // An environment secret is not ambient: a job reads one only where it names
  // it. That makes the `env:` block of an alert job an exact statement of what
  // that job can reach, and the statement has to be the minimum. A job that
  // mapped a second check's URL would be a job whose compromise silences a
  // check it never posts to — which is attack M-5 one level down from the base
  // URL this estate refused, and the reason `ASTRA_DEADMAN_URL_*` is one
  // secret per check rather than one per repository.
  //
  // The optional copy chat is mapped like the required two. Optional means the
  // environment may lack it, not that a job may: an environment secret reaches
  // only the jobs that name it, so a copy chat the owner sets later would reach
  // the jobs that map it and silently skip the rest.
  const known = new Set([...alertsEnvironmentSecrets(), ...optionalAlertsSecrets()]);
  assert.ok(CHANNEL_SECRETS.length >= 3 && CHANNEL_SECRETS.every((s) => known.has(s)),
    `bot/alert.mjs names channel secrets (${CHANNEL_SECRETS.join(", ")}) that bot/lib/alert-checks.mjs does not ` +
    "list as required or optional, so this test would refuse the env: block that maps them");

  /** Every registry ping URL: its secret → the row and the signal it addresses. */
  const pingUrls = new Map();
  for (const row of CHECKS) {
    if (row.party !== "registry") continue;
    for (const signal of row.signals) pingUrls.set(secretName(row.name, signal), { row, signal });
  }
  assert.ok(pingUrls.size >= 10, `only ${pingUrls.size} registry ping URL(s); the table this reads has shrunk`);

  const problems = [];
  let reachSteps = 0;
  let ownMapped = 0;
  for (const job of allJobs().filter(inAlerts)) {
    const reach = reachStepLines(job);
    if (reach.size > 0) reachSteps++;

    // The ping URLs this job may map: the rows it posts to that name its file.
    const posts = alertPosts(job);
    const mine = new Set();
    for (const name of posts ? [...posts.main, ...posts.ack] : []) {
      const row = CHECKS.find((c) => c.name === name);
      // A post to no registry row is the next test's to name.
      if (!row || row.party !== "registry") continue;
      if (row.workflow !== job.file) {
        problems.push(
          `${where(job)} posts to ${name}, and its row in bot/lib/alert-checks.mjs says ` +
          `${row.workflow ? `.github/workflows/${row.workflow}` : "no workflow"} does. A job may post to, and map the ` +
          `URL of, only a check whose row names its own file; change the row with the poster, in the same commit, ` +
          `or post to this workflow's own check`,
        );
        continue;
      }
      for (const signal of row.signals) mine.add(secretName(name, signal));
    }

    const named = new Set();
    job.body.forEach((line, i) => {
      if (line.trim().startsWith("#")) return;
      const at = `${job.file}:${job.line + i} (job ${job.job})`;
      for (const [, expr] of line.matchAll(/\$\{\{(.*?)\}\}/g)) {
        if (/\bsecrets\b(?!\.[A-Za-z0-9_])/.test(expr)) {
          problems.push(
            `${at} reads \`secrets\` other than as secrets.NAME (\`\${{${expr}}}\`). An index or the whole object ` +
            `names no secret this test can read, and in environment \`alerts\` the whole object is every ping URL`,
          );
        }
      }
      for (const [, raw] of line.matchAll(/\bsecrets\.([A-Za-z0-9_]+)/g)) {
        const secret = raw.toUpperCase();
        named.add(secret);
        const ping = pingUrls.get(secret);
        if (!ping) continue;
        if (mine.has(secret)) { ownMapped++; continue; }
        if (reach.has(i)) continue;
        const what = ping.signal === "success" ? ping.row.name : `${ping.row.name}'s ${ping.signal} signal`;
        problems.push(ping.row.workflow === job.file
          ? `${at} maps ${secret}, the ping URL of ${what}, a check of this workflow that this job does not post ` +
            `to. It has no use for the URL, and holding it is the reach to silence that check`
          : `${at} maps ${secret}, the ping URL of ${what}, which ` +
            `${ping.row.workflow ? `.github/workflows/${ping.row.workflow}` : "no workflow"} posts to ` +
            `(bot/lib/alert-checks.mjs). A compromise of this job could post it and silence a check this job never ` +
            `posts to: attack M-5, one level down`);
      }
    });

    for (const secret of CHANNEL_SECRETS) {
      if (!named.has(secret)) {
        // This used to be caught twice — here, and by every run of the job
        // going red. Since 2026-09-19 it is caught only here: an alert job
        // that maps NONE of the three is indistinguishable, from inside the
        // job, from the repository before §2.12's R1 act, and the action
        // reports that state and stays green. So a forgotten `env:` block is
        // now a silent alert job that pages nobody, and this assertion is the
        // whole of what stands between the two.
        problems.push(
          `${where(job)} never maps ${secret}, so that secret cannot reach it: an environment secret is not ` +
          `ambient. A job mapping none of the three looks exactly like a repository whose owner has not created ` +
          `the channel yet, which the alert action reports and does NOT fail on — so nothing but this line is ` +
          `between a forgotten env: block and an alert job that is green and pages nobody`,
        );
      }
    }
    // R4's signing key: only in an alert job that takes a state, which the
    // R4 test below names by its `state:` input. Anywhere else it is reach.
    // `ASTRA_ALERT_STATE:` is the one job in STATE_VIA_MEMORY, whose memory
    // step takes the state before the alert action does (the R4 test holds it).
    const stateKeyName = STATE_VIA_MEMORY.has(`${job.file}/${job.job}`) ? "ASTRA_ALERT_STATE" : "state";
    const takesState = code(job).some((l) => new RegExp(`^\\s+${stateKeyName}:\\s*\\$\\{\\{\\s*needs\\.[A-Za-z0-9_-]+-state\\.outputs\\.state\\s*\\}\\}`).test(l));
    for (const secret of stateAlertsSecrets()) {
      if (named.has(secret) && !takesState) problems.push(`${where(job)} maps ${secret} and takes no alert state; the key signs a state, and holding it without one is reach`);
      if (!named.has(secret) && takesState) problems.push(`${where(job)} takes an alert state and does not map ${secret}, so the state is never trusted and every red pages`);
    }
    for (const secret of named) {
      if (!known.has(secret) && !stateAlertsSecrets().includes(secret)) {
        problems.push(`${where(job)} maps ${secret}, which is not a secret environment \`alerts\` holds`);
      }
    }
  }
  // Floors, written before the mutations. The exception is found by an
  // anchor, which must match exactly once, and it is asked first: a step that
  // moved, or a file that was renamed, is named as that rather than as every
  // registry URL reported foreign. The vacuity floor is asked last, so a table
  // that lost every `workflow` is reported row by row.
  assert.equal(reachSteps, 1,
    `RC-R1-0's reach step was found in ${reachSteps} alert job(s) of ${REACH_WORKFLOW}, not exactly one. ` +
    "bot/tests/alert.test.mjs reads the same anchor; move REACH_WORKFLOW and this anchor with the step");
  assert.equal(problems.join("\n"), "", "an alert job's credentials are not the ones it needs, or are more");
  assert.ok(ownMapped >= 1, "no alert job maps a ping URL of its own; this rule would be read off nothing");
});

test("every registry check names the workflow that posts to it, and no other party's check names one", () => {
  // The other half of the agreement above. That test holds every post and
  // every mapped URL to the row's `workflow`; this one holds the row to the
  // workflows, so a row naming the wrong file is red here even where no job
  // has moved. `null` is a registry row whose poster has not landed: nothing
  // may post to it or map its URL but the reach step, which is the state the
  // table's other rules already allow such a row.
  const posters = new Map();
  for (const job of allJobs()) {
    const posts = alertPosts(job);
    if (!posts) continue;
    for (const name of [...posts.main, ...posts.ack]) {
      if (!posters.has(name)) posters.set(name, []);
      posters.get(name).push(job);
    }
  }
  const problems = [];
  let named = 0;
  for (const row of CHECKS) {
    if (row.party !== "registry") {
      if (Object.hasOwn(row, "workflow")) {
        problems.push(
          `${row.name} is posted to by ${row.party}, not by this repository, and names workflow ` +
          `${JSON.stringify(row.workflow)}. No workflow here may hold its URL (attack M-5), so none is its own`,
        );
      }
      continue;
    }
    if (!Object.hasOwn(row, "workflow")) {
      problems.push(`${row.name} is a registry check and names no \`workflow\`, so no alert job may map its ping URL`);
      continue;
    }
    const found = posters.get(row.name) ?? [];
    if (row.workflow === null) {
      if (found.length) problems.push(`${row.name} names no workflow, and ${found.map(where).join(", ")} posts to it`);
      continue;
    }
    if (typeof row.workflow !== "string" || !files.includes(row.workflow)) {
      problems.push(`${row.name} names workflow ${JSON.stringify(row.workflow)}, which is not a file in .github/workflows/`);
      continue;
    }
    named++;
    if (!found.some((job) => job.file === row.workflow)) {
      problems.push(
        `${row.name} names ${row.workflow}, and nothing in it posts to ${row.name}` +
        (found.length ? `; ${found.map(where).join(", ")} does` : ""),
      );
    }
    // The row's prose says who posts too, on every row but one. A key and a
    // sentence in one row that disagree are a row nobody can trust either half of.
    for (const [, file] of String(row.source ?? "").matchAll(/\.github\/workflows\/([A-Za-z0-9._-]+\.ya?ml)/g)) {
      if (file !== row.workflow) {
        problems.push(`${row.name}'s source names .github/workflows/${file}, and its \`workflow\` is ${row.workflow}`);
      }
    }
  }
  assert.equal(problems.join("\n"), "", "the table and the workflows disagree about who posts to a registry check");
  assert.ok(named >= 10, `only ${named} registry check(s) name a workflow; the table this reads has shrunk`);
});

/**
 * The receiver checks a job posts to through `.github/actions/alert`, or null
 * when the job does not call it: `check:` (BOT-85's heartbeat) and `ack-check:`
 * (BOT-86's start signal). Those two inputs are the only way anything in
 * `.github/workflows/` reaches `bot/heartbeat.mjs` (the action's two
 * `node bot/heartbeat.mjs --check` lines). A `--check <name>` on another
 * script is not a poster: it names the verdict's subject, and
 * `plugins-moderation.yml`'s `alert` job carries `--check moderation-run`
 * beside a `no-heartbeat-because`.
 *
 * One definition, read by the two tests below — which checks a job reaches,
 * and which checks are armed — so they cannot disagree about what a poster is.
 */
function alertPosts(job) {
  const body = code(job).join("\n");
  if (!/uses:\s*\.\/\.github\/actions\/alert\s*$/m.test(body)) return null;
  return {
    main: [...body.matchAll(/^\s+check:\s*([a-z0-9-]+)\s*$/gm)].map((m) => m[1]),
    ack: [...body.matchAll(/^\s+ack-check:\s*([a-z0-9-]+)\s*$/gm)].map((m) => m[1]),
  };
}

test("every job that calls the alert action is in `alerts` and names checks that exist", () => {
  const registryChecks = new Set(CHECKS.filter((c) => c.party === "registry").map((c) => c.name));
  const problems = [];
  let callers = 0;
  for (const job of allJobs()) {
    const posts = alertPosts(job);
    if (!posts) continue;
    const body = code(job).join("\n");
    callers++;
    // Without the environment the three secrets are simply absent, every run
    // is red, and the reason is a line nobody wrote rather than a line
    // somebody deleted.
    if (!inAlerts(job)) problems.push(`${where(job)} calls the alert action outside environment \`alerts\``);
    const named = new Set([...body.matchAll(/secrets\.([A-Z0-9_]+)/g)].map((m) => m[1]));
    // `ack-check` is counted for the secrets it needs and NOT for the rule
    // below. They are different questions: BOT-86's start signal says an alarm
    // went out, and a BOT-85 heartbeat says this job ran. Counting them
    // together is how the first version of this passed with the drill's own
    // `check:` deleted — the job still "named a check", and the one workflow
    // whose silence nothing else watches would have posted no heartbeat at
    // all.
    const main = posts.main.map((check) => [check, ["success"]]);
    const wants = [...main, ...posts.ack.map((check) => [check, ["success", "start"]])];
    // Exactly one of a check and a reason there is none. An alert job that
    // posts no heartbeat is invisible — the receiver has nothing to be silent
    // about — so the omission is a sentence somebody wrote, not an empty
    // input.
    //
    // **AND A SENTENCE SOMEBODY WROTE IS THE WHOLE TEST, WHICH IS THE DEFECT.**
    // The regex below checks that the field is NON-EMPTY. `ingest.yml` carried
    // a sentence in it for eight weeks in which every clause named a different
    // file — BOT-51 is `plugins-ingest.yml`, not this workflow — and because
    // the sentence existed, **this guard went green on it**. The false claim
    // was not merely unhelpful: it was the thing that turned the check green,
    // and so the thing that stopped anybody looking, on the workflow that
    // publishes every delayed release.
    //
    // The general form, which is why this comment is long: **a free-text field
    // that satisfies a structural check is a place where a claim of coverage
    // buys silence.** Measured and displaced 2026-09-22 by
    // `tools/coverage/drain-age.mjs` (PR #160). The facts a real check would
    // need are all in this tree: compare each `no-heartbeat-because` against
    // `CHECKS`'s sources and against the workflow's own cron.
    const excused = /^\s+no-heartbeat-because:\s*\S/m.test(body);
    if (main.length === 0 && !excused) {
      problems.push(`${where(job)} calls the alert action and names neither a receiver check nor a reason it posts none`);
    }
    if (main.length > 0 && excused) {
      problems.push(`${where(job)} names a receiver check and a reason it posts no heartbeat; it can mean only one`);
    }
    for (const [check, signals] of wants) {
      if (!registryChecks.has(check)) {
        problems.push(`${where(job)} posts to ${check}, which bot/lib/alert-checks.mjs does not list as this repository's`);
        continue;
      }
      for (const signal of signals) {
        const secret = secretName(check, signal);
        // A check not created on the receiver has no URL to map (`created: false`).
        if (CHECKS.find((c) => c.name === check)?.created === false) continue;
        if (!named.has(secret)) problems.push(`${where(job)} posts ${signal} to ${check} and never maps ${secret}`);
      }
    }
  }
  assert.ok(callers >= 1, "nothing calls the alert action; this check would prove nothing");
  assert.equal(problems.join("\n"), "", "an alert job cannot reach the check it says it posts to");
});

// ─────────────────────────────────────────────────────────────────────────────
// Which registry receiver checks are created ARMED (dev/couplings.md entry 25).
//
// The rule is the one written above `CHECKS` in `bot/lib/alert-checks.mjs`,
// decided 2026-09-22 by the coordinator session: a registry check is armed at
// creation only if a poster for it runs on a live trigger in this repository
// today; otherwise it is created disarmed and arms at its first heartbeat.
//
// It replaces `bot/tests/alert.test.mjs`'s "no registry check is created
// disarmed", which asserted every row armed with the failure message "has a
// poster in this repository" — false for five checks, one of them with a
// poster that only a dispatch runs. A hand list would be the same sentence
// again, so both sides are computed: the posters from the workflow files
// (`alertPosts`), the arming from the table.
//
// **A live trigger means an uncommented `schedule:` with at least one
// uncommented `- cron:` under it, and nothing else counts.** A dead-man bound
// is a multiple of an interval, and only a schedule gives a poster one.
// `push`, `pull_request`, `workflow_run`, `issues` and `repository_dispatch`
// post when something happens, so a quiet week under them is silence that is
// not an outage — arming on them would page falsely, which is the failure the
// rule exists to stop. `workflow_dispatch` is a person. On 2026-09-22 every
// poster workflow with any of those triggers also has a live cron, except
// `plugins-moderation.yml`, which has only `workflow_dispatch`, so the choice
// changes no row today.
//
// **Armed means `created_disarmed: false`, or an `armed_at` recorded.** A check
// created disarmed and armed later at its first post is armed, and
// `tableProblems` refuses an `armed_at` on a check that was never disarmed —
// so a rule reading only `created_disarmed` would demand erasing the record of
// an arming to go green.
//
// Red in both directions, by name:
//   * armed with no live poster — it can only page falsely, from the day the
//     owner creates the receiver (R1);
//   * disarmed with a live poster — a poster that runs and fails before its
//     first successful post never arms it, and its silence pages nobody.
//     **R3's open commit is the first this stops:** it un-comments
//     `plugins-moderation.yml`'s schedule, and this is red on `moderation-run`
//     until the same commit arms its row.
//
// NOT derived, and each is a way a "live" poster can still post nothing: a
// job or step `if:` that excludes scheduled runs, a `needs:` on a job the
// schedule skips (every poster job here runs on `always()` today, measured
// 2026-09-22), an earlier step that always fails, and a channel the owner has
// not created (the action then posts no heartbeat at all, by design).

/**
 * A workflow's schedule as GitHub reads it: the `- cron:` items under the
 * `schedule:` key of the top-level `on:` block, split into the ones that are
 * live and the ones commented out (a commented item, or any item under a
 * commented `schedule:`). No `on:` block this can read, or an inline `on: […]`,
 * means no schedule — the direction that turns an armed check red, loudly.
 */
function scheduleOf(file) {
  const lines = read(file).split("\n");
  const out = { live: [], commented: [] };
  const on = lines.findIndex((l) => /^on:\s*(#.*)?$/.test(l));
  if (on < 0) return out;
  let key = null;
  for (let i = on + 1; i < lines.length; i++) {
    const line = lines[i];
    if (/^\S/.test(line) && !line.startsWith("#")) break;
    const live = /^ {2}([a-z_]+):/.exec(line);
    if (live) { key = live[1]; continue; }
    const dead = /^ {2}#\s*([a-z_]+):\s*$/.exec(line);
    if (dead) { key = `#${dead[1]}`; continue; }
    const cron = /^\s*(#\s*)?-\s*cron:\s*(.+?)\s*$/.exec(line);
    if (!cron || (key !== "schedule" && key !== "#schedule")) continue;
    const item = { file, line: i + 1, expr: cron[2].replace(/^['"]|['"]$/g, "") };
    (key === "schedule" && !cron[1] ? out.live : out.commented).push(item);
  }
  return out;
}

test("a registry check is armed exactly when a workflow here posts to it on a live schedule", () => {
  const registry = CHECKS.filter((c) => c.party === "registry");
  assert.ok(registry.length >= 10, `only ${registry.length} registry checks; the table this reads has shrunk`);

  /** check name → every job that posts to it, with its workflow's schedule */
  const posters = new Map();
  for (const job of allJobs()) {
    const posts = alertPosts(job);
    if (!posts) continue;
    const schedule = scheduleOf(job.file);
    for (const check of [...posts.main, ...posts.ack]) {
      if (!posters.has(check)) posters.set(check, []);
      posters.get(check).push({ job, schedule });
    }
  }
  // The floor, before the rule: a parse that found no live schedule anywhere
  // would call every check poster-less, and the answer to that would be to
  // disarm the whole table.
  const liveAnywhere = [...posters.values()].flat().filter((p) => p.schedule.live.length > 0);
  assert.ok(liveAnywhere.length >= 1, "no poster was found on a live schedule; this rule would be read off nothing");

  const problems = [];
  for (const check of registry) {
    const found = posters.get(check.name) ?? [];
    const live = found.filter((p) => p.schedule.live.length > 0);
    const armed = check.created_disarmed === false || check.armed_at !== null;
    const how = check.created_disarmed === false ? "created armed" : `armed at ${check.armed_at}`;
    if (armed && live.length === 0) {
      const why = found.length === 0
        ? "nothing in .github/workflows/ calls the alert action with it"
        : found.map(({ job, schedule }) => `${where(job)} posts to it, and its workflow has no live schedule` +
          (schedule.commented.length
            ? ` (commented out: ${schedule.commented.map((c) => `'${c.expr}' at ${c.file}:${c.line}`).join(", ")})`
            : "")).join("; ");
      problems.push(
        `${check.name} is ${how}, and no workflow in this repository posts to it on a live schedule: ${why}. ` +
        `Armed with nothing running to feed it, it can only page falsely, and it starts on the day the owner ` +
        `creates the receiver (R1). Set \`created_disarmed: true\` in bot/lib/alert-checks.mjs; it arms at its ` +
        `first heartbeat.`,
      );
    }
    if (check.created === false && live.length > 0) {
      problems.push(
        `${check.name} is \`created: false\` (not on the receiver) and a poster for it has a live schedule. The ` +
        "commit that uncomments the cron flips `created` in bot/lib/alert-checks.mjs in the same change.",
      );
    }
    if (!armed && live.length > 0) {
      const at = live.map(({ job, schedule }) =>
        `${where(job)} on '${schedule.live[0].expr}' (${schedule.live[0].file}:${schedule.live[0].line})`).join("; ");
      problems.push(
        `${check.name} is created disarmed with no arming recorded, and a poster for it runs on a live schedule: ` +
        `${at}. A poster that runs and fails before its first successful post never arms it, and its silence ` +
        `pages nobody. Arm its row in bot/lib/alert-checks.mjs in this same commit: \`created_disarmed: false\` ` +
        `(before the receiver exists), or the \`armed_at\` of the first post that armed it. R3's open commit, ` +
        `un-commenting plugins-moderation.yml's schedule, is the first commit this stops, on moderation-run.`,
      );
    }
  }
  assert.equal(problems.join("\n"), "", "a registry receiver check's arming disagrees with whether anything posts to it");
});

test("the alert action itself reaches for nothing an `alerts` job may not hold", () => {
  // The composite action runs INSIDE those jobs, so a step added here has
  // every permission the job has. It is also in TRUST-31's hashed set (§2.4)
  // precisely because it outputs the `delivered_at` TRUST-32 gates publication
  // on, and a change to it that did not return bot calls to shadow is what
  // that set exists to prevent.
  const file = path.join(REPO, ".github", "actions", "alert", "action.yml");
  const src = fs.readFileSync(file, "utf8");
  const offenders = [];
  src.split("\n").forEach((line, i) => {
    if (line.trim().startsWith("#")) return;
    for (const [pattern, what] of ALERTS_FORBIDDEN) {
      if (pattern.test(line)) offenders.push(`.github/actions/alert/action.yml:${i + 1} holds ${what}`);
    }
  });
  assert.equal(offenders.join("\n"), "", "the step every alert job calls can do more than alert");

  // The order that makes the two paths to a person independent. If the
  // heartbeat went first, a job that then could not deliver its alarm would
  // already have told the receiver everything was fine.
  //
  // Keyed on the EXACT line that posts the caller's own check, and asserted to
  // appear once. The first spelling of this looked for the last occurrence of
  // `node bot/heartbeat.mjs --check` and was beaten by the mutation it was
  // written for: moving that step to the top leaves BOT-86's `--signal start`
  // line, which is also a heartbeat call and also sits after the alarm, as the
  // last match. Green, with the heartbeat first.
  const BEAT = 'node bot/heartbeat.mjs --check "$ASTRA_ALERT_CHECK"';
  assert.equal(src.split(BEAT).length - 1, 1,
    "the step that posts this check's heartbeat is not in this file exactly once, so the order below is being " +
    "read off the wrong line");
  const alarmAt = src.indexOf("node bot/alert.mjs --verdict");
  assert.ok(alarmAt > 0, "nothing in the alert action sends an alarm");
  assert.ok(src.indexOf(BEAT) > alarmAt,
    "BOT-85's heartbeat must be posted after the alarm, so a channel that is broken takes the receiver's path " +
    "down with it instead of certifying a run that paged nobody");
});

// ─────────────────────────────────────────────────────────────────────────────
// "Never configured yet" is not "configured and broken" (2026-09-19).
//
// The alert action treats the absence of EVERY channel secret as the
// repository before §2.12's R1 act: it says so once, loudly, sets `configured`
// to `false`, sends nothing, posts no heartbeat and does not fail. Anything
// else — one secret present and two gone, a Bot API refusal, a 2xx with no
// `result.date` — is red, unweakened.
//
// Three things have to hold together for that to be an improvement rather than
// a mute button, and each is a separate mutation:
//
//   * the derivation covers every channel secret `bot/alert.mjs` names,
//     required and optional. One added there and not here means a channel
//     holding only that one reads as "never created" and goes quiet;
//   * the alarm and the heartbeat are actually skipped in that state, and
//     `--check-credentials` still runs in every other, so the refusals in
//     `bot/alert.mjs` are reached exactly as before;
//   * `alarm-drill.yml` is RED while `configured` is not `true`. Delete that
//     and the state is visible nowhere — which is the failure the noise was
//     protecting against, arrived at from the other side.
// ─────────────────────────────────────────────────────────────────────────────

const ACTION = path.join(REPO, ".github", "actions", "alert", "action.yml");

/** A step list from a `steps:` block, line-oriented like everything else here. */
function stepsOf(lines) {
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s+- (name|uses):/.test(lines[i])) continue;
    let end = i + 1;
    while (end < lines.length && !/^\s+- (name|uses):/.test(lines[end])) end++;
    out.push({ line: i + 1, body: lines.slice(i, end) });
    i = end - 1;
  }
  return out;
}

const GUARD = "steps.channel.outputs.configured == 'true'";

test("the unconfigured state is derived from every channel secret bot/alert.mjs names, and from nothing else", () => {
  const src = fs.readFileSync(ACTION, "utf8");
  const loop = /\n\s*for name in ([A-Z0-9_ ]+); do\n/.exec(src);
  assert.ok(loop,
    "the alert action no longer counts the channel secrets by name, so nothing here can say what it treats as " +
    "an unconfigured channel");
  assert.deepEqual(
    loop[1].trim().split(/\s+/).sort(),
    [...CHANNEL_SECRETS].sort(),
    "the action decides `never configured` over a different set of secrets than bot/alert.mjs names: a " +
    "channel holding only the secret this loop has never heard of would read as a repository whose owner has " +
    "not acted yet, and go quiet",
  );

  // No switch. The state is the absence of all three, and a repository that
  // can declare it can be told to stop alarming for a reason that outlives
  // whoever had it.
  const inputs = src.slice(src.indexOf("\ninputs:"), src.indexOf("\noutputs:"));
  assert.equal(
    [...inputs.matchAll(/^ {2}([a-z0-9-]+):$/gm)].map((m) => m[1]).sort().join(" "),
    "ack-check check no-heartbeat-because state state-saves verdict",
    "an input was added to the alert action; if it can turn the alarm off, the unconfigured state stopped being " +
    "derived and became declared. (`state`, R4's memory, quiets only a red state paged in the last 24 hours, and " +
    "`state-saves: false` quiets only the repeat and the \"resolved\" of a run that cannot save that memory, never " +
    "a first red or a new code or id; bot/tests/alert.test.mjs holds both to that, and neither says anything about " +
    "whether the channel exists.)",
  );
});

test("no alarm and no heartbeat go out while the channel does not exist, and the refusals are otherwise untouched", () => {
  const lines = fs.readFileSync(ACTION, "utf8").split("\n");
  const steps = stepsOf(lines.slice(lines.findIndex((l) => /^\s+steps:\s*$/.test(l))));
  const find = (needle) => steps.find((s) => s.body.some((l) => !l.trim().startsWith("#") && l.includes(needle)));

  const channel = find("node bot/alert.mjs --check-credentials");
  assert.ok(channel, "nothing in the alert action asks bot/alert.mjs whether the channel is whole");
  assert.equal(channel.body.find((l) => /^\s+id:\s*channel\s*$/.test(l)) !== undefined, true,
    "the step that classifies the channel is not `id: channel`, so the guards below name a step that is gone");
  assert.equal(channel.body.some((l) => /^\s+if:/.test(l)), false,
    "the step that asks whether a channel exists is itself conditional; on the run where the condition is false " +
    "nothing asks the question at all");

  for (const [needle, what] of [
    ["node bot/alert.mjs --verdict", "the alarm"],
    ['node bot/heartbeat.mjs --check "$ASTRA_ALERT_CHECK"', "BOT-85's heartbeat"],
  ]) {
    const step = find(needle);
    assert.ok(step, `${what} is no longer in the alert action`);
    const guard = step.body.find((l) => /^\s+if:/.test(l));
    assert.equal(guard?.trim(), `if: ${GUARD}`,
      `${what} is not guarded on the channel existing. Unguarded, every alert job is red again on a state with ` +
      `a named owner act in front of it; guarded on anything but this, it is a switch`);
  }

  // The output the drill reads, sourced from the step that sets it. Deleted,
  // `steps.alert.outputs.configured` is empty everywhere, the drill is red for
  // ever and the reason a reader finds is the wrong one.
  assert.match(fs.readFileSync(ACTION, "utf8"),
    /\n\s*configured:\n[\s\S]*?value: \$\{\{ steps\.channel\.outputs\.configured \}\}/,
    "the alert action declares no `configured` output from the step that decides it");
});

test("the weekly drill is red while the channel does not exist", () => {
  const lines = read("alarm-drill.yml").split("\n");
  const steps = stepsOf(lines);
  const caller = steps.find((s) => s.body.some((l) => /uses:\s*\.\/\.github\/actions\/alert\s*$/.test(l)));
  assert.ok(caller, "the alarm drill no longer calls the alert action");
  const id = caller.body.map((l) => /^\s+id:\s*([A-Za-z0-9_-]+)\s*$/.exec(l)).find(Boolean)?.[1];
  assert.ok(id, "the drill's alert step has no id, so nothing in this workflow can read whether a channel existed");

  const assertion = steps.find((s) => {
    const body = s.body.join("\n");
    return body.includes(`steps.${id}.outputs.configured`) && /\bexit 1\b/.test(body);
  });
  assert.ok(assertion,
    "no step of the alarm drill fails on an unconfigured channel. Every other alert job is green with a notice " +
    "in that state, so this workflow is the one place it is loud: without this step a repository with no way to " +
    "reach a person is green everywhere, which is the failure ninety-six red runs a day were paying for");
  const guard = assertion.body.find((l) => /^\s+if:/.test(l))?.trim();
  assert.equal(guard, `if: steps.${id}.outputs.configured != 'true'`,
    "the drill's assertion does not fire on exactly `not configured`; a condition that also covers the broken " +
    "channel reports the wrong one of the two states");
});

// ─────────────────────────────────────────────────────────────────────────────
// The signer (registry plan D1, RC-R1-2; RC-R3-3; M-T1.7b; M-T3.6).
//
// `sign.yml` is the one publisher of the catalogue, the withdrawal list and
// Pages. Three of its properties are properties of the YAML and of nothing
// else, so they are here rather than in `tools/selftest/`:
//
//   * it HEARS every workflow that commits, by name, read out of the files;
//   * the jobs that publish run none of the checks that must not gate a
//     withdrawal (M-T1.7b);
//   * the receipt it uploads is spelled the way the check that reads it spells
//     it.
// ─────────────────────────────────────────────────────────────────────────────

const SIGNER = "sign.yml";

/** Every name in a workflow's `workflow_run.workflows:` list. */
function hearsOf(file) {
  const src = read(file);
  const at = src.indexOf("\n  workflow_run:");
  assert.ok(at > 0, `${file} has no workflow_run trigger, so no committer starts it at all`);
  const list = /workflows:\s*\[([^\]]*)\]/.exec(src.slice(at));
  assert.ok(list, `${file}'s workflow_run trigger names no \`workflows:\` list this test can read`);
  return [...list[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
}

/** Every name in sign.yml's `workflow_run.workflows:` list. */
const signerHears = () => hearsOf(SIGNER);

/** A workflow's own `name:`, read from the file. Never inferred from the path. */
function workflowName(file) {
  const line = read(file).split("\n").find((l) => /^name:\s*\S/.test(l));
  return line ? line.replace(/^name:\s*/, "").trim() : null;
}

/** Does any job in this workflow declare `contents: write`? */
const commitsAnything = (file) =>
  // The trailing-comment form is not decoration: `publisher-recheck.yml` says
  // `contents: write   # commit a renewed window, or a withdrawal`, and a
  // `$`-anchored needle walked straight past the one job in this repository
  // whose own comment says out loud that it commits.
  allJobs().some((j) => j.file === file && code(j).some((l) => /^\s+contents:\s*write\s*(#.*)?$/.test(l)));

// The workflows that hold `contents: write` and that the signer deliberately
// does NOT hear, each with the paths it writes. An exception list rather than
// a path scan, and the difference is deliberate: `Ingest` commits `plugins/**`
// from inside `bot/publish-apply.mjs`, not from a line of YAML, so a scan of
// the workflow files would find nothing and pass over the one committer that
// exists. Naming the exceptions puts the question in front of whoever adds the
// next `contents: write` job — which is the moment it can still be answered
// cheaply — and the assertion below refuses an entry that has gone stale.
const NOT_HEARD = new Map([
  [
    "Migration baseline",
    "holds contents: write for BOT-73's one commit of MIG-20's records and marker, log/decisions/** and " +
    "log/baseline.json. Neither path reaches a signed document: D3 counts the catalogue's serial over " +
    "plugins/ and the list's over tools/revocations/.",
  ],
  [
    "Keepalive",
    "commits state/keepalive.json alone, and that commit exists in order to BE a commit: ROLL-62's monthly " +
    "keepalive (RC-R1-9(b)) is what keeps GitHub from disabling every schedule in this repository after 60 " +
    "days of quiet. state/ is outside both paths D3 counts a serial over — plugins/ for the catalogue and " +
    "tools/revocations/ for the withdrawal list — so there is no document for the signer to refresh, and a " +
    "signer run a month over nothing is one of the three outcomes that workflow's header is written against.",
  ],
  [
    "publisher re-check",
    "commits publishers/** alone. A badge change does reach the catalogue — build-index embeds a publisher " +
    "block per listing — but it reaches it at the next serial rise by design: publishers/ is outside the path " +
    "D3 counts, which is exactly why TRUST-28's equal-serial comparison takes the publisher block off each entry.",
  ],
]);

// M-T3.5 (attack B-2). The operator's acts — a hold's confirm or cancel record,
// a MOD-52 revert, a TRUST-33 deny — are written by `tools/operator.mjs --job
// act`, and its role check lives in the tree at the ref the dispatcher chose.
// The dispatch API takes a ref and plain write access is enough to dispatch,
// so a write-only account could run a branch whose role check says "admin".
// What refuses that job before it starts is environment `operator`, whose
// deployment-branch policy admits `main` alone (RC-R0-3a) — a setting outside
// the tree that the same push cannot edit. So every job that runs the act is
// in that environment. Deleting the `environment:` line is the one edit that
// reopens B-2, and it is the mutation this is watched with.
test("every job that writes an operator record runs in environment `operator`", () => {
  const jobs = allJobs();
  const writers = jobs.filter((j) => code(j).some((l) => /node\s+tools\/operator\.mjs\s+--job\s+act\b/.test(l)));
  // The floor, written before the mutation: with no writer found, the loop
  // below proves nothing about the one workflow it exists for.
  assert.ok(writers.length >= 1, "no job runs `tools/operator.mjs --job act`; this check would prove nothing");
  const problems = writers
    .filter((j) => !inEnvironment(j, "operator"))
    .map((j) => `${where(j)} writes operator records outside environment \`operator\`, so a dispatch on any ref runs it`);
  // And nothing else sits in `operator`: an environment admits a ref, not a
  // job, and a second job there is a second thing that ref admits.
  for (const j of jobs.filter((x) => inEnvironment(x, "operator") && !writers.includes(x))) {
    problems.push(`${where(j)} is in environment \`operator\` and writes no operator record`);
  }
  assert.equal(problems.join("\n"), "", "an operator act can run from a ref environment `operator` does not admit");
});

test("the signer hears every workflow that commits, by the name in the file", () => {
  const heard = signerHears();
  // D1's two names and RC-R3-3's two. Three of the four have no file yet and a
  // trigger naming an absent workflow is inert, so they are listed early on
  // purpose: the alternative is a signer that goes deaf on the day one of them
  // lands and waits an hour for the cron, with nothing red.
  //
  // **This list is RC-R3-3's whole testable half today**, and it is asserted
  // over sign.yml's text rather than over the workflows, because the two R3
  // names have nothing behind them yet. The floor below — how many COMMITTING
  // workflows the signer actually hears — is the half that cannot rise until
  // they land. Watched by removing `Operator` from sign.yml's list. `Ingest`
  // was the fourth name until cutover commit E deleted `ingest.yml` (registry
  // plan B-T5.2); B-T5.2 asks that this list keep its floor of 3 after E.
  // sign.yml still names `Ingest` after E: the plan drops it there too, and
  // that one-line edit to sign.yml is held for the coordinator, so a name
  // with no workflow behind it stays in the list, inert, until it lands.
  for (const name of ["Plugins ingest", "Plugins moderation", "Operator", "Systems back-fill"]) {
    assert.ok(heard.includes(name), `sign.yml's workflow_run list does not name ${JSON.stringify(name)} (D1, RC-R3-3)`);
  }

  const committers = files.filter((f) => f !== SIGNER && commitsAnything(f));
  const problems = [];
  const heardCommitters = [];
  for (const file of committers) {
    const name = workflowName(file);
    if (name === null) {
      problems.push(`${file} has a contents: write job and no name: line, so nothing can put it in sign.yml's list`);
      continue;
    }
    if (heard.includes(name)) {
      heardCommitters.push(name);
      continue;
    }
    if (NOT_HEARD.has(name)) continue;
    problems.push(
      `${file} is named ${JSON.stringify(name)}, holds a contents: write job, and sign.yml does not hear it. ` +
      `GITHUB_TOKEN pushes start no push runs (D1), so whatever it commits waits up to an hour for the signer's ` +
      `cron. Add the name to sign.yml's workflow_run list, or add it to NOT_HEARD here with the paths it writes.`,
    );
  }
  // The floor, and it is the one RC-R3-3 raises. It was 1 — `Ingest` — until
  // M-T3.5 landed `Operator`; it was 4 from that commit: `Ingest`, `Plugins
  // ingest`, `Plugins moderation` and `Operator`, each with a `contents:
  // write` job and each named in `sign.yml`'s `workflow_run` list. The plan
  // said 3; it was written before `Plugins ingest` existed, and the number is
  // the tree's, measured on the commit that raised it. It is 3 since cutover
  // commit E deleted `ingest.yml` (registry plan B-T5.2, "keeps its floor of
  // 3 after E"): the repository lost exactly that committer. Without a floor
  // the loop above runs over nothing and reports a signer that hears
  // everything because there is nothing to hear; with it at 1, two of the
  // three could fall out of the list — a rename is enough — and this would
  // stay green.
  //
  // This comment said "B-T3.10's `Operator`" and was wrong twice, in a way
  // that sent a reader to the wrong task and would have sent a lane to edit a
  // file it did not own. `operator.yml` is M-T3.5's; B-T3.10 publishes what
  // the plugins service pins about the BOT, and its own values say in terms
  // that `operator.yml` is not a bot workflow — it holds no bot token, mints
  // none, and MOD-52 binds it through environment `operator` instead
  // (contract 0.20.0's TRUST-31; registry plan §1.2 and M-T3.5). The floor
  // raise itself is RC-R3-3's `Repo/files` line, not B-T3.10's. Both halves
  // of the sentence had been true of some task; neither was true of that one.
  //
  // 4 since BOT-116's `Systems back-fill`, which commits plugins/** and so a
  // new catalogue.
  assert.ok(
    heardCommitters.length >= 4,
    `sign.yml hears ${heardCommitters.length} of this repository's committing workflows (${heardCommitters.join(", ")}) ` +
    `and heard 4 on 2026-12-26 — Plugins ingest, Plugins moderation, Operator and Systems back-fill. A committer ` +
    `that fell out of the list waits an hour for the signer's cron with nothing red`,
  );
  // An exception that no longer names a workflow is an exception nobody will
  // notice has stopped applying.
  for (const [name, why] of NOT_HEARD) {
    const file = files.find((f) => workflowName(f) === name);
    assert.ok(file, `NOT_HEARD names ${JSON.stringify(name)} and no workflow is called that any more (${why})`);
    assert.ok(
      commitsAnything(file),
      `NOT_HEARD excuses ${JSON.stringify(name)} and ${file} no longer has a contents: write job; delete the entry`,
    );
  }
  assert.equal(problems.join("\n"), "", "a workflow commits and the signer will not hear it");
});

test("the signer runs on a committer's COMPLETION and never on its success", () => {
  // D1: "a run that committed and then failed a later job must not leave its
  // takedown waiting for the cron". `build-index.yml` gates on success for the
  // opposite and correct reason — a failed ingest published nothing to
  // re-check — and the two rules being opposites is exactly how one gets
  // copied into the other.
  const src = read(SIGNER);
  const at = src.indexOf("\n  workflow_run:");
  const trigger = src.slice(at, src.indexOf("\n  schedule:", at));
  assert.match(trigger, /types:\s*\[completed\]/, "sign.yml's workflow_run trigger is not completion-only");
  const offenders = src
    .split("\n")
    .map((l, i) => [l, i + 1])
    .filter(([l]) => !l.trim().startsWith("#") && /workflow_run\.conclusion/.test(l))
    .map(([, n]) => `${SIGNER}:${n}`);
  assert.equal(
    offenders.join(", "),
    "",
    "sign.yml reads the triggering run's conclusion. A committer that failed a later job still committed, and " +
    "gating on success leaves its withdrawal waiting for the hourly cron",
  );
});

// Detector A (BOT-43) hears the same committers, for "on every push to main".
//
// GITHUB_TOKEN pushes start no push runs, so before `detectors.yml` had a
// `workflow_run` trigger no bot commit ever had a detectors run at its head —
// `6659a61`, `7843cab` and `de2e91e`, the three bot commits `signed` has
// published, had none between them — and the hourly cron that was meant to
// cover them delivered 14 of its first 65 slots. The rule is the signer's rule
// asked of a third hearer, over the same two sources this file already reads:
// the `contents: write` scan, and `sign.yml`'s own list for the names that have
// no file yet. Nothing here types the list again.
const DETECTORS_WORKFLOW = "detectors.yml";

// The committing workflows detectors deliberately does NOT hear. BOT-43 asks
// for a run on every push to `main`, so the only honest exception is a
// committer that does not push to `main`.
const DETECTORS_NOT_HEARD = new Map([
  [
    "Signer",
    "commits to the `signed` branch and never to `main` (D1), so it is no push BOT-43 names. A7, the one " +
    "detector about `signed`, measures what `signed` does not carry against the run's clock (gap 76), so a " +
    "run after each signer commit would answer what the next run answers anyway.",
  ],
]);

test("detectors hears every workflow that commits to main, and every name the signer hears", () => {
  const heard = hearsOf(DETECTORS_WORKFLOW);
  const signer = signerHears();
  const problems = [];
  // The names with no file yet are in sign.yml's list on purpose (a trigger
  // naming an absent workflow is inert until it lands); detectors has to be
  // listening on the day they do, for the same reason.
  for (const name of signer) {
    if (!heard.includes(name)) {
      problems.push(
        `sign.yml hears ${JSON.stringify(name)} and detectors.yml does not. Whatever it commits to main would ` +
        `have no detectors run at its head (BOT-43) until the cron, which GitHub mostly drops.`,
      );
    }
  }
  const committers = files.filter((f) => f !== DETECTORS_WORKFLOW && commitsAnything(f));
  const committerNames = [];
  for (const file of committers) {
    const name = workflowName(file);
    if (name === null) {
      problems.push(`${file} has a contents: write job and no name: line, so nothing can put it in detectors.yml's list`);
      continue;
    }
    committerNames.push(name);
    if (heard.includes(name) || DETECTORS_NOT_HEARD.has(name)) continue;
    problems.push(
      `${file} is named ${JSON.stringify(name)}, holds a contents: write job, and detectors.yml does not hear it. ` +
      `GITHUB_TOKEN pushes start no push runs, so BOT-43's "on every push to main" is not met for its commits. ` +
      `Add the name to detectors.yml's workflow_run list, or add it to DETECTORS_NOT_HEARD here with why it ` +
      `never pushes to main.`,
    );
  }
  for (const name of heard) {
    if (!committerNames.includes(name) && !signer.includes(name)) {
      problems.push(
        `detectors.yml hears ${JSON.stringify(name)}, which is no committing workflow's name and not one sign.yml ` +
        `lists ahead of its file: a name that matches nothing hears nothing, silently`,
      );
    }
    if (DETECTORS_NOT_HEARD.has(name)) {
      problems.push(`detectors.yml hears ${JSON.stringify(name)} and DETECTORS_NOT_HEARD excuses it; one of the two is stale`);
    }
  }
  for (const [name, why] of DETECTORS_NOT_HEARD) {
    const file = files.find((f) => workflowName(f) === name);
    if (!file) {
      problems.push(`DETECTORS_NOT_HEARD names ${JSON.stringify(name)} and no workflow is called that any more (${why})`);
    } else if (!commitsAnything(file)) {
      problems.push(`DETECTORS_NOT_HEARD excuses ${JSON.stringify(name)} and ${file} no longer has a contents: write job; delete the entry`);
    }
  }
  // The floor, so a broken read of the YAML cannot pass by finding nothing to
  // ask about: seven committing workflows on 2026-09-22, six of them pushing
  // to main, all six heard. Five since cutover commit E deleted `ingest.yml`,
  // one of the six (registry plan B-T5.2): the repository did get smaller, by
  // exactly that file, and the floor says so rather than going quiet. Seven
  // with BOT-116's `Systems back-fill`.
  const heardCommitters = committerNames.filter((n) => heard.includes(n));
  assert.ok(
    heardCommitters.length >= 7,
    `detectors.yml hears ${heardCommitters.length} of this repository's committing workflows and heard 7 on ` +
    `2026-12-26; this is a broken read or a dropped name, not a smaller repository`,
  );
  assert.equal(problems.join("\n"), "", "a workflow commits to main and detectors will not hear it");
});

test("detectors runs on a committer's COMPLETION and never on its success", () => {
  // The signer's rule, and for its reason: a committer that failed a later job
  // still committed, and a detectors run gated on success would leave that
  // commit without one.
  const src = read(DETECTORS_WORKFLOW);
  const at = src.indexOf("\n  workflow_run:");
  assert.ok(at > 0, "detectors.yml has no workflow_run trigger");
  const next = src.slice(at + 1).search(/\n {2}[a-z_]+:/);
  const trigger = next < 0 ? src.slice(at) : src.slice(at, at + 1 + next);
  assert.match(trigger, /types:\s*\[completed\]/, "detectors.yml's workflow_run trigger is not completion-only");
  const offenders = src
    .split("\n")
    .map((l, i) => [l, i + 1])
    .filter(([l]) => !l.trim().startsWith("#") && /workflow_run\.conclusion/.test(l))
    .map(([, n]) => `${DETECTORS_WORKFLOW}:${n}`);
  assert.equal(offenders.join(", "), "",
    "detectors.yml reads the triggering run's conclusion; a committer that failed a later job still committed");
});

// M-T1.7b (MOD-3, MOD-46). What a publishing job may not run.
//
// The rule is one sentence: **nothing that can fail for a reason unrelated to
// the documents may stand between a withdrawal and its publication.** The
// moderation log's own consistency, the coverage canary, the whole registry
// selftest and PRIV-2's scan are all checks this repository needs and all of
// them are checks of something else. A withdrawal held back because
// `log/moderation/**` disagreed with its schema is a plugin left installed.
//
// `site/build.mjs` is the one that is allowed, and only inside a step that
// cannot fail the job: the website is prose, and prose must not be able to
// take the catalogue and the withdrawal list down with it (MOD-46, ROLL-55).
const MUST_NOT_GATE_A_PUBLICATION = [
  "bot/moderation.mjs",
  "tools/moderation-coverage.mjs",
  "tools/selftest.mjs",
  "tools/priv-scan.mjs",
];

/** Does this job publish — hold the key, write `signed`, or deploy Pages? */
function publishes(job) {
  const body = code(job).join("\n");
  if (/^\s+environment:\s*publish\s*$/m.test(body) || /^\s+name:\s*publish\s*$/m.test(body)) return "the publish environment";
  // Pages BEFORE the push heuristic, because the `pages` job reads `signed`
  // through a `git fetch +refs/heads/signed:…` and a needle for that string
  // alone would report it as a pusher — true answer, wrong sentence, and the
  // sentence is what a reader acts on.
  if (/actions\/deploy-pages|upload-pages-artifact/.test(body)) return "a Pages deploy";
  if (/--step\s+commit/.test(body) || /git push[^\n]*\bsigned\b/.test(body)) return "a push to `signed`";
  return null;
}

test("no publishing job runs a check that is about something other than the documents", () => {
  const publishing = allJobs().map((j) => [j, publishes(j)]).filter(([, why]) => why !== null);
  // The floor, written before the mutation: with none found every loop below
  // runs over nothing. Two today — sign.yml's `publish` and `pages`.
  assert.ok(
    publishing.length >= 2,
    `only ${publishing.length} publishing job(s) found and there were 2 on 2026-09-19; this rule would pass by ` +
    `finding nothing`,
  );
  assert.ok(
    publishing.some(([j]) => j.file === SIGNER && j.job === "publish"),
    "sign.yml has no `publish` job, so M-T1.7b's floor is being met by something else",
  );

  const problems = [];
  for (const [job, why] of publishing) {
    const lines = code(job);
    for (let i = 0; i < lines.length; i++) {
      for (const script of MUST_NOT_GATE_A_PUBLICATION) {
        if (lines[i].includes(script)) {
          problems.push(
            `${job.file}:${job.line + i} (job ${job.job}) holds ${why} and runs ${script}; a withdrawal must not ` +
            `wait behind a check that is about something else (M-T1.7b)`,
          );
        }
      }
      if (!lines[i].includes("site/build.mjs")) continue;
      // The step this line is in, and whether that step may fail the job.
      let start = i;
      while (start > 0 && !/^\s+- (name|uses):/.test(lines[start])) start--;
      let end = start + 1;
      while (end < lines.length && !/^\s+- (name|uses):/.test(lines[end])) end++;
      const step = lines.slice(start, end).join("\n");
      if (!/^\s+continue-on-error:\s*true\s*$/m.test(step)) {
        problems.push(
          `${job.file}:${job.line + i} (job ${job.job}) holds ${why} and runs site/build.mjs in a step that can ` +
          `fail the job. A template that cannot render would take the catalogue and the withdrawal list down ` +
          `with it (M-T1.7b, MOD-46, ROLL-55)`,
        );
      }
    }
  }
  assert.equal(problems.join("\n"), "", "a job that publishes can be held back by a check about something else");
});

// SERVE-90's receipt, spelled once (registry plan RC-R1-5, `dev/couplings.md`).
//
// `tools/served-set/provenance.mjs` asks a run for the artifact
// `signed-commit-<the commit's sha>` before it will believe a `Run:` trailer,
// and `sign.yml` is what uploads it. Nothing tied those two spellings
// together: a signer uploading `signed_commit_<sha>`, or a `pages-site`-style
// suffix, makes SERVE-90 red on EVERY `signed` commit for ever — which reads
// as noise and gets switched off, and the check that goes with it is the only
// control left, because SERVE-90 through a ruleset is not expressible on this
// repository (measured 2026-09-19: the bypass list offers four installed Apps,
// roles and deploy keys, and `GitHub Actions` is not among them).
test("the receipt sign.yml uploads is the artifact SERVE-90 looks for", async () => {
  const { SIGNER_EVENTS, receiptName } = await import("../../tools/served-set/provenance.mjs");
  const { SIGNER_WORKFLOW } = await import("../../tools/served-set/main-vs-signed.mjs");

  assert.equal(
    SIGNER_WORKFLOW,
    `.github/workflows/${SIGNER}`,
    "SERVE-90 compares a run's `path` with this string; a signer at another path fails every commit",
  );
  assert.ok(fs.existsSync(path.join(REPO, SIGNER_WORKFLOW)), `${SIGNER_WORKFLOW} is not on disk`);

  const sha = "b".repeat(40);
  const spellings = [...new Set(
    [...read(SIGNER).matchAll(/^\s+name:\s*(signed-commit-.*?)\s*$/gm)].map((m) => m[1]),
  )];
  assert.equal(
    spellings.length,
    1,
    `sign.yml uploads ${spellings.length} distinct receipt name(s) (${spellings.join(" | ") || "none"}); it uploads ` +
    `one name from two steps, the second being the retry, and two spellings would mean one of them is unread`,
  );
  const uploaded = spellings;
  // The template, rendered with a sha, against the function the check uses.
  // Compared as strings rather than by a shared regex, because the failure
  // this is about is two spellings that each look right on their own.
  const rendered = uploaded[0].replace(/\$\{\{[^}]*\}\}/g, sha);
  assert.equal(
    rendered,
    receiptName(sha),
    "sign.yml uploads the receipt under a name provenance.mjs does not look for; SERVE-90 would be red on every " +
    "`signed` commit, and a check that is red on every run is a check somebody turns off",
  );

  // The other half of the same coupling: an event the signer can be started by
  // and SERVE-90 does not accept is a commit the check calls a forgery.
  // The `on:` block ALONE. The first spelling of this took everything above
  // `jobs:` and reported `group` — the workflow's concurrency key — as an
  // event SERVE-90 refuses, which is a test failing for a reason that has
  // nothing to do with what it is about.
  const src = read(SIGNER);
  const lines = src.split("\n");
  const from = lines.findIndex((l) => /^on:\s*$/.test(l));
  assert.ok(from >= 0, "sign.yml has no `on:` block this test can read");
  let to = from + 1;
  while (to < lines.length && !/^\S/.test(lines[to])) to++;
  const triggers = lines
    .slice(from + 1, to)
    .map((l) => /^ {2}([a-z_]+):/.exec(l))
    .filter(Boolean)
    .map((m) => m[1]);
  assert.ok(triggers.length >= 4, `this test read ${triggers.length} trigger(s) in sign.yml; D1 names four`);
  const unaccepted = triggers.filter((t) => !SIGNER_EVENTS.includes(t));
  assert.equal(
    unaccepted.join(", "),
    "",
    `sign.yml can be started by an event SERVE-90 does not list as one the signer runs on (${SIGNER_EVENTS.join(", ")}); ` +
    `every commit a run of that kind makes would be reported as a hand-pushed forgery`,
  );
});

// An alarm speaks for a list of jobs, and the list is written twice.
//
// `sign.yml`'s alert job names `ASTRA_SIGNER_JOBS: publish pages`, and
// `served-set.yml`'s names `ASTRA_SERVED_SET_JOBS: main-vs-signed
// served-vs-signed`. Both composers treat a named job with no variables as a
// job that DID NOT REPORT, which is red — so deleting a job from a workflow
// and forgetting the list pages rather than going quiet, and that direction is
// safe by construction.
//
// **The other direction is silent, and this is the assertion for it.** A job
// that exists, that the alert job waits for, and that is NOT in the list is a
// job whose failure the alarm never mentions: the composer never looks for it,
// the verdict comes out green, and the heartbeat posts. The run is red in the
// Actions tab, where nothing is watching at three in the morning — that is the
// whole reason the alarm channel exists.
//
// Written over every alert job rather than over `sign.yml`'s, because the two
// that exist have the same shape and a rule scoped to one of them is a rule
// the next one will not inherit.
test("an alert job's verdict speaks for every job it waits for", () => {
  const problems = [];
  let checked = 0;
  for (const job of allJobs().filter(inAlerts)) {
    const body = code(job).join("\n");
    const listed = /^\s+ASTRA_[A-Z0-9_]*JOBS:\s*(.+)$/m.exec(body);
    // Not every alert job composes from other jobs — `alarm-drill.yml`'s sends
    // a synthetic alarm of its own — so the absence of a list is not a defect.
    // A list that is present and short is.
    if (!listed) continue;
    checked++;
    const speaksFor = new Set(listed[1].trim().split(/\s+/).filter(Boolean));
    const needs = /^\s+needs:\s*\[?([^\]\n]+)\]?\s*$/m.exec(body)?.[1] ?? "";
    // R4: `<alert job>-state` is not a job the verdict reports on. Its one
    // product is the dedupe memory, and when it fails the alert job is handed
    // no state, so every red pages as before: its failure loses no page.
    const waitsFor = needs.split(",").map((n) => n.trim()).filter(Boolean).filter((n) => n !== `${job.job}-state`);
    assert.ok(
      waitsFor.length >= 1,
      `${where(job)} composes a verdict from other jobs and this test read no \`needs:\`, so it would compare ` +
      `two empty lists`,
    );
    for (const name of waitsFor) {
      if (!speaksFor.has(name)) {
        problems.push(
          `${where(job)} waits for ${name} and its verdict does not speak for it. The composer only looks at the ` +
          `jobs it is named, so a failure of ${name} produces a GREEN verdict and a posted heartbeat, and the ` +
          `only place it shows is a red run nobody is watching`,
        );
      }
    }
    for (const name of speaksFor) {
      if (!waitsFor.includes(name)) {
        problems.push(
          `${where(job)}'s verdict speaks for ${name} and it does not wait for it, so ${name} reports nothing and ` +
          `every run is red about a job that may be fine`,
        );
      }
    }
  }
  assert.ok(checked >= 2, `only ${checked} verdict-composing alert job(s) found; there were 2 on 2026-09-19`);
  assert.equal(problems.join("\n"), "", "an alarm is silent about a job whose failure it is there to report");
});

// ── B-T1.4: the AstraPlugins pin lives in one file ──────────────────────────
//
// Written as a property over the SET of workflows rather than as a list of the
// three that read the pin today. A list is correct on the day it is written:
// the fourth reader is added by somebody who never sees this file, and the way
// it goes wrong is that they copy a literal SHA rather than a `grep` — which a
// list-shaped test cannot notice, because the workflow it would have to notice
// is not on the list.
//
// The pin's old home was `.github/workflows/ingest.yml`, which B-T5.2 DELETES
// at R6. Three readers grepped it out of there, and two of the three turned a
// grep that matched nothing into an error. The third did not.

const PIN_FILE = path.join(REPO, "bot", "manifest-probe", "astra-plugins.pin");
const PIN_REL = "bot/manifest-probe/astra-plugins.pin";

/** The pin file, parsed the way a shell would read it. */
function pinValues() {
  const out = {};
  for (const line of fs.readFileSync(PIN_FILE, "utf8").split("\n")) {
    const m = /^([A-Z_][A-Z0-9_]*)=(.*)$/.exec(line);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

test("the pin file yields a 40-hex ref and an https url", () => {
  assert.ok(fs.existsSync(PIN_FILE), `${PIN_REL} does not exist. It is the only place ASTRA_PLUGINS_REF is written (B-T1.4), and every reader below resolves to nothing without it`);
  const pin = pinValues();
  assert.match(
    pin.ASTRA_PLUGINS_REF ?? "",
    /^[0-9a-f]{40}$/,
    `${PIN_REL} must carry a full 40-hex commit, and carries ${JSON.stringify(pin.ASTRA_PLUGINS_REF ?? null)}. ` +
    "An abbreviated sha is ambiguous to `git fetch` against a repository this one does not control",
  );
  assert.match(
    pin.ASTRA_PLUGINS_URL ?? "",
    /^https:\/\/\S+$/,
    `${PIN_REL}'s ASTRA_PLUGINS_URL must be an https url, and is ${JSON.stringify(pin.ASTRA_PLUGINS_URL ?? null)}. ` +
    "A `git@`/ssh remote needs a key no read-only job holds, and an http one is a manifest rule-set a network can rewrite",
  );
  // The shape a workflow appends to `$GITHUB_ENV`, and a shell sources. A YAML
  // `KEY: VALUE` line here would be read by `grep -E '^KEY='` as nothing, and
  // `>> "$GITHUB_ENV"` would then export nothing, silently.
  assert.ok(
    !/^\s*ASTRA_PLUGINS_(REF|URL)\s*:/m.test(fs.readFileSync(PIN_FILE, "utf8")),
    `${PIN_REL} carries a YAML-style \`KEY: VALUE\` line. This file is KEY=VALUE: every reader greps for the '=' form`,
  );
});

test("every workflow that judges manifests by the pin reads it from the pin file, and none writes it as a literal", () => {
  const mentions = files.filter((f) => /ASTRA_PLUGINS_(REF|URL)/.test(read(f)));
  const readers = [];
  const problems = [];

  for (const f of mentions) {
    const body = read(f);
    // A literal: the name assigned a value that would actually WORK as a pin —
    // a commit-shaped hex string, or a clonable url. Defined that way, rather
    // than as "anything that is not one of these known-good spellings",
    // because the second is a list and this has to hold for a spelling nobody
    // has written yet. A `$VAR`, a `${{ }}` expression, or the pattern inside
    // a `grep -oP` assigns nothing usable and is not a second copy of the
    // decision.
    //
    // This is the mutation the canary is watched by — re-adding the pin to a
    // workflow — and it is the shape a fourth reader arrives in.
    const usable = { REF: /^[0-9a-f]{7,40}$/, URL: /^(https?:\/\/|git@)\S+$/ };
    for (const m of body.matchAll(/^[^#\n]*?ASTRA_PLUGINS_(REF|URL)\s*[:=]\s*(\S+)/gm)) {
      const value = m[2].replace(/^["']|["']$/g, "");
      if (!usable[m[1]].test(value)) continue;
      problems.push(
        `${f} writes ASTRA_PLUGINS_${m[1]} as the literal ${JSON.stringify(value)}. The pin is one decision — ` +
        `which AstraPlugins commit states the manifest rules a stranger's listing is judged by — and a second ` +
        `copy of it is a copy that goes stale with nothing going red. Read ${PIN_REL} instead.`,
      );
    }
    if (body.includes(PIN_REL)) readers.push(f);
    else {
      problems.push(
        `${f} uses ASTRA_PLUGINS_REF/URL and never names ${PIN_REL}, so it is reading the pin from somewhere ` +
        `else. There is nowhere else: ingest.yml stopped carrying it (B-T1.4) and is deleted outright at R6 ` +
        `(B-T5.2), and a grep against a file that is not there yields the empty string, not an error.`,
      );
    }
  }

  // `sign.yml` is not among the readers, and this is a seam rather than a
  // tidiness rule: no signing job reads another repository (registry plan
  // seam 4). A signing job that checks AstraPlugins out has fetched a stranger
  // repository's bytes into the one process that holds a key.
  assert.ok(
    !readers.includes("sign.yml") && !/ASTRA_PLUGINS_(REF|URL)/.test(read("sign.yml")),
    "sign.yml reads the AstraPlugins pin. No signing job reads another repository (seam 4): the pin fetches a " +
    "stranger's tree, and the one job that must not is the one holding a key",
  );

  assert.equal(
    problems.join("\n"),
    "",
    "the pin is written or read somewhere other than " + PIN_REL + ".\n\n" +
    "IF THE FAILURE NAMES bot-tests.yml, THIS IS THE STEP IT IS OWED. This lane may not edit that file; the " +
    "step below replaces its `The AstraPlugins pin ingest.yml judges manifests by` step verbatim:\n\n" +
    "      - name: The AstraPlugins pin this bot judges manifests by\n" +
    "        id: pin\n" +
    "        run: |\n" +
    "          set -euo pipefail\n" +
    "          pin=bot/manifest-probe/astra-plugins.pin\n" +
    "          if [ ! -f \"$pin\" ]; then\n" +
    "            echo \"::error::$pin is missing. It is the only place ASTRA_PLUGINS_REF is written (B-T1.4).\"\n" +
    "            exit 1\n" +
    "          fi\n" +
    "          ref=$(grep -oP '^ASTRA_PLUGINS_REF=\\K[0-9a-f]+' \"$pin\" || true)\n" +
    "          if ! [[ \"$ref\" =~ ^[0-9a-f]{40}$ ]]; then\n" +
    "            echo \"::error::ASTRA_PLUGINS_REF is not a 40-hex commit in $pin: '$ref'\"\n" +
    "            exit 1\n" +
    "          fi\n" +
    "          url=$(grep -oP '^ASTRA_PLUGINS_URL=\\K\\S+' \"$pin\" || true)\n" +
    "          if [ -z \"$url\" ]; then\n" +
    "            echo \"::error::ASTRA_PLUGINS_URL is not in $pin\"\n" +
    "            exit 1\n" +
    "          fi\n" +
    "          echo \"ASTRA_PLUGINS_REF=$ref\" >> \"$GITHUB_ENV\"\n" +
    "          echo \"ASTRA_PLUGINS_URL=$url\" >> \"$GITHUB_ENV\"\n" +
    "          echo \"ok    judging manifests by $ref from $url\"\n",
  );

  // The floor. Without it the whole test above passes vacuously the day
  // somebody renames the variable, or moves the last reader to a composite
  // action: zero mentions is zero problems.
  assert.ok(
    readers.length >= 3,
    `only ${readers.length} workflow(s) read ${PIN_REL} (${readers.join(", ") || "none"}); there were 3 when ` +
    "B-T1.4 landed — ingest.yml, build-index.yml and bot-tests.yml. A reader that stopped reading it is either " +
    "a workflow that no longer needs the pin, or one that grew a second copy somewhere this scan does not look",
  );
});

// ── §2.0, as a check rather than as a sentence in two `Repo/files` lines ─────

test("every suite under bot/tests/ is named by a workflow, and the list has a floor", () => {
  // The failure this ends, measured 2026-09-20: `bot/tests/baseline.test.mjs`
  // (21 tests) and `bot/tests/detectors.test.mjs` (25) had been on `main` for
  // a day and **no workflow ran either of them**. 46 tests, all green on a
  // laptop, executed by nothing — including the one test in the repository
  // that can tell a derived skip from a hard-coded one.
  //
  // It was not a mistake anybody could see. §2.0 says *a new registry test
  // file is a check only once a workflow names it*, and that rule governs
  // forty-seven tasks while being written into the `Repo/files` line of two.
  // A derivation over per-item fields cannot see a rule that quantifies over
  // items, so the lane's plan entry did not carry it, the coordinator added
  // eleven other steps in the same batch, and CI — which only runs what it is
  // told to run — reported green about a suite it had never heard of.
  //
  // Nothing globs here, deliberately: a glob would have hidden this by making
  // every file run, and would also have made a half-written suite a required
  // check the moment it was saved. The answer is not a glob, it is this.
  //
  // Watched red twice, both ways: by deleting the `baseline.test.mjs` step
  // from bot-tests.yml, which names it; and by adding an empty
  // `bot/tests/nobody-runs-this.test.mjs`, which is named as the unrun file.
  // **COMMENT LINES ARE STRIPPED, and that is part of the check rather than
  // tidiness.** The scan is a substring search for the suite's path, so a
  // workflow that MENTIONS a suite in a comment satisfied it exactly as well
  // as one that runs it. A lane could then land a new suite, a header comment
  // saying which suite asserts what about its file, and a green §2.0 check
  // over a test nothing executes — which is this test's own subject arriving
  // one level up, at the check written to hold it. Measured 2026-09-21:
  // `plugins-moderation.yml` landed with M-T3.4's suite named in its header
  // and in no `run:` line, and this assertion stayed green.
  //
  // What the MESSAGE had to learn, gap 40, found 2026-09-22 by the lane closing
  // gap 26 — by doing it rather than reading about it: it added
  // `bot/tests/intake.test.mjs`, watched this go red, and put its case in an
  // existing suite instead. The check is right and stays. What was missing is
  // that **nothing tells an author before they write the file**, and the thing
  // that eventually tells them wears another subject's name: a red in
  // `workflows.test.mjs`, a file they did not open, in a suite whose other
  // forty assertions are about YAML. The author's first reading is that they
  // broke the workflow tests.
  //
  // And the message then sent them to edit `.github/workflows/bot-tests.yml`,
  // which is the one thing a lane may not do — that file is the batch
  // coordinator's, for the reason written above its last steps, where two
  // lanes collided at one anchor. So it now names the file's owner and hands
  // the step over ready to paste, the way the AstraPlugins-pin assertion above
  // does for the step IT is owed.
  //
  // Same shape as `MODULES` in tools/selftest.mjs, one directory over: there
  // too a new file is inert until a list in another file names it, and that
  // list says so *at the line* — "**This line and tools/selftest/rehearsal-r2
  // .mjs are one change.**" It can say it there because the author owns both
  // halves. Here they own one, so the sentence has to be waiting at the
  // failure, which is the only place this author is guaranteed to arrive.
  const testsDir = path.join(REPO, "bot", "tests");
  const suites = fs.readdirSync(testsDir).filter((n) => n.endsWith(".test.mjs")).sort();
  const uncommented = (text) => text.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const everyWorkflow = files.map((f) => uncommented(read(f))).join("\n");

  const unrun = suites.filter((n) => !everyWorkflow.includes(`bot/tests/${n}`));
  assert.deepEqual(
    unrun,
    [],
    `${unrun.length} suite(s) under bot/tests/ are run by no workflow: ${unrun.join(", ")}. ` +
    "IF YOU JUST ADDED THAT FILE, THIS RED IS ABOUT IT AND NOT ABOUT THE WORKFLOWS. Nothing globs in this " +
    "repository (the comment above this assertion says why), so the check that notices a new suite cannot " +
    "live in the new suite — it lives here, among forty assertions about YAML, and it is the first thing " +
    "to tell you. A test file no workflow names is a check that does not run, and it reports nothing while " +
    "it does not run.\n\n" +
    "A NEW SUITE AND ITS STEP IN .github/workflows/bot-tests.yml ARE ONE CHANGE, AND YOU OWN HALF OF IT. " +
    "That file belongs to the batch coordinator; a lane may not edit it (§2.0, and the note above its last " +
    "steps, which is there because two branches added a step at the same anchor minutes apart). Do not " +
    "open it — hand the step over with the suite, and say which job it goes in:\n\n" +
    unrun.map((n) =>
      "      - name: <what this suite asserts, in the voice of the steps beside it>\n" +
      "        if: ${{ !cancelled() && steps.probe.conclusion == 'success' }}\n" +
      "        run: node bot/tests/" + n + "\n").join("\n") +
    "\nIf a suite is deliberately not a gate, that is a decision and it needs a line here saying so, not " +
    "an absence",
  );

  // Two floors, because this scan can go vacuous in two directions: a readdir
  // that returns nothing makes `unrun` empty, and a workflow set that returns
  // nothing makes every suite look unrun — the second fails loudly, the first
  // does not, which is the one that needs the number.
  assert.ok(
    suites.length >= 14,
    `only ${suites.length} suite(s) found under bot/tests/; there were 14 on 2026-09-20. A walk that lost ` +
    "its directory reports every suite as run",
  );
  assert.ok(files.length >= 10, `only ${files.length} workflow file(s) read; there were 13 on 2026-09-20`);

});

// ── Bot tests is the gate, so every suite runs there or says where it runs ──
//
// The test above holds a weaker thing: that SOME workflow names each suite.
// Lane S3a found on 2026-09-24 that `bot/tests/service-conformance.test.mjs`
// ran only from `service-conformance.yml`'s `suite` job. That job is a
// separate workflow, whose later jobs are about a live service, and nobody
// reads it as the bot's tests. The coordinator's answer was a step in
// bot-tests.yml. This test is what keeps that answer true for the next suite.
// A suite gated by another workflow instead is a decision, so it needs an
// entry below naming the workflow and the job, and each entry is checked
// against that workflow's uncommented lines.
const GATED_ELSEWHERE = {
  // #305: the PR door's tests run in the job that must pass before the door
  // itself runs, in the workflow whose subject the door is.
  "pr-door.test.mjs": { workflow: "bot-checks.yml", job: "door-tests" },
  // B-T1.6: BOT-88's release canary, the same shape as the door. Its suite
  // runs on every pull request and push in the job that must pass before the
  // weekly verification runs, in the workflow whose subject the canary is.
  "release-canary.test.mjs": { workflow: "release-canary.yml", job: "suite" },
};

test("every suite under bot/tests/ runs in Bot tests, or names the workflow that gates it instead", () => {
  const uncommented = (text) => text.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const suites = fs.readdirSync(path.join(REPO, "bot", "tests")).filter((n) => n.endsWith(".test.mjs")).sort();
  assert.ok(suites.length >= 27, `only ${suites.length} suite(s) under bot/tests/; there were 27 on 2026-09-24`);
  const botTests = uncommented(read("bot-tests.yml"));
  const missing = suites.filter((n) => !botTests.includes(`bot/tests/${n}`) && !GATED_ELSEWHERE[n]);
  assert.deepEqual(missing, [],
    `${missing.join(", ")}: run by no step of bot-tests.yml, and not declared in GATED_ELSEWHERE. Add a step ` +
    "to bot-tests.yml's `suites` job, next to the suites it belongs with, or, if another workflow is its " +
    "gate by decision, an entry there that says which workflow and job");
  for (const [suite, { workflow, job }] of Object.entries(GATED_ELSEWHERE)) {
    assert.ok(suites.includes(suite), `GATED_ELSEWHERE names ${suite}, which is gone; drop the entry`);
    assert.ok(!botTests.includes(`bot/tests/${suite}`), `${suite} runs in bot-tests.yml now; drop its GATED_ELSEWHERE entry`);
    const text = uncommented(read(workflow));
    const at = text.indexOf(`\n  ${job}:`);
    assert.ok(at >= 0, `${workflow} has no job \`${job}\`, which GATED_ELSEWHERE says gates ${suite}`);
    const body = text.slice(at + 1).split(/\n  [A-Za-z0-9_-]+:\s*\n/)[0];
    assert.ok(body.includes(`bot/tests/${suite}`), `${workflow}'s \`${job}\` does not run ${suite}, so nothing gates it`);
  }
});

// ── ops couplings 142 and 143: a hook's environment reaches no repository ────
//
// git exports `GIT_DIR` to a hook, to `rebase -x` and to a `!` alias — from a
// worktree, an ABSOLUTE path to the worktree's gitdir, whose `config` and
// `refs/heads` are the shared repository's — and a child git obeys it over its
// `cwd` and over `-C`. On 2026-09-23 a fixture builder run from
// astra-plugins-ops' pre-push hook in a worktree made that repository's shared
// checkout bare and moved its `main`. Measured the same day, here: the seven
// suites below, run under a hook-shaped `GIT_DIR` naming a throwaway
// repository, wrote `core.bare = true`, a user and a fetch refspec into its
// config, moved its `main` and `side`, created five branches and re-pointed its
// worktree's HEAD. Every git spawn now takes `cleanEnv()` or `fixtureEnv(dir)`
// (tools/lib/git-env.mjs), `tools/selftest/git-env.mjs` sweeps the source for
// one that does not, and `tools/selftest.mjs` drops the variables before it
// asks anything. These two tests run the real thing, end to end, the way a
// hook would.
//
// **Why this suite.** For gap 28's reason below: a new file under bot/tests/ is
// run by nothing until bot-tests.yml names it, and that file is the
// coordinator's. This suite is the one whose subject is what CI runs and how,
// and the §2.0 check above is about the same population these walk.
//
// **The environment is exactly a hook's**: this process's, without any
// repository variable, plus the one git 2.55 exports to `pre-push` from a
// worktree — `GIT_DIR`, absolute. The five other variables the ops hook unsets
// are LESS hostile, not more: with `GIT_WORK_TREE` exported, `git init --bare`
// refuses outright instead of rewriting the repository (measured). Each test
// shows the environment hostile before it asks for the pass.

/**
 * `env` as a child run by hand would see it. This file runs under `node
 * --test`, which hands its own children `NODE_TEST_CONTEXT`: a `node --test`
 * child that inherits it reports to a parent runner that is not listening,
 * and prints nothing a reader here can count (measured: a child suite's
 * tests did not appear in its output at all).
 */
function asByHand(env) {
  const out = { ...env };
  for (const k of Object.keys(out)) if (k.startsWith("NODE_TEST_")) delete out[k];
  return out;
}

/** A throwaway repository with one commit and a worktree on `side`. */
function hookVictim(label) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `astra-hook-victim-${label}-`)));
  const repo = path.join(root, "repo");
  const wt = path.join(root, "wt");
  fs.mkdirSync(repo);
  const g = (cwd, ...args) => execFileSync("git", ["-C", cwd, "-c", "user.name=victim", "-c", "user.email=victim@example.invalid",
    "-c", "commit.gpgsign=false", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: fixtureEnv(cwd) }).trim();
  g(repo, "init", "-q", "-b", "main");
  fs.writeFileSync(path.join(repo, "README"), "a repository a hook's GIT_DIR names\n");
  g(repo, "add", "-A");
  g(repo, "commit", "-q", "-m", "victim");
  g(repo, "worktree", "add", "-q", wt, "-b", "side");
  const gitdir = g(wt, "rev-parse", "--absolute-git-dir");
  return {
    root,
    gitdir,
    hostile: asByHand({ ...cleanEnv(), GIT_DIR: gitdir }),
    cleanup: () => fs.rmSync(root, { recursive: true, force: true }),
    /** Every file under the common git dir but objects/, the object counts, and the worktree's files. */
    print() {
      const out = new Map();
      const walk = (dir, prefix, skip) => {
        for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
          const abs = path.join(dir, e.name);
          if (skip(e.name)) continue;
          if (e.isDirectory()) walk(abs, `${prefix}${e.name}/`, () => false);
          else if (e.isFile()) out.set(`${prefix}${e.name}`, crypto.createHash("sha256").update(fs.readFileSync(abs)).digest("hex"));
        }
      };
      walk(path.join(repo, ".git"), "repo:", (n) => n === "objects");
      walk(wt, "wt:", (n) => n === ".git");
      const objects = path.join(repo, ".git", "objects");
      let loose = 0;
      for (const d of fs.readdirSync(objects)) if (/^[0-9a-f]{2}$/.test(d)) loose += fs.readdirSync(path.join(objects, d)).length;
      out.set("objects:loose", String(loose));
      out.set("objects:packs", fs.readdirSync(path.join(objects, "pack")).sort().join(","));
      return out;
    },
  };
}

function changedIn(before, after) {
  return [...new Set([...before.keys(), ...after.keys()])].sort()
    .filter((k) => before.get(k) !== after.get(k))
    .map((k) => (!before.has(k) ? `${k} added` : !after.has(k) ? `${k} removed` : `${k} changed`));
}

/** The suites under bot/tests/ that build a git fixture: a git spawn, and a git `init`. This file is not one. */
function fixtureSuites() {
  const dir = path.join(REPO, "bot", "tests");
  return fs.readdirSync(dir).filter((n) => n.endsWith(".test.mjs") && n !== path.basename(import.meta.filename)).sort()
    .filter((n) => {
      const text = fs.readFileSync(path.join(dir, n), "utf8");
      return /(execFileSync|spawnSync)\(\s*"git"/.test(text) && /["']init["']/.test(text);
    });
}

test("every suite that builds a git fixture leaves a hook's repository byte-identical, and passes under it", () => {
  // Hostile first: a plain `git init --bare` in a directory of its own, under
  // this environment, rewrites the repository GIT_DIR names. Without that,
  // every "unchanged" below would prove nothing.
  const probe = hookVictim("probe");
  try {
    const before = probe.print();
    const fresh = fs.mkdtempSync(path.join(probe.root, "fresh-"));
    // git-env: inherits on purpose — this is the hook's environment being shown
    // hostile, in a throwaway repository, before anything is asked of it.
    spawnSync("git", ["init", "-q", "--bare"], { cwd: fresh, env: probe.hostile });
    assert.ok(changedIn(before, probe.print()).includes("repo:config changed"),
      "a bare init under a hook-shaped GIT_DIR did not rewrite the repository it names, so this environment is not " +
      "a hook's and the checks below would prove nothing");
  } finally {
    probe.cleanup();
  }

  const suites = fixtureSuites();
  // The seven measured on 2026-09-23. A floor, so a new fixture suite joins
  // without an edit and a derivation that stopped matching is loud.
  assert.ok(suites.length >= 7, `only ${suites.length} fixture-building suite(s) found (${suites.join(", ")}); ` +
    "there were 7 on 2026-09-23, so the derivation has stopped matching and every suite it lost goes unasked");
  const victim = hookVictim("suites");
  const wrong = [];
  try {
    for (const n of suites) {
      const before = victim.print();
      // TAP, named: the default reporter is `spec` on Node 26 and `tap` on the
      // Node 22 CI runs when stdout is a pipe, and the count below reads one of them.
      const r = spawnSync(process.execPath, ["--test", "--test-reporter=tap", path.join("bot", "tests", n)], {
        cwd: REPO, encoding: "utf8", env: victim.hostile, maxBuffer: 64 * 1024 * 1024,
      });
      const diff = changedIn(before, victim.print());
      const passed = Number(/^# pass (\d+)$/m.exec(r.stdout ?? "")?.[1] ?? 0);
      if (diff.length) wrong.push(`${n} wrote into the repository GIT_DIR names: ${diff.join("; ")}`);
      else if (r.status === 0 && passed === 0) wrong.push(`${n} exited 0 and reported no test passing, so nothing was asked`);
      else if (r.status !== 0) {
        const tail = `${r.stdout}${r.stderr}`.split("\n").filter((l) => /not ok|fail|Error/.test(l)).slice(0, 3).join(" | ");
        wrong.push(`${n} exited ${r.status} under a hook's environment, and a hand run passes: ${tail}`);
      }
    }
  } finally {
    victim.cleanup();
  }
  assert.deepEqual(wrong, [], "a suite that builds git fixtures reached the repository a hook's GIT_DIR names. " +
    "Its git spawns take cleanEnv() or fixtureEnv(dir) (tools/lib/git-env.mjs); tools/selftest/git-env.mjs names " +
    "any that does not");
});

test("tools/selftest.mjs under a hook's environment drops it, and runs as it does by hand", async () => {
  const victim = hookVictim("selftest");
  try {
    const before = victim.print();
    // Both runs at once (about fifteen seconds each on this machine): the
    // question is whether the two agree, not how long each takes.
    const runOf = (env) => new Promise((resolve) => {
      const child = spawn(process.execPath, [path.join("tools", "selftest.mjs")], { cwd: REPO, env });
      let out = "";
      child.stdout.on("data", (d) => { out += d; });
      child.stderr.on("data", (d) => { out += d; });
      child.on("close", (status) => resolve({ status, out }));
    });
    const [hooked, plain] = await Promise.all([runOf(victim.hostile), runOf(asByHand(cleanEnv()))]);
    assert.deepEqual(changedIn(before, victim.print()), [], "the suite wrote into the repository a hook's GIT_DIR names");
    assert.match(hooked.out, /^note {2}GIT_DIR inherited from the caller .* dropped for this run/m,
      "the suite did not say it dropped the GIT_DIR it inherited, so it did not drop it");
    const verdict = (out) => out.split("\n").find((l) => /^(PASS|FAIL|INCOMPLETE) {2}\d+ passed/.test(l)) ?? "(no summary line)";
    // A suite that died before its summary would make two equal verdicts out of nothing.
    assert.match(plain.out, /^(PASS|FAIL|INCOMPLETE) {2}\d+ passed/m, `the hand run printed no summary line:\n${plain.out.slice(-600)}`);
    assert.equal(verdict(hooked.out), verdict(plain.out),
      "under a hook's environment the suite's verdict differs from a hand run's, so it read the repository the " +
      "hook names instead of this one");
    assert.equal(hooked.status, plain.status, "the two runs exited differently");
  } finally {
    victim.cleanup();
  }
});

// ── gap 28: an absence a later reader can disagree with ─────────────────────
//
// `tools/absent-scan.mjs` reads `@absent <path> (<task>)` markers out of the
// tracked tree and fails when git tracks the path. It lives beside
// `tools/priv-scan.mjs` and is wired HERE, in this suite, rather than left to
// `node tools/absent-scan.mjs` on somebody's laptop — a scan nothing runs is
// the same shape of nothing as the comment it was written to replace.
//
// **Why this suite and not `bot/tests/policy.test.mjs`.** Three reasons, and
// the third is the one that decided it. (1) Subject: this file's whole job is
// claims that only a person re-reading the tree could otherwise catch — the
// §2.0 check above is the same shape, a scan of tracked paths against what a
// text file says, with its own floors. `policy.test.mjs` is the publication
// policy's suite, end to end from a bundle to the catalogue, and a tree-wide
// docblock scan is not policy. (2) `policy.test.mjs` was deliberately RED on
// `main` when this was written — M-T3.2's takedown bound, until reg.61a
// published it on 2026-09-24 — so a new guard added there had no legible
// verdict of its own; this suite is green, so this guard's red is its own. **That suite's red is exactly ONE failure in CI
// (`160 passed, 1 failed`, run 35718722709 on `main` and 35719323357 here,
// identical). It is 41 failures on a laptop, and the 40 extra are the local
// environment — no pinned `AstraPlugins` checkout, so the manifest probe and
// the fixture corpus fall over. A count taken outside CI is a count of the
// machine.** (3) §2.0, above: a NEW file under `bot/tests/` is
// run by nothing until `.github/workflows/bot-tests.yml` names it, and that
// file is the coordinator's. Both candidate suites are already named there
// (`bot-tests.yml:127` and `:135`), so the case goes in one of them and not
// in a file of its own.
//
// Watched red on the real tree before any mutation: markers placed on the two
// live headers found on 2026-09-22 — `bot/baseline.mjs`'s `MEASURED ABSENT`
// paragraph and `plugins-ingest.yml`'s B-T3.4 step — both named
// `bot/lib/decisions.mjs`, which landed `407b2ae` two days earlier, and the
// scan failed on both. Then: a marker on a path that really is absent
// (`log/baseline.json`) passed; a marker on `tools/priv-scan.mjs` failed and
// named it; `@absent bot/lib/nothing.mjs — B-T9.9 lands it` failed as
// malformed; `@absent AstraPlugins/proto/plugin.proto` failed as out of
// reach; no markers at all, and an empty repository, each fired a floor.
test("no `@absent` marker names a path this repository tracks", async () => {
  const { scanAbsent, absentProblems, CORPUS_FLOOR, MARKER_FLOOR } =
    await import("../../tools/absent-scan.mjs");

  const scan = scanAbsent(REPO);

  // This suite's own floor, over and above the scan's two: a scan whose
  // corpus collapsed reports green about every claim in the tree, and the one
  // number that cannot be faked by a broken walk is how many files it read.
  assert.ok(
    scan.read >= CORPUS_FLOOR,
    `absent-scan read ${scan.read} tracked file(s); 472 of 515 were readable on 2026-09-22 and the floor is ` +
    `${CORPUS_FLOOR}. The 43 it skips carry a NUL and have no comment lines — they are counted and reported ` +
    `(${scan.binary} here) rather than dropped, because the estate's grep wrapper is \`ugrep -I\` and drops ` +
    `them silently with a clean exit`,
  );
  assert.ok(
    scan.markers.length >= MARKER_FLOOR,
    `${scan.markers.length} \`@absent\` marker(s) in the tree, floor ${MARKER_FLOOR}. A tree with no markers ` +
    `passes this test by asserting nothing about anything`,
  );

  assert.equal(
    absentProblems(scan).join("\n"),
    "",
    "an @absent marker names a path that is on `main`, or is written in a form nothing can check",
  );
});

// What this check does NOT reach, recorded here as well as in the scan's own
// header, because the register entry scopes the closure and a reader of this
// suite is the one most likely to assume otherwise:
//
//   * A claim about ANOTHER REPOSITORY. `git ls-files` here cannot answer for
//     `AstraPlugins` or `Astra`, so such a marker is refused as malformed
//     rather than passed — a marker that can never go red is worse than none.
//   * A claim about a SYMBOL rather than a path: "`fixed_reasons` is not on
//     `main`" (`bot/tests/moderation-run.test.mjs`), "the allow-list is not
//     widened" (`plugins-ingest.yml`'s B-T3.4 step). The file exists in every
//     such case; the claim is about a field, a caller or a behaviour inside
//     it, and that needs a test — `bot/tests/code-paths.test.mjs` is where
//     that kind lives.
//   * PROSE. All four of gap 28's original instances were sentences, as were
//     all four found live since. A marker only covers an absence somebody
//     chose to mark, and a retrofit over the prose would be forty guesses
//     about what forty sentences meant, made by the person least able to
//     check.

// ─────────────────────────────────────────────────────────────────────────────
// The bot workflows' job graph (registry plan B-T3.1; BOT-1, BOT-2, BOT-4,
// BOT-5, BOT-6, BOT-51, BOT-55, BOT-56, BOT-89, ID-38, INV-7).
//
// `plugins-ingest.yml` is twelve jobs, and every property that makes it safe
// is a property of the YAML: which job may mint a token that speaks for this
// registry, which may write to `main`, which may open a stranger's archive,
// which may reach the alarm channel — and, above all, that no job may do two
// of those. None of it is expressible in the scripts those jobs run, because
// the thing being constrained is what the RUNNER hands the job before a line
// of script executes.
//
// The rule underneath all of them: **each job holds at most one of a bot OIDC
// token, `contents: write`, stranger bytes, an `alerts` credential.** The
// lints below are that sentence taken apart into the mutations that would
// each break one piece of it, because the sentence itself is not checkable and
// the pieces are.
// ─────────────────────────────────────────────────────────────────────────────

// The two workflows that hold a bot OIDC token. Named, rather than derived
// from "mentions plugins-service", because two of the rules below are about
// what a file must NOT contain — and a set defined by a needle cannot hold a
// rule about that needle's absence.
const BOT_WORKFLOWS = ["plugins-ingest.yml", "plugins-moderation.yml"];
const botWorkflows = () => BOT_WORKFLOWS.filter((f) => files.includes(f));

const INGEST = "plugins-ingest.yml";

/** Does this job declare `id-token: write`? */
const mintsToken = (job) => code(job).some((l) => /^\s+id-token:\s*write\s*$/.test(l));
/** Does this job declare `contents: write`? */
const writesRepo = (job) => code(job).some((l) => /^\s+contents:\s*write\s*(#.*)?$/.test(l));

/** A job's own `concurrency:` block: { group, cancel, queue }, or null. Line-oriented, comments ignored. */
function jobGroup(job) {
  const lines = code(job);
  const i = lines.findIndex((l) => /^ {4}concurrency:/.test(l));
  if (i < 0) return null;
  const out = { group: null, cancel: null, queue: null };
  const inline = /^ {4}concurrency:\s*(\S.*)$/.exec(lines[i]);
  if (inline) out.group = inline[1].trim();
  for (let k = i + 1; k < lines.length && /^ {6}\S/.test(lines[k]); k++) {
    const m = /^ {6}([a-z-]+):\s*(.*?)\s*$/.exec(lines[k]);
    if (!m) continue;
    if (m[1] === "group") out.group = m[2];
    if (m[1] === "cancel-in-progress") out.cancel = m[2];
    if (m[1] === "queue") out.queue = m[2];
  }
  return out;
}
/** Does this job name the plugins-service environment, anywhere? */
const namesService = (job) => code(job).some((l) => l.includes("plugins-service"));

/** The keys of a two-level block (`outputs:`, `env:`) inside a job body. */
function blockKeys(job, block) {
  const lines = code(job);
  const at = lines.findIndex((l) => new RegExp(`^\\s+${block}:\\s*$`).test(l));
  if (at < 0) return null;
  const indent = lines[at].search(/\S/);
  const keys = [];
  for (let i = at + 1; i < lines.length; i++) {
    if (lines[i].trim() === "") continue;
    const here = lines[i].search(/\S/);
    if (here <= indent) break;
    const m = new RegExp(`^\\s{${indent + 2}}([A-Za-z0-9_-]+):`).exec(lines[i]);
    if (m) keys.push(m[1]);
  }
  return keys;
}

/** One job of one file, or a failure that says which is missing. */
function jobOf(file, name) {
  const job = allJobs().find((j) => j.file === file && j.job === name);
  assert.ok(job, `${file} has no \`${name}\` job; the rule below has no subject`);
  return job;
}

test("the bot workflows exist, and this section has something to check", () => {
  const present = botWorkflows();
  assert.ok(
    present.includes(INGEST),
    `${INGEST} is not in .github/workflows. B-T3.1 creates it, and every rule below would pass by finding ` +
    `nothing without it`,
  );
  // The floor B-T3.1 names. Twelve jobs: roots, load, poll, claim, remember,
  // verify, check, ask, decide, alert, publish, report. Fewer means two of
  // them were merged, and merging any two of them is exactly the move every
  // rule in this section exists to refuse.
  const jobs = allJobs().filter((j) => j.file === INGEST);
  assert.ok(
    jobs.length >= 12,
    `${INGEST} has ${jobs.length} jobs and B-T3.1's graph is 12 (${jobs.map((j) => j.job).join(", ")}). ` +
    `The split between them is the whole subject of that file: a job that holds two of {a bot token, ` +
    `contents: write, stranger bytes, the alarm credential} is one exploit away from a bot that can both ` +
    `speak for this registry and write its catalogue`,
  );
  for (const name of ["roots", "claim", "verify", "check", "ask", "decide", "alert", "publish", "report"]) {
    assert.ok(jobs.some((j) => j.job === name), `${INGEST} has no \`${name}\` job`);
  }
});

// BOT-1 and ID-38. A job that mints a token which speaks for this registry
// runs no submitter code, downloads no submitter file and parses no stranger
// text beyond grammar-validated values. "Runs no submitter code" is not a
// property a reviewer can check by reading a job once — the way it stops being
// true is a step added later — so the three things that WOULD make it false
// are named instead, and asserted absent.
//
// Written over every job in the repository rather than over the bot workflows,
// because the property is about the token and the token is what the
// `plugins-service` environment gates.
const SERVICE_JOB_FORBIDDEN = [
  [/gh attestation/, "calls `gh attestation`, which verifies a stranger's bundle"],
  [/gh release download|releases\/download\//, "downloads a release asset"],
  [/\.well-known\//, "reads `.well-known/`, which is a stranger's server's answer"],
  [/bot\/ingest\.mjs/, "runs bot/ingest.mjs, which downloads and unpacks"],
  [/actions\/upload-artifact/, "uploads an artifact; a token job's output travels as a job output (BOT-55)"],
];

test("no job that reaches the plugins service also reaches a stranger's bytes", () => {
  const service = allJobs().filter(namesService);
  // The floor, written before the mutation. With none found the loop runs over
  // nothing and this whole rule is green about a file it never opened.
  assert.ok(
    service.length >= 3,
    `only ${service.length} job(s) reference plugins-service and there were 3 on 2026-09-20 (claim, ask, ` +
    `report); this is a broken read, not a smaller graph`,
  );
  const offenders = [];
  for (const job of service) {
    code(job).forEach((line, i) => {
      for (const [pattern, what] of SERVICE_JOB_FORBIDDEN) {
        if (pattern.test(line)) offenders.push(`${job.file}:${job.line + i} (job ${job.job}) ${what}`);
      }
    });
  }
  assert.equal(
    offenders.join("\n"),
    "",
    "a job holding a bot OIDC token can reach a stranger's bytes. The token is not a read credential: it " +
    "claims submissions, reads binding verdicts and posts results the service records as this registry's " +
    "word (DEC-4). One exploited unpack in that job is a bot that speaks for the registry",
  );
});

// BOT-2. One compromised job must not both speak for the bot and write the
// catalogue. The two halves of the estate's trust in a publication are "the
// service said so" and "the registry committed it", and a job holding both is
// a job that can manufacture the agreement.
test("no job mints a bot token and writes the repository", () => {
  const offenders = allJobs()
    .filter((j) => mintsToken(j) && writesRepo(j))
    .map((j) => where(j));
  assert.equal(
    offenders.join(", "),
    "",
    "a job holds `id-token: write` and `contents: write`. Whoever reaches that job can both claim a " +
    "submission as this registry and commit the listing it claimed (BOT-2)",
  );
});

// ID-38, second half. In a bot workflow, a job either mints a token — and then
// it references `plugins-service` — or it declares `id-token: none` out loud.
//
// The declaration is the point. GitHub's default for an unlisted scope under a
// job-level `permissions:` block is already `none`, so this rule buys nothing
// at run time; it buys the review. A job that grows a token later is then a
// one-line diff from `none` to `write`, in front of a reviewer, instead of a
// `permissions:` block that never mentioned the scope at all.
test("every job in a bot workflow declares what it does about an OIDC token", () => {
  const present = botWorkflows();
  assert.ok(present.length >= 1, "no bot workflow is on disk; this rule has no subject");
  const problems = [];
  let checked = 0;
  for (const job of allJobs().filter((j) => present.includes(j.file))) {
    checked++;
    const declares = code(job).some((l) => /^\s+id-token:\s*(write|none)\s*$/.test(l));
    if (!declares) {
      problems.push(
        `${where(job)} declares no \`id-token:\`. ID-38: the jobs of a bot workflow that do not mint a token ` +
        `say \`id-token: none\`, so that growing one is a visible edit`,
      );
      continue;
    }
    if (mintsToken(job) && !namesService(job)) {
      problems.push(
        `${where(job)} declares \`id-token: write\` and never references plugins-service. ID-38 binds the two: ` +
        `bot/lib/oidc.mjs refuses to run outside that environment, so a token job that is not in it is either ` +
        `red on every run or minting for something else`,
      );
    }
  }
  assert.ok(checked >= 12, `only ${checked} job(s) checked across ${present.join(", ")}; the graph is 12`);
  assert.equal(problems.join("\n"), "", "a bot workflow job is silent about whether it holds a bot OIDC token");
});

// ID-38's last sentence. Outside the bot workflows, `id-token: write` is
// allowed — the Pages deploys need it — but only in jobs that do not reference
// `plugins-service`. An OIDC token minted in a job the service's audience
// would accept, from a workflow nobody is holding to BOT-1, is the boundary
// gone by a different door.
//
// One job is named as the exception, and held below to the rule's purpose
// rather than to its letter: Phase 2 step 2 (plugin-phase2-design-2026-11-19
// §4) has `sign.yml`'s `export-assert` fetch the service's export with a bot
// token, because the export is the service speaking to the registry's own
// signer. It is excused by file AND job name, so a second job beside it, or
// the same job name in another file, is still an offender.
const EXPORT_ASSERT = Object.freeze({ file: SIGNER, job: "export-assert" });
const isExportAssert = (j) => j.file === EXPORT_ASSERT.file && j.job === EXPORT_ASSERT.job;

test("`id-token: write` outside the bot workflows never sits beside plugins-service", () => {
  const present = botWorkflows();
  const offenders = allJobs()
    .filter((j) => !present.includes(j.file) && !isExportAssert(j) && mintsToken(j) && namesService(j))
    .map((j) => where(j));
  assert.equal(
    offenders.join(", "),
    "",
    "a workflow outside the bot's own mints an OIDC token in a job that names plugins-service (ID-38)",
  );
  // The floor: `id-token: write` exists somewhere outside them, so the filter
  // above is filtering something. `sign.yml`'s `pages` job is the case.
  const minters = allJobs().filter((j) => !present.includes(j.file) && mintsToken(j));
  assert.ok(
    minters.length >= 1,
    `no job outside ${present.join(", ")} declares id-token: write, and sign.yml's pages job did on ` +
    `2026-09-20; this rule is passing by finding nothing`,
  );
});

// The exception above, held to BOT-1's sentence: a job that holds a bot token
// holds nothing else. `contents: read`, `pull-requests: read` (the merged-PR
// lookup) and the token, no stored secret, no
// artifact either way, no cache, no push, no alarm credential, and the one
// script it runs is the assertion. Watched by adding `contents: write`, a
// `secrets.` read or an upload to the job: each is named below.
test("sign.yml's export-assert holds a bot token and nothing else", () => {
  const job = jobOf(EXPORT_ASSERT.file, EXPORT_ASSERT.job);
  assert.ok(mintsToken(job), `${where(job)} no longer mints a token; drop the exception above with it`);
  assert.ok(code(job).some((l) => /^\s{4}environment:\s*plugins-service\s*$/.test(l)),
    `${where(job)} mints a bot token outside \`environment: plugins-service\`, which bot/lib/oidc.mjs refuses`);
  const lines = code(job);
  const at = lines.findIndex((l) => /^\s{4}permissions:\s*$/.test(l));
  assert.ok(at >= 0, `${where(job)} has no permissions block`);
  const permissions = [];
  for (let i = at + 1; i < lines.length && /^\s{6}\S/.test(lines[i]); i++) permissions.push(lines[i].trim());
  assert.deepEqual(permissions.sort(), ["contents: read", "id-token: write", "pull-requests: read"],
    `${where(job)} does not ask for exactly \`contents: read\`, \`pull-requests: read\` and the token`);
  const FORBIDDEN = [
    [/secrets\./, "a stored secret"],
    [/actions\/(upload|download)-artifact/, "an artifact"],
    [/actions\/cache/, "a cache"],
    [/git push|--step\s+commit/, "a push"],
    [/ASTRA_ALERT_/, "the alarm channel's credential"],
    [/persist-credentials:\s*true/, "a persisted checkout credential"],
  ];
  const body = code(job).join("\n");
  const held = FORBIDDEN.filter(([re]) => re.test(body)).map(([, what]) => what);
  assert.deepEqual(held, [], `${where(job)} holds ${held.join(", ")} beside a bot token (BOT-1)`);
  const runs = code(job).filter((l) => /^\s+run:/.test(l)).map((l) => l.trim());
  assert.deepEqual(runs, ['run: node tools/signer/export-assert.mjs --source-commit "$SOURCE_COMMIT"'],
    `${where(job)} runs something besides the assertion`);
  assert.ok(/persist-credentials:\s*false/.test(body), `${where(job)} checks out with its credential persisted`);
  // Exactly the two pinned actions every job here uses, and nothing else: an
  // action is code that runs beside the token.
  const uses = code(job).filter((l) => /^\s+(- )?uses:/.test(l)).map((l) => l.trim().replace(/^- /, ""));
  assert.deepEqual(uses, [
    "uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4",
    "uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4",
  ], `${where(job)} uses an action besides the pinned checkout and setup-node`);
});

// The `bot-state` environment (B-T5.0, BOT-42), held by `load` and `remember`
// and by nothing else.
//
// Its secret is the HMAC key over the poll and sweep memory, and the attack it
// is guarded against is not theft of the key but FORGERY with it: a writer who
// could read that key could sign a sweep memory in which an unregistered tag
// reads as already seen, and `load`'s signature check would pass because the
// forgery carries the real key. What that suppresses is BOT-87 — the only
// detector for a release that silently never reached the service.
//
// So a `bot-state` job holds the key and nothing else: no token, no write
// access, no release feed, no release download. It DOES restore a cache, which
// is the one difference from an `alerts` job and is the whole reason the
// environment exists.
const BOT_STATE_FORBIDDEN = [
  [/^\s+contents:\s*write\s*(#.*)?$/, "`contents: write`; the memory lives in the Actions cache, never in git"],
  [/^\s+id-token:\s*write\s*$/, "a bot OIDC token"],
  [/secrets\.GITHUB_TOKEN|github\.token/, "the GitHub token"],
  [/releases\.atom/, "the releases feed, which is a stranger's bytes"],
  [/gh release download|releases\/download\//, "a release download"],
];

test("every job in environment `bot-state` holds the memory key and nothing else", () => {
  const stateJobs = allJobs().filter((j) => inEnvironment(j, "bot-state"));
  assert.ok(
    stateJobs.length >= 2,
    `${stateJobs.length} job(s) are in environment bot-state and B-T3.1's graph has 2 (load, remember); ` +
    `with none found every loop below runs over nothing`,
  );
  const offenders = [];
  for (const job of stateJobs) {
    code(job).forEach((line, i) => {
      for (const [pattern, what] of BOT_STATE_FORBIDDEN) {
        if (pattern.test(line)) offenders.push(`${job.file}:${job.line + i} (job ${job.job}) holds ${what}`);
      }
    });
  }
  assert.equal(
    offenders.join("\n"),
    "",
    "a job holding the poll memory's signing key can do more than sign the poll memory. Whoever reaches it " +
    "can forge a sweep memory in which an unregistered tag reads as seen, and BOT-87 — the only detector " +
    "for a release that silently never reached the service — goes quiet about it (attack M-6)",
  );
});

// BOT-4 and BOT-5. Two lints, one test, because they fail the same way: a
// dispatch that can be aimed, and a group that can drop or block a run.
//
// **Inputs.** A dispatch of a token-holding workflow may mean exactly one
// thing, "pull now". An input is how it comes to mean "pull THIS release, for
// THIS account" — and whoever may dispatch then chooses whose authority the
// run re-proves. `ingest.yml` had exactly that shape and B-T0.6 removed it.
//
// **Concurrency, since fix No. 2.** Until then the rule was one workflow-level
// group with `cancel-in-progress: false` and none on a job, and it failed the
// other way round: a run whose job never got a runner held the group, and so
// every later run, for ever (2026-10-30, when GitHub would not cancel the run
// and both groups were renamed; `Moderation coverage` for five days from
// 2026-11-05). So now:
//
//   * no workflow-level group — a job that hangs blocks only its own run;
//   * a job is in a group EXACTLY when it holds `contents: write`, the push to
//     `main`. Computed, not listed: a job that gains a write gains the lock in
//     the same edit, and a reader put in the writers' group is red here,
//     because one hung reader would then stop every publication;
//   * that group never cancels (`cancel-in-progress: false`) and QUEUES
//     (`queue: max`), so a third writer waits instead of cancelling the
//     second, whose run has already claimed — the hazard the old rule existed
//     to keep before the claim;
//   * its name carries `vars.ASTRA_BOT_WRITER_EPOCH`, the way past a writer
//     GitHub will not end, without an edit inside TRUST-31's set.
test("a bot workflow takes no dispatch input, and only its writers are serialised, in a group that queues", () => {
  const present = botWorkflows();
  assert.ok(present.length >= 1, "no bot workflow is on disk; this rule has no subject");
  const problems = [];
  const names = new Map();
  let writers = 0;
  for (const file of present) {
    const lines = read(file).split("\n");

    const at = lines.findIndex((l) => /^\s{2}workflow_dispatch:/.test(l));
    assert.ok(at >= 0, `${file} has no workflow_dispatch trigger`);
    let end = at + 1;
    while (end < lines.length && (lines[end].trim() === "" || /^\s{4}/.test(lines[end]))) end++;
    const body = lines.slice(at + 1, end).filter((l) => l.trim() && !l.trim().startsWith("#"));
    if (body.length > 0) {
      problems.push(
        `${file}'s workflow_dispatch carries ${JSON.stringify(body.join(" ").trim())}. BOT-4: a dispatch of a ` +
        `token-holding workflow means "pull now" and nothing else; an input lets whoever may press the button ` +
        `aim one run at one release`,
      );
    }

    for (const trigger of ["repository_dispatch"]) {
      const line = lines.findIndex((l) => new RegExp(`^\\s{2}${trigger}:`).test(l));
      if (line >= 0) problems.push(`${file}:${line + 1} declares ${trigger}, which BOT-4 refuses in a bot workflow`);
    }

    const top = lines.findIndex((l) => /^concurrency:/.test(l));
    if (top >= 0) {
      problems.push(
        `${file}:${top + 1} declares a workflow-level concurrency group. BOT-5: a run whose job never gets a ` +
        `runner then holds every later run for ever; only the writer jobs are serialised`,
      );
    }

    for (const job of allJobs().filter((j) => j.file === file)) {
      const group = jobGroup(job);
      const writes = writesRepo(job);
      if (writes) writers++;
      if (!writes && group) {
        problems.push(
          `${where(job)} is in concurrency group ${group.group} and holds no \`contents: write\`. BOT-5: a job that ` +
          `writes nothing shared needs no lock, and in the writers' group one hung run of it stops every push`,
        );
      }
      if (writes && !group) {
        problems.push(`${where(job)} holds \`contents: write\` and is in no concurrency group: two runs could push at once (BOT-5)`);
      }
      if (!group) continue;
      if (group.cancel !== "false") {
        problems.push(`${where(job)}'s group does not say \`cancel-in-progress: false\`; a newer run could kill a push mid-way (BOT-5)`);
      }
      if (group.queue !== "max") {
        problems.push(`${where(job)}'s group does not say \`queue: max\`; GitHub then keeps one pending job and a third cancels the second, after its claim (BOT-5)`);
      }
      if (!/\$\{\{\s*vars\.ASTRA_BOT_WRITER_EPOCH\s*\|\|\s*'0'\s*\}\}$/.test(group.group)) {
        problems.push(`${where(job)}'s group ${group.group} does not end in the writer epoch, so a writer GitHub will not end could only be passed by an edit inside TRUST-31's set`);
      }
      const stem = group.group.replace(/\$\{\{.*$/, "");
      if (names.has(stem)) problems.push(`${where(job)} shares group ${stem} with ${names.get(stem)}`);
      names.set(stem, where(job));
    }
  }
  assert.ok(writers >= 2, `only ${writers} writer job(s) found; publish and commit both hold contents: write`);
  assert.equal(problems.join("\n"), "", "a bot workflow can be aimed, or one run can block or drop another");
});

// BOT-56. A bot job holding a bot OIDC token or `contents: write` restores no
// Actions cache and downloads no artifact by pattern.
//
// Both are bytes some other job produced. An artifact pattern in the job that
// commits is the door `ingest.yml`'s publish job still has — it downloads
// `pattern: ingest-report-*` — and that is tolerable there only because the
// job that produces them holds no token. In `plugins-ingest.yml` the producing
// job unpacks a stranger's archive, so the credentialled jobs take exactly the
// names `claim` reported and nothing that merely matches them.
test("no token job and no write job in a bot workflow globs an artifact or restores a cache", () => {
  const present = botWorkflows();
  assert.ok(present.length >= 1, "no bot workflow is on disk; this rule has no subject");
  const credentialled = allJobs().filter((j) => present.includes(j.file) && (mintsToken(j) || writesRepo(j)));
  assert.ok(
    credentialled.length >= 4,
    `${credentialled.length} credentialled job(s) found in ${present.join(", ")} and there were 4 on ` +
    `2026-09-20 (claim, ask, report, publish); this rule would pass by finding nothing`,
  );
  const problems = [];
  for (const job of credentialled) {
    const lines = code(job);
    lines.forEach((line, i) => {
      if (/^\s+pattern:\s*\S/.test(line)) {
        problems.push(
          `${job.file}:${job.line + i} (job ${job.job}) downloads artifacts by pattern while holding a ` +
          `credential. BOT-56: a pattern takes whatever was uploaded under a matching name, and the job that ` +
          `uploads in this graph is the one that opened a stranger's archive`,
        );
      }
      if (/uses:\s*actions\/cache/.test(line)) {
        problems.push(
          `${job.file}:${job.line + i} (job ${job.job}) restores an Actions cache while holding a credential. ` +
          `BOT-56: a cache is bytes a pull request can poison`,
        );
      }
    });
  }
  assert.equal(problems.join("\n"), "", "a credentialled bot job takes bytes another job chose the name of");
});

// BOT-55. What `decide` may take from the job that opened the archive, and
// what `publish` and `report` may take from anybody.
//
// `decide` holds nothing — no token, no write, no key — so it is the one place
// in the graph where globbing over other jobs' uploads costs nothing, and it
// is therefore the funnel. Everything downstream of it takes one artifact by
// one exact name. The rule below is the property that makes the funnel real:
// the two `check` artifacts are `facts-` and `listing-` and there is no third.
test("`check` uploads exactly the two artifacts the rest of the graph expects", () => {
  const job = jobOf(INGEST, "check");
  // The `name:` of each upload step, read out of that step and not out of the
  // job: a job-wide scan for `name:` takes every step's own title and every
  // download's artifact too, and reports a job that uploads nine things.
  const uploaded = stepsOf(code(job))
    .filter((s) => s.body.some((l) => /uses:\s*actions\/upload-artifact/.test(l)))
    .map((s) => /^\s+name:\s*(.+?)\s*$/m.exec(s.body.join("\n"))?.[1] ?? "(no name:)");
  assert.deepEqual(
    uploaded,
    ["facts-${{ matrix.submission_id }}", "listing-${{ matrix.submission_id }}"],
    "the job that unpacks a stranger's archive uploads something other than exactly `facts-<submission_id>` " +
    "and `listing-<submission_id>`. A third artifact is a third channel out of the one job in this graph " +
    "that runs code from a release, and nothing downstream validates a name it was not expecting (BOT-55)",
  );
});

// BOT-89, and it is a privacy rule as much as a security one.
//
// The run logs of this repository are public. A binding verdict is a fact
// about a person's GitHub account and the state of a token they hold; an
// eligibility value is a fact about whether the service will let them publish.
// Contract BOT-89: the bot MUST NOT print any of it in a run log, a step
// summary, an artifact or a commit — the job that asks outputs only the
// outcome the bot acts on, and that outcome comes from a closed list of four.
//
// Two assertions, because the list and the output are two different ways to
// leak. A second declared output is a value in the run's own metadata; a fifth
// word in the list is a value the step may write into the one output there is.
test("`ask` declares one output, and the four words it is allowed to contain", () => {
  const job = jobOf(INGEST, "ask");

  assert.deepEqual(
    blockKeys(job, "outputs"),
    ["outcome"],
    "the verdict job declares an output other than `outcome`. BOT-89: what it asked the service is a fact " +
    "about somebody's account, and this repository's run metadata is public — the job outputs the outcome " +
    "the bot ACTS on and nothing it was told",
  );

  const declared = /^\s+ASTRA_ASK_OUTCOMES:\s*(.+)$/m.exec(code(job).join("\n"))?.[1];
  assert.ok(
    declared,
    "the verdict job declares no ASTRA_ASK_OUTCOMES. The four values BOT-89 allows are written in the job " +
    "rather than only inside a script so that a fifth one is a visible edit, and so that this test can see " +
    "the list the step validates against",
  );
  assert.deepEqual(
    declared.trim().split(/\s+/).sort(),
    ["B_BINDING_UNUSABLE", "W_ELIGIBILITY_UNREADABLE", "pass", "shadow"].sort(),
    "the verdict job's outcome vocabulary is not BOT-89's four (`pass`, `B_BINDING_UNUSABLE`, " +
    "`W_ELIGIBILITY_UNREADABLE`, `shadow`). A fifth value is either a verdict reaching a public log, or a " +
    "state the deciding job has no rule for",
  );
});

// BOT-6. The report job runs only after its commit job SUCCEEDED.
//
// `needs: publish` alone does not say that: under `always()` a job runs over a
// dependency that failed, and this is the job that tells the service — and
// through it the author — that something landed. A promise without a commit is
// this registry's oldest defect.
test("`report` cannot outrun the commit whose result it reports", () => {
  const job = jobOf(INGEST, "report");
  const needs = /^\s+needs:\s*(.+)$/m.exec(code(job).join("\n"))?.[1] ?? "";
  assert.match(needs, /\bpublish\b/, "the report job does not wait for publish (BOT-6)");
  const cond = condition(job);
  assert.ok(
    !/always\(\)/.test(cond) || /needs\.publish\.result\s*==\s*'success'/.test(cond),
    `the report job's condition is ${JSON.stringify(cond)}: it runs on always() and never asks whether the ` +
    `commit succeeded, so a failed publish still posts a result the service records as this registry's word`,
  );
});

// A placeholder that exits 0 is the failure this estate has paid for twice.
//
// `plugins-ingest.yml` lands before the scripts of most of its jobs exist, and
// each such step says so and exits non-zero, naming the task that replaces it.
// The mutation this guards is not malice: it is somebody wiring up half a job,
// leaving the other half's placeholder in place, and softening it to an echo
// so the run goes green. The run then reports success for work nobody wrote —
// which is what a release workflow whose comment described a checkout step
// that was never written looked like from outside.
test("a step marked `not built` cannot let its job report success", () => {
  const problems = [];
  let found = 0;
  for (const job of allJobs().filter((j) => j.file === INGEST)) {
    const lines = code(job);
    for (let i = 0; i < lines.length; i++) {
      if (!/^\s+- name:.*\(not built:/.test(lines[i])) continue;
      found++;
      let end = i + 1;
      while (end < lines.length && !/^\s+- (name|uses):/.test(lines[end])) end++;
      const step = lines.slice(i, end).join("\n");
      const label = `${INGEST}:${job.line + i} (job ${job.job})`;
      if (!/\bexit 1\b/.test(step)) {
        problems.push(
          `${label} is marked \`not built\` and cannot fail its job. A placeholder that exits 0 reports ` +
          `success for work nobody has written`,
        );
      }
      if (/^\s+continue-on-error:\s*true\s*$/m.test(step)) {
        problems.push(`${label} is marked \`not built\` and carries continue-on-error: true, which is the same thing`);
      }
      if (!/::error::/.test(step)) {
        problems.push(`${label} is marked \`not built\` and prints no ::error::, so the reason is not in the log`);
      }
    }
  }
  // The floor was here: at least one `not built` step, with 10 on 2026-09-20.
  // B-T5.0 built the last three (`load`, `poll` and `remember`, 2026-09-24),
  // and the floor's own message said to delete it in that commit. The rule
  // stays: it re-arms on the next placeholder anybody writes, and until then
  // it is vacuous on purpose, and says so in the log, not by accident.
  if (found === 0) console.log(`# no \`not built\` step in ${INGEST}: every job is built (B-T5.0 built the last, 2026-09-24)`);
  assert.equal(problems.join("\n"), "", "a placeholder step can let its job report success");
});

// Ops register entry 102 (4). `plugins-moderation.yml`'s `commit` job mapped
// `results` and `main_commit` from `steps.apply.outputs`, and the `apply` step
// wrote neither — `$GITHUB_OUTPUT` appeared nowhere in the file. An output
// nobody writes is an empty string, and here the empty string was read by
// `settled` as "no decision got a result", which pages, and by `report` as a
// commit to name in every result it posts. Same shape as the ingest check
// above (`every step output the workflow reads is one publish-apply writes`),
// one workflow over, and the direction that fails silently.
//
// A PLACEHOLDER is excused and counted: a step whose every line is `set -euo
// pipefail`, an `::error::` echo or `exit 1`. Its outputs are the builder's to
// write, and it fails its job until they are. The shape is read off the lines
// and not off the `(not built: …)` marker in the step's name, because the
// `apply` step carried that marker too until M-T3.4 built its job's compile
// step, while being built itself: excusing it by name is exactly how its two
// outputs went unasked.
test("every output a moderation job hands on is one a step of that job writes", () => {
  const MODERATION = "plugins-moderation.yml";
  const problems = [];
  let asked = 0;
  let excused = 0;
  for (const job of allJobs().filter((j) => j.file === MODERATION)) {
    const lines = code(job);
    const at = lines.findIndex((l) => /^\s+outputs:\s*$/.test(l));
    if (at < 0) continue;
    const indent = lines[at].search(/\S/);
    const steps = stepsOf(job.body);
    for (let i = at + 1; i < lines.length && (lines[i].trim() === "" || lines[i].search(/\S/) > indent); i++) {
      const m = /^\s+([A-Za-z0-9_-]+):\s*\$\{\{\s*steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)\s*\}\}\s*$/.exec(lines[i]);
      if (!m) continue;
      const [, key, id, output] = m;
      const label = `${MODERATION} job \`${job.job}\` output \`${key}\` (steps.${id}.outputs.${output})`;
      const step = steps.find((s) => s.body.some((l) => new RegExp(`^\\s+id:\\s*${id}\\s*$`).test(l)));
      if (!step) { problems.push(`${label}: no step of the job has \`id: ${id}\``); continue; }
      const text = step.body.filter((l) => !l.trim().startsWith("#")).join("\n");
      const run = step.body.findIndex((l) => /^\s+run:\s*\|\s*$/.test(l));
      const script = run < 0 ? [] : step.body.slice(run + 1).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
      if (script.length && script.every((l) => l === "set -euo pipefail" || l === "exit 1" || /^echo "::error::/.test(l))) {
        excused++;
        continue;
      }
      asked++;
      const uses = /^\s+(?:- )?uses:\s*\.\/(\.github\/actions\/[A-Za-z0-9_-]+)\s*$/m.exec(text);
      if (uses) {
        const action = fs.readFileSync(path.join(REPO, uses[1], "action.yml"), "utf8").split("\n");
        const top = action.findIndex((l) => /^outputs:\s*$/.test(l));
        const declared = [];
        for (let k = top + 1; top >= 0 && k < action.length && !/^\S/.test(action[k]); k++) {
          const d = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(action[k]);
          if (d) declared.push(d[1]);
        }
        if (!declared.includes(output)) problems.push(`${label}: ${uses[1]}/action.yml declares no output \`${output}\``);
        continue;
      }
      if (!/\$GITHUB_OUTPUT|\$\{GITHUB_OUTPUT\}/.test(text) || !new RegExp(`\\b${output}(=|<<)`).test(text)) {
        problems.push(
          `${label}: the step writes no \`${output}\` to $GITHUB_OUTPUT, so every job that needs it is handed an ` +
          `empty string — which \`settled\` reads as "no decision got a result"`,
        );
      }
    }
  }
  // The floor: `alert`'s two, which the action declares, `commit`'s two, and
  // since B-T5.1 (2026-10-14) `list`'s six — the work step's five and the
  // history step's `settled` — which were excused while both steps were
  // placeholders. Ten asked and none excused; a step turned back into a
  // placeholder drops the count below the floor.
  assert.ok(asked >= 10, `${asked} output(s) were asked about and there were 10 on 2026-10-14 (and ${excused} excused)`);
  assert.equal(problems.join("\n"), "", "a moderation job hands on an output nothing writes");
});

// Ops register entries 102 (2) and 69. The moderation run's commit job
// regenerates `registry/v1/index.json` and `registry/v1/revocations.json`
// ITSELF, lists them in `paths.txt`, and writes the withdrawal list at the
// serial the signer gives the commit that lands it — one more than the HEAD
// count when that commit touches the list. A workflow step that ran either
// generator again after it would rewrite the list at a serial of its own —
// the HEAD count until entry 69 closed, and a guess from `git status` since
// — and the `apply` step would commit that one, because the path is listed:
// a second writer of a listed path, with every test of the job still green.
// So in this workflow a generator only ever checks.
test("the moderation workflow runs the two generators only as `--check`", () => {
  const MODERATION = "plugins-moderation.yml";
  const offenders = [];
  let seen = 0;
  read(MODERATION).split("\n").forEach((line, i) => {
    if (line.trim().startsWith("#")) return;
    const m = /\bnode\s+(?:\.\/)?tools\/(build-index|build-revocations)\.mjs\b(.*)$/.exec(line);
    if (!m) return;
    seen++;
    if (!/(^|\s)--check(\s|$)/.test(m[2])) offenders.push(`${MODERATION}:${i + 1}: ${line.trim()}`);
  });
  assert.ok(seen >= 2, `${MODERATION} runs ${seen} generator line(s) and held both to --check on 2026-09-22`);
  assert.equal(offenders.join("\n"), "",
    "a moderation step writes a generated document after the commit job listed it, so the commit carries that " +
    "step's serial and not the one the signer assigns the landing commit (ops entries 69, 102)");
});

// And the two readers of what `commit` hands on. `report` composes each result
// from the commit job's `results` and `main_commit` — it has no other way to
// see them, since a job starts from a fresh checkout — and `settled` counts a
// decision as answered only in a run whose `report` succeeded, because a result
// the commit job recorded and nothing posted is exactly the lost decision it
// exists to page for.
test("`report` and `settled` read what `commit` hands on, and `settled` only once `report` succeeded", () => {
  const MODERATION = "plugins-moderation.yml";
  const envOf = (jobName) => {
    const body = jobOf(MODERATION, jobName).body.filter((l) => !l.trim().startsWith("#")).join("\n");
    return (name) => new RegExp(`^\\s+${name}:\\s*(.+?)\\s*$`, "m").exec(body)?.[1] ?? null;
  };
  const report = envOf("report");
  assert.equal(report("ASTRA_RESULTS"), "${{ needs.commit.outputs.results }}",
    "`report` is not handed the commit job's results, so it has nothing to compose a result from");
  assert.equal(report("ASTRA_MAIN_COMMIT"), "${{ needs.commit.outputs.main_commit }}");
  const settled = envOf("settled");
  assert.equal(settled("ASTRA_RESULTS"), "${{ needs.report.result == 'success' && needs.commit.outputs.results || '' }}",
    "`settled` counts the commit job's results whether or not `report` posted them, so a run that posted nothing " +
    "reads as a run that settled everything");
  assert.equal(settled("ASTRA_MAIN_COMMIT"), "${{ needs.commit.outputs.main_commit }}");
});

// Ops register entry 100. A result a commit in history decided is posted by
// `list` BEFORE `commit` — `list` holds the token, `commit` may write — and the
// rows the service answered `accepted` or `duplicate` reach the writer through
// the one channel it already reads: `list`'s job outputs. Nothing else can
// carry them there. `report` posts after `commit`, a token job may not upload
// an artifact (BOT-55) and no credentialled job may touch a cache (BOT-56), and
// another run's artifact needs `actions: read`, which `commit` does not hold.
// This holds the wiring; the next test holds `commit` to having no other way.
test("`list` hands the settled results to `commit` as a job output, from a history step over the full history", () => {
  const MODERATION = "plugins-moderation.yml";
  const list = jobOf(MODERATION, "list");
  const lines = code(list);
  assert.ok(
    lines.some((l) => /^\s+settled:\s*\$\{\{\s*steps\.history\.outputs\.settled\s*\}\}\s*$/.test(l)),
    "`list` hands on no `settled` output from its `history` step, so no answer the service gave ever reaches the " +
    "job that can record it, and every result from history is posted again on every run (ops entry 100)",
  );
  assert.ok(stepsOf(list.body).some((st) => st.body.some((l) => /^\s+id:\s*history\s*$/.test(l))),
    "`list` has no step with `id: history`");
  assert.ok(lines.some((l) => /^\s+fetch-depth:\s*0\s*$/.test(l)),
    "`list` checks out a shallow history, and `holdDeletions` refuses one: the history step would fail every run");
  const commit = code(jobOf(MODERATION, "commit")).join("\n");
  assert.match(commit, /^\s+ASTRA_SETTLED:\s*\$\{\{\s*needs\.list\.outputs\.settled\s*\}\}\s*$/m,
    "`commit` is not handed `list`'s settled rows, so nothing it writes records a result as settled");
});

// B-T5.1, 2026-10-14. The three steps that speak to the service — `list`'s
// work and history steps and `report`'s post — printed `::error::` and exited
// 1 for as long as this file was dark, and the owner's first delist in the
// moderation console sat unsettled through run 38525175920 because of them.
// Nothing here said they were still placeholders: the output check above
// excuses one by design, and only a dispatch runs this file. So the file is
// held to having none, to each call being the script's job by name, with the
// outputs and the shadow it needs, and to the bot token being held by exactly
// the two jobs that make those calls, both in `plugins-service`.
test("the moderation run's service calls are live: each runs its job, and only `list` and `report` mint", () => {
  const MODERATION = "plugins-moderation.yml";
  const jobs = allJobs().filter((j) => j.file === MODERATION);
  assert.ok(jobs.length >= 5, `${MODERATION} has ${jobs.length} jobs and the graph is 5; this would check nothing`);
  assert.deepEqual(jobs.filter(mintsToken).map((j) => j.job).sort(), ["list", "report"],
    "the jobs holding `id-token: write` are not exactly `list` and `report`, the two that call the service");
  for (const job of jobs.filter(mintsToken)) {
    assert.ok(code(job).some((l) => /^\s{4}environment:\s*plugins-service\s*$/.test(l)),
      `${where(job)} mints a bot token outside \`environment: plugins-service\`, which bot/lib/oidc.mjs refuses`);
  }

  const dark = [];
  for (const job of jobs) {
    if (code(job).some((l) => /^\s{4}if:\s*(false|\$\{\{\s*false\s*\}\})\s*$/.test(l))) dark.push(`${where(job)} is \`if: false\``);
    for (const step of stepsOf(job.body)) {
      const lines = step.body.filter((l) => !l.trim().startsWith("#"));
      const run = lines.findIndex((l) => /^\s+run:\s*\|\s*$/.test(l));
      const script = run < 0 ? [] : lines.slice(run + 1).map((l) => l.trim()).filter(Boolean);
      const label = `${MODERATION}:${job.line + step.line} (job ${job.job})`;
      if (lines.some((l) => /\(not built:/.test(l))) dark.push(`${label} is marked \`not built\``);
      if (lines.some((l) => /^\s+if:\s*(false|\$\{\{\s*false\s*\}\})\s*$/.test(l))) dark.push(`${label} is \`if: false\``);
      // `settled`'s last step is this shape on purpose, under an `if:` that
      // makes it the red of a run that lost a decision; a placeholder runs
      // unconditionally.
      const guarded = lines.some((l) => /^\s+if:/.test(l));
      if (!guarded && script.length && script.every((l) => l === "set -euo pipefail" || l === "exit 1" || /^echo "::error::/.test(l))) {
        dark.push(`${label} only prints an error and exits`);
      }
    }
  }
  assert.deepEqual(dark, [], "a step of the moderation run is still a placeholder, so a dispatch cannot settle a decision");

  /** The non-comment text of the step with this id, in this job. */
  const stepText = (jobName, id) => {
    const step = stepsOf(jobOf(MODERATION, jobName).body)
      .find((st) => st.body.some((l) => new RegExp(`^\\s+id:\\s*${id}\\s*$`).test(l)));
    assert.ok(step, `${MODERATION}'s \`${jobName}\` has no step with \`id: ${id}\``);
    return step.body.filter((l) => !l.trim().startsWith("#")).join("\n");
  };
  const work = stepText("list", "work");
  assert.match(work, /^\s+node bot\/moderation-run\.mjs --job list --out moderation\s*$/m,
    "`list`'s work step does not run the list job into the directory its outputs are read from");
  const history = stepText("list", "history");
  assert.match(history, /^\s+node bot\/moderation-run\.mjs --job history --out moderation\s*$/m);
  assert.match(history, /^\s+ASTRA_SHADOW:\s*\$\{\{\s*steps\.work\.outputs\.shadow\s*\}\}\s*$/m,
    "the history step does not read the work step's shadow, so it posts under a mode the list answer never gave");
  const report = code(jobOf(MODERATION, "report")).join("\n");
  assert.match(report, /^\s+run:\s*node bot\/moderation-run\.mjs --job report\s*$/m,
    "`report` does not run the report job, so no result this run produced reaches the service");
});

// B-T5.1 found the other half of an unwritten output: one written and read by
// nobody. `list`'s `refused` was declared, and no job named
// `needs.list.outputs.refused`, so a decision refused at the list never got
// the `refused` result BOT-81 makes final and was re-refused every run. Every
// output `list` hands on must have a reader. Watched failing by deleting the
// commit job's ASTRA_REFUSED line.
test("every output the moderation run's `list` hands on is read by a later job", () => {
  const MODERATION = "plugins-moderation.yml";
  const keys = blockKeys(jobOf(MODERATION, "list"), "outputs");
  assert.ok(keys && keys.length >= 6, `\`list\` hands on ${keys?.length ?? 0} outputs and handed on 6 on 2026-10-14`);
  const others = allJobs().filter((j) => j.file === MODERATION && j.job !== "list").map((j) => code(j).join("\n")).join("\n");
  const unread = keys.filter((k) => !new RegExp(`needs\\.list\\.outputs\\.${k}\\b`).test(others));
  assert.deepEqual(unread, [], "an output `list` hands on is read by no job, so whatever it carries reaches nothing");
});

// The separation the design above rests on, as a canary rather than a header
// comment. Measured 2026-09-23 before this test existed: giving `commit`
// `actions: read`, a named `actions/download-artifact` of another run, or a
// second job with `contents: write` after `report` each left this whole suite
// green. BOT-2 stops a job holding a token AND `contents: write`; nothing
// stopped the writer growing a read of bytes another run chose, or a second
// writer appearing where the answer is.
test("the moderation run's `commit` is its only writer, holds nothing else, and takes no artifact or cache", () => {
  const MODERATION = "plugins-moderation.yml";
  const jobs = allJobs().filter((j) => j.file === MODERATION);
  assert.ok(jobs.length >= 5, `${MODERATION} has ${jobs.length} jobs and the graph is 5; this would check nothing`);
  assert.deepEqual(jobs.filter(writesRepo).map((j) => j.job), ["commit"],
    "a job other than `commit` writes the repository in the moderation run. The header's table gives exactly one " +
    "writer, and a second one beside a token job is where a result the service never answered gets recorded");
  const lines = code(jobOf(MODERATION, "commit"));
  const at = lines.findIndex((l) => /^\s{4}permissions:\s*$/.test(l));
  assert.ok(at >= 0, "`commit` declares no job-level permissions block");
  const granted = [];
  for (let i = at + 1; i < lines.length && /^\s{6}\S/.test(lines[i]); i++) granted.push(lines[i].trim().replace(/\s*#.*$/, ""));
  assert.deepEqual(granted.sort(), ["contents: write", "id-token: none"],
    "`commit` holds a permission beyond `contents: write`. `actions: read` is the one that would let it fetch " +
    "another run's artifact — bytes a different job chose — into the only job that writes `main`");
  const taken = lines.filter((l) => /uses:\s*actions\/(download-artifact|upload-artifact|cache)\b/.test(l));
  assert.deepEqual(taken, [], "`commit` moves bytes through an artifact or a cache; it reads only `needs.list.outputs` and `main` (M-T3.4)");
});

// ── BOT-51's interval, and the two places it is written ─────────────────────
//
// The ingest workflow claims on a schedule whose interval is at most 600 s.
// Since contract amendment A6 that is a MUST, recorded in SCOPE-7's token file
// and in ROLL-7's R0 file, and SCOPE-1 makes an interval change a contract
// MINOR version published BEFORE the cron edit. So the cron line is not a
// tuning knob: it is one end of a three-way agreement between this file, the
// token file and a published contract version.
//
// This is the workflow half. RC-R2-2 runs the same comparison from
// `tools/selftest/` once `schema/contract-tokens-v1.json` exists, and the
// interval is asserted here as a literal as well, so that the check says
// something on the day the token file does not exist yet. It did not, when this
// was written; it does now (RC-R2-1 landed it), and the literal is kept because
// the point was never the absence — it is that this half asserts on its own.
//
// **The cron line is read whether it is commented out or not.** The file lands
// dark at R2 exit with the schedule commented and the R3-open commit
// uncomments it (§2.5). A test that only read a live `schedule:` block would
// assert nothing for the whole of R2 and then start asserting, unwatched, in a
// commit about something else.

const BOT51_INTERVAL_SECONDS = 600;
const TOKEN_FILE = path.join(REPO, "schema", "contract-tokens-v1.json");

/** Every `- cron: '…'` in a workflow, live or commented, with its line. */
function crons(file) {
  const out = [];
  read(file).split("\n").forEach((line, i) => {
    const m = /^\s*#?\s*-\s*cron:\s*['"]([^'"]+)['"]/.exec(line);
    if (m) out.push({ expr: m[1], line: i + 1, commented: /^\s*#/.test(line) });
  });
  return out;
}

/** Does the minute field of a cron expression fire at this minute? */
function firesAt(field, minute) {
  return field.split(",").some((part) => {
    const [range, stepText] = part.split("/");
    const step = stepText === undefined ? 1 : Number(stepText);
    if (!Number.isInteger(step) || step < 1) return false;
    let from;
    let to;
    if (range === "*") { from = 0; to = 59; }
    else if (/^\d+-\d+$/.test(range)) { [from, to] = range.split("-").map(Number); }
    else if (/^\d+$/.test(range)) { from = Number(range); to = stepText === undefined ? from : 59; }
    else return false;
    return minute >= from && minute <= to && (minute - from) % step === 0;
  });
}

/**
 * The seconds between two firings of a cron expression, or a reason there is
 * no single such number.
 *
 * Computed from the minutes it actually fires at rather than read off the
 * `/n`, because `/n` is not the interval: `3-40/10` fires at 3, 13, 23 and 33
 * and then waits thirty minutes for the next hour. A rule that read the `10`
 * would call that a 600-second schedule, which is the number BOT-51 is a MUST
 * about.
 */
function cronIntervalSeconds(expr) {
  const fields = expr.trim().split(/\s+/);
  if (fields.length !== 5) return { error: `${JSON.stringify(expr)} is not five cron fields` };
  if (fields.slice(1).some((f) => f !== "*")) {
    return { error: `${JSON.stringify(expr)} is not every hour of every day, so it has no single interval` };
  }
  const fire = [];
  for (let m = 0; m < 60; m++) if (firesAt(fields[0], m)) fire.push(m);
  if (fire.length < 2) return { error: `${JSON.stringify(expr)} fires ${fire.length} time(s) an hour` };
  const gaps = fire.map((m, i) => (i === 0 ? fire[0] + 60 - fire[fire.length - 1] : m - fire[i - 1]));
  const distinct = [...new Set(gaps)];
  if (distinct.length !== 1) {
    return { error: `${JSON.stringify(expr)} fires at uneven gaps of ${distinct.join(", ")} minutes` };
  }
  return { seconds: distinct[0] * 60, minutes: fire };
}

/** Every `{path, value}` in the token file that looks like the ingest interval. */
function tokenFileIngestIntervals() {
  const json = JSON.parse(fs.readFileSync(TOKEN_FILE, "utf8"));
  const found = [];
  const walk = (node, at) => {
    if (Array.isArray(node)) { node.forEach((v, i) => walk(v, `${at}[${i}]`)); return; }
    if (node === null || typeof node !== "object") return;
    const context = JSON.stringify(node);
    for (const [key, value] of Object.entries(node)) {
      if (typeof value === "number" && /interval/i.test(key) && /ingest/i.test(context) && !/moderation/i.test(context)) {
        found.push({ path: `${at}.${key}`, value });
      }
      walk(value, `${at}.${key}`);
    }
  };
  walk(json, "$");
  return found;
}

test("the ingest cron is BOT-51's interval, and the token file agrees once it exists", () => {
  const found = crons(INGEST);
  assert.equal(
    found.length,
    1,
    `${INGEST} carries ${found.length} cron expression(s) (${found.map((c) => c.expr).join(" | ") || "none"}) ` +
    `and BOT-51 is one schedule. A second one is a second interval, and the token file records one number`,
  );

  const [cron] = found;
  const interval = cronIntervalSeconds(cron.expr);
  assert.ok(!interval.error, `${INGEST}:${cron.line}: ${interval.error}`);
  assert.equal(
    interval.seconds,
    BOT51_INTERVAL_SECONDS,
    `${INGEST}:${cron.line} claims every ${interval.seconds} s and BOT-51 pins ${BOT51_INTERVAL_SECONDS} s. ` +
    `That number is a contract MUST since amendment A6 and is recorded in the token file and in ROLL-7's R0 ` +
    `file; SCOPE-1 makes a change to it a contract MINOR version published BEFORE this line moves. Changing ` +
    `the cron first is the wrong order, and it also silently moves BOT-47's, BOT-76's and BOT-84's alarm ` +
    `bounds, which are all "max(5400 s, 3 × this interval)"`,
  );
  // Minutes off the hour, as BOT-51 words it: the moderation run's cron sits
  // five minutes away from these, so a run of each never starts in the same
  // minute as the other.
  assert.ok(
    !interval.minutes.includes(0),
    `${INGEST}:${cron.line} fires on the hour. BOT-51 says "at minutes off the hour", and BOT-83 puts the ` +
    `moderation run five minutes from these`,
  );

  if (!fs.existsSync(TOKEN_FILE)) {
    // Not a skip. The comparison RC-R2-1's file makes possible is not running,
    // and the reason is a file that does not exist yet — which this test says
    // out loud rather than passing quietly on one of its two halves.
    console.log(
      `note  schema/contract-tokens-v1.json is not on disk (RC-R2-1, due before R2 opens), so the cron above ` +
      `was compared with BOT-51's literal ${BOT51_INTERVAL_SECONDS} and with nothing else. RC-R2-2 runs the ` +
      `same comparison from tools/selftest/ once the file exists.`,
    );
    return;
  }

  const recorded = tokenFileIngestIntervals();
  assert.ok(
    recorded.length >= 1,
    `schema/contract-tokens-v1.json exists and this test found no ingest schedule interval in it. SCOPE-7 ` +
    `says the file carries "the schedule interval of the ingest and moderation workflows (BOT-51; BOT-83)", ` +
    `so either RC-R2-1's generator does not emit it — which is the defect — or it emits it under a shape this ` +
    `walk does not recognise, in which case teach the walk rather than deleting this assertion. A cron and a ` +
    `token file that are never compared are the two ends of SCOPE-1 with nothing between them`,
  );
  for (const { path: at, value } of recorded) {
    assert.equal(
      value,
      interval.seconds,
      `the token file records ${value} s for the ingest schedule at ${at} and ${INGEST}:${cron.line} claims ` +
      `every ${interval.seconds} s. The service computes BOT-47's silence bound from the token file's number ` +
      `and this workflow runs on the other one, so the two disagree about when a missing run is an outage`,
    );
  }
});

// The service path commits through the same file the legacy path does.
//
// `bot/publish-apply.mjs` carries the BOT-33 allow-list, the re-validation and
// the race handling, and its own refusal function says out loud that the
// `publish` job it belongs to is this workflow's. Two committers with two
// allow-lists is two answers to "what may a bot job write", and the second one
// is written by somebody who has not read the first.
test("`plugins-ingest.yml`'s publish job commits through publish-apply and not by hand", () => {
  const job = jobOf(INGEST, "publish");
  const body = code(job).join("\n");
  assert.match(
    body,
    /node bot\/publish-apply\.mjs/,
    "the service path's publish job does not go through bot/publish-apply.mjs. That file is where BOT-33's " +
    "allow-list, INV-12's version check and the two-runs-racing refusal live; a second committer is a second " +
    "answer to what a bot job may write to `main`",
  );
  assert.ok(
    !/^\s+run:[\s\S]*?git (commit|push)/m.test(body.replace(/node bot\/publish-apply\.mjs[\s\S]*/, "")),
    "the service path's publish job runs `git commit` or `git push` of its own before publish-apply.mjs, so " +
    "something reaches `main` without the rules that file holds",
  );
});

// ── environment `bot-state` and its one secret (registry plan B-T5.0) ───────
//
// `bot-state` holds `BOT_STATE_HMAC_KEY`, the key that signs the poll and
// sweep memory in the Actions cache (`bot/lib/poll.mjs`'s `STATE_KEY_ENV`,
// B-T2.6). The whole of BOT-87 rests on that signature: a job that could read
// the key could forge a memory in which an unregistered tag reads as seen, and
// the only detector for a release that silently never reached the service
// would never fire (registry plan B-T5.0, attack M-6). The environment's
// main-only policy stops a BRANCH from reaching the key; this is the half that
// stops a job on `main` from reaching it without anybody deciding it should.
//
// An environment secret is not ambient, so the statement is exact: the key
// reaches a job only through an `environment: bot-state` job, and a line only
// through `secrets.BOT_STATE_HMAC_KEY`. So:
//
//   1. only `plugins-ingest.yml`'s `load` and `remember` may name environment
//      `bot-state` (`poll` reads a stranger's feed and must hold no key;
//      `claim` holds a bot token, and the one-credential-per-job table in that
//      file's header gives it nothing else);
//   2. the key's name appears nowhere in `.github/` except inside a STEP of one
//      of those two jobs, as that step's own `env:` mapping of exactly
//      `${{ secrets.BOT_STATE_HMAC_KEY }}`. A job-level `env:` would hand it to
//      `actions/checkout` and `actions/setup-node` too, and a mention in a
//      `run:` is a key in a shell;
//   3. none of this is vacuous: the two jobs exist and name the environment.
//
// Coordinator request of 2026-09-24, with the environment's creation.
export const STATE_KEY = "BOT_STATE_HMAC_KEY";
export const STATE_ENV = "bot-state";
export const STATE_JOBS = ["plugins-ingest.yml:load", "plugins-ingest.yml:remember"];

/**
 * Every way a set of workflow and action sources lets the sweep-memory key, or
 * its environment, reach something other than `load`'s and `remember`'s steps.
 *
 * @param {{file: string, text: string}[]} sources  `.github/workflows/*` and `.github/actions/**`
 * @returns {string[]} sentences; empty when the key is where it may be
 */
export function stateKeyProblems(sources) {
  const out = [];
  const mapping = new RegExp(`^\\s+${STATE_KEY}:\\s*\\$\\{\\{\\s*secrets\\.${STATE_KEY}\\s*\\}\\}\\s*$`);
  const seenJobs = new Set();
  for (const { file, text } of sources) {
    const lines = text.split("\n");
    const jobsAt = lines.findIndex((l) => /^jobs:\s*$/.test(l));
    // Job spans, as allJobs() computes them, for this one text.
    const spans = [];
    if (jobsAt >= 0) {
      for (let i = jobsAt + 1; i < lines.length; i++) {
        if (/^\S/.test(lines[i])) break;
        const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(lines[i]);
        if (m) spans.push({ job: m[1], start: i });
      }
      spans.forEach((s, k) => {
        let end = k + 1 < spans.length ? spans[k + 1].start : lines.length;
        for (let j = s.start + 1; j < end; j++) if (/^\S/.test(lines[j])) { end = j; break; }
        s.end = end;
      });
    }
    const jobAt = (i) => spans.find((s) => i > s.start && i < s.end) ?? null;
    for (const s of spans) {
      const body = lines.slice(s.start, s.end).filter((l) => !l.trim().startsWith("#"));
      const inEnv = body.some((l, i) => new RegExp(`^\\s+environment:\\s*${STATE_ENV}\\s*$`).test(l)
        || (/^\s+environment:\s*$/.test(l) && new RegExp(`^\\s+name:\\s*${STATE_ENV}\\s*$`).test(body[i + 1] ?? "")));
      if (!inEnv) continue;
      const id = `${file}:${s.job}`;
      seenJobs.add(id);
      if (!STATE_JOBS.includes(id)) {
        out.push(`${file}:${s.start + 1} job \`${s.job}\` names environment \`${STATE_ENV}\`, so it can read ${STATE_KEY}; ` +
          `only ${STATE_JOBS.join(" and ")} may`);
      }
    }
    lines.forEach((line, i) => {
      if (line.trim().startsWith("#") || !line.includes(STATE_KEY)) return;
      const s = jobAt(i);
      const id = s ? `${file}:${s.job}` : null;
      const at = `${file}:${i + 1}`;
      if (!s || !STATE_JOBS.includes(id)) {
        out.push(`${at} names ${STATE_KEY} outside ${STATE_JOBS.join(" and ")}`);
        return;
      }
      const stepsAt = lines.slice(s.start, s.end).findIndex((l) => /^\s{4}steps:\s*$/.test(l));
      if (stepsAt < 0 || i <= s.start + stepsAt) {
        out.push(`${at} names ${STATE_KEY} at job level in \`${s.job}\`; map it in the one step that uses it, so ` +
          "checkout and setup-node never hold it");
        return;
      }
      if (!mapping.test(line)) {
        out.push(`${at} names ${STATE_KEY} other than as a step's \`env:\` mapping of \${{ secrets.${STATE_KEY} }}`);
      }
    });
  }
  for (const id of STATE_JOBS) {
    if (!seenJobs.has(id)) out.push(`${id} does not name environment \`${STATE_ENV}\`, so the key has nowhere it may be read`);
  }
  return out;
}

function githubSources() {
  const out = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { walk(full); continue; }
      if (!/\.(ya?ml|mjs|js|sh)$/.test(e.name)) continue;
      out.push({ file: path.relative(DIR, full).startsWith("..") ? path.relative(REPO, full) : path.basename(full), text: fs.readFileSync(full, "utf8") });
    }
  };
  walk(DIR);
  const actions = path.join(REPO, ".github", "actions");
  if (fs.existsSync(actions)) walk(actions);
  return out;
}

test("only `load` and `remember` reach BOT_STATE_HMAC_KEY, each in one step's env, through environment `bot-state`", () => {
  const sources = githubSources();
  assert.ok(sources.length >= 10, `read ${sources.length} file(s) under .github/; the walk stopped reading`);
  assert.deepEqual(stateKeyProblems(sources), [],
    "the sweep-memory key can reach a job or a line other than load's and remember's own steps");

  // The predicate, watched saying no on the real file broken one way at a
  // time. Each break is asserted to change the bytes, so a break that matched
  // nothing cannot pass as a check that caught it.
  const ingest = sources.find((s) => s.file === "plugins-ingest.yml");
  assert.ok(ingest, "plugins-ingest.yml is not among the sources");
  const mapLine = `          ${STATE_KEY}: \${{ secrets.${STATE_KEY} }}`;
  const once = (text, anchor, replacement) => {
    const n = text.split(anchor).length - 1;
    assert.equal(n, 1, `the break's anchor ${JSON.stringify(anchor)} matched ${n} time(s)`);
    return text.replace(anchor, replacement);
  };
  const job = (name) => {
    const m = new RegExp(`^  ${name}:\\n`, "m").exec(ingest.text);
    assert.ok(m, `plugins-ingest.yml has no job ${name}`);
    return m;
  };
  job("poll"); job("load"); job("remember");
  const withText = (text) => sources.map((s) => (s === ingest ? { ...s, text } : s));
  const breaks = [
    ["`poll` joins environment bot-state",
      once(ingest.text, "\n  poll:\n", "\n  poll:\n    environment: bot-state\n"), ["`poll`", "only"]],
    ["`load` loses environment bot-state",
      ingest.text.replace(/(\n  load:\n(?:.*\n)*?)    environment: bot-state\n/, "$1"), ["load", "does not name environment"]],
    ["the key mapped at job level",
      once(ingest.text, "\n  poll:\n", `\n  poll:\n    env:\n      ${STATE_KEY}: \${{ secrets.${STATE_KEY} }}\n`), ["outside"]],
    ["the key named in a workflow-level env",
      once(ingest.text, "env:\n  DRY_RUN:", `env:\n  ${STATE_KEY}: \${{ secrets.${STATE_KEY} }}\n  DRY_RUN:`), ["outside"]],
  ];
  // A step-level mapping inside `load` is green, and the same line in a `run:`
  // is not: built on whatever step `load` has today, placeholder or real.
  const loadRun = /(\n  load:\n(?:.*\n)*?      - name: [^\n]*\n)/.exec(ingest.text);
  assert.ok(loadRun, "plugins-ingest.yml's load job has no step to build the step-level cases on");
  const stepEnv = ingest.text.replace(loadRun[1], `${loadRun[1]}        env:\n${mapLine}\n`);
  assert.notEqual(stepEnv, ingest.text);
  if (!ingest.text.includes(mapLine)) {
    assert.deepEqual(stateKeyProblems(withText(stepEnv)), [], "a step-level mapping inside load was refused");
  }
  breaks.push(["the key echoed in a run script",
    ingest.text.replace(loadRun[1], `${loadRun[1]}        run: echo "$${STATE_KEY}"\n`), ["other than as a step's"]]);
  for (const [how, text, words] of breaks) {
    assert.notEqual(text, ingest.text, `the break "${how}" changed nothing`);
    const said = stateKeyProblems(withText(text)).join("\n");
    assert.ok(said, `${how}: the key reached somewhere new and the lint was silent`);
    for (const w of words) assert.ok(said.includes(w), `${how}: red, but not naming ${JSON.stringify(w)}: ${said}`);
  }
});

// B-T3.6 step 1: R3 opened with `DRY_RUN: "true"` committed, and B-T3.6's own
// commit sets it "false" (2026-10-13). The committed value is one of the two,
// and while it is anything but "false" the publish job commits on the runner
// and never pushes.
// The flag is read in ONE place — the apply step — and the direction a typo
// errs in is the withholding one: `!= "false"`, never `== "true"`. Watched
// failing by keying the guard on `== "true"`, and by dropping `--dry-run`.
test("`plugins-ingest.yml` never pushes while DRY_RUN is not exactly false", () => {
  const src = read(INGEST);
  assert.match(src, /^env:\n\s+DRY_RUN:\s*"(true|false)"\s*$/m, "DRY_RUN is not committed as \"true\" or \"false\" at workflow level");
  const body = code(jobOf(INGEST, "publish")).join("\n");
  assert.match(body, /if \[ "\$DRY_RUN" != "false" \]; then dry=\(--dry-run\); fi/,
    "the apply step does not pass --dry-run whenever DRY_RUN is not exactly \"false\"");
  assert.match(body, /node bot\/publish-apply\.mjs[\s\S]*"\$\{dry\[@\]\}"/, "and publish-apply is not handed it");
});

// B-T5.1 (2026-10-14) does for `plugins-moderation.yml` what B-T3.6 did for
// ingest, with one difference that is the reason for this test: there,
// DRY_RUN was always read; here it was committed "true" through R3 and read by
// no step, so it withheld nothing. The committed value is either of the two;
// the `apply` step is its one reader, keyed `!= "false"` with an unset value
// withholding too, and the push is inside that guard. The behaviour — every
// value but "false" pushes nothing — is run in the moderation suite, against a
// real `origin`. Watched failing by keying the guard on `== "true"`, and by
// moving the push out of it.
test("`plugins-moderation.yml` never pushes while DRY_RUN is not exactly false", () => {
  const MODERATION = "plugins-moderation.yml";
  const src = read(MODERATION);
  assert.match(src, /^env:\n\s+DRY_RUN:\s*"(true|false)"\s*$/m, "DRY_RUN is not committed as \"true\" or \"false\" at workflow level");
  const readers = allJobs().filter((j) => j.file === MODERATION && code(j).some((l) => /\bDRY_RUN\b/.test(l))).map((j) => j.job);
  assert.deepEqual(readers, ["commit"], "DRY_RUN is read outside the commit job's apply step");
  const body = code(jobOf(MODERATION, "commit")).join("\n");
  const guard = body.indexOf('if [ "${DRY_RUN:-}" != "false" ]; then');
  assert.ok(guard >= 0, "the apply step does not withhold the push whenever DRY_RUN is not exactly \"false\"");
  const els = body.indexOf("\n            else\n", guard);
  const push = body.indexOf("git push origin HEAD:main");
  const end = body.indexOf("\n            fi\n", guard);
  assert.ok(els > guard && push > els && push < end && body.indexOf("git push", end) < 0,
    "the push is not inside the DRY_RUN guard's live branch");
});

// `--service-path` lets publish-apply write an identity record and an alert
// record. The legacy path never binds a listing (BOT-77), so the flag belongs
// to exactly one workflow. Watched failing by adding it to ingest.yml.
test("only `plugins-ingest.yml` hands publish-apply `--service-path`", () => {
  const passing = files.filter((f) => read(f).split("\n").some((l) => !l.trim().startsWith("#") && l.includes("--service-path")));
  assert.deepEqual(passing, [INGEST], "a workflow other than the service path's publish job may write identity records");
});

// The catalogue's early warning (tools/lib/index-budget.mjs) as `build-index.yml`
// runs it: the step's own `run:` block, executed with bash from the repository
// root against candidates on either side of each line. A rule inside a
// workflow step is a rule with no test, so the rule lives in the module and this
// holds the step to calling it: a renamed export, a misspelt member or a
// `::warning::` that went to stderr would all leave the job green and the
// annotation missing, which is exactly the silence the step exists to end.
// Watched failing by testing `b.over` instead of `b.near` in the step.
//
// Contract 6.55.0: the lines are 70% of the CEILING, which is 1,048,576 while the
// generator has not stated that the floor reads 2 MiB (`FLOOR_READS_2MIB_CATALOGUE`),
// whatever `max_index_bytes` is; and a candidate over that ceiling gets a second
// annotation. Watched failing by dropping the `legacyOver` line from the step.
test("`build-index.yml`'s early-warning step annotates a candidate past 70% of its ceiling, names its heaviest listings, and flags the legacy line", async () => {
  const lines = read("build-index.yml").split("\n");
  const step = stepsOf(lines).find((s) => /^\s+- name: The catalogue's early warning/.test(s.body[0]));
  assert.ok(step, "build-index.yml has no early-warning step");
  const at = step.body.findIndex((l) => /^\s+run: \|\s*$/.test(l));
  assert.ok(at >= 0, "the early-warning step has no `run: |` block");
  const indent = /^(\s*)/.exec(step.body[at + 1])[1].length;
  const script = step.body.slice(at + 1).map((l) => l.slice(indent)).join("\n");
  const cap = JSON.parse(fs.readFileSync(path.join(REPO, "policy", "limits.json"), "utf8")).max_index_bytes;
  const { indexCeiling } = await import("../../tools/lib/signed-shape.mjs");
  const ceiling = indexCeiling(cap);
  assert.ok(ceiling <= cap, "the ceiling is above the cap");

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "early-warning-"));
  const png = (size) => `data:image/png;base64,${Buffer.alloc(size, 3).toString("base64")}`;
  const candidate = (heavy) => {
    const doc = {
      signed: {
        schema: "astra.registry.index/1",
        serial: 1,
        plugins: [
          { id: "heavy-one", icon_url: png(heavy) },
          { id: "heavy-two", icon_url: png(Math.floor(heavy / 2)) },
          { id: "heavy-three", icon_url: png(Math.floor(heavy / 3)), readme: "r".repeat(100) },
          { id: "light-four", icon_url: png(100) },
        ],
      },
    };
    const file = path.join(dir, `index-${heavy}.json`);
    fs.writeFileSync(file, `${JSON.stringify(doc, null, 2)}\n`);
    return { file, bytes: fs.statSync(file).size };
  };
  const runStep = (file) => spawnSync("bash", ["-c", script], {
    cwd: REPO, encoding: "utf8", env: { ...cleanEnv(), ASTRA_CANDIDATE: file },
  });
  const warnings = (r) => r.stdout.split("\n").filter((l) => l.startsWith("::warning::"));

  const near = candidate(Math.ceil((ceiling * 0.8 * 3) / 4 / (1 + 1 / 2 + 1 / 3)));
  assert.ok(near.bytes >= Math.ceil(ceiling * 0.7) && near.bytes <= ceiling, `the near fixture is ${near.bytes} bytes, not in the band`);
  const r = runStep(near.file);
  assert.equal(r.status, 0, `the step failed: ${r.stderr}`);
  const [warning, ...rest] = warnings(r);
  assert.ok(warning, `no ::warning:: annotation at ${near.bytes} of ${ceiling} bytes:\n${r.stdout}`);
  assert.equal(rest.length, 0, `a candidate under the legacy line was also called over it:\n${r.stdout}`);
  for (const id of ["heavy-one", "heavy-two", "heavy-three"]) assert.ok(warning.includes(id), `the annotation does not name ${id}`);
  assert.ok(!warning.includes("light-four"), "the annotation named a fourth listing");

  const under = candidate(1000);
  const quiet = runStep(under.file);
  assert.equal(quiet.status, 0, `the step failed: ${quiet.stderr}`);
  assert.ok(!quiet.stdout.includes("::warning::"), `a ${under.bytes}-byte candidate was annotated:\n${quiet.stdout}`);
  assert.match(quiet.stdout, /the unsigned deploy candidate is [0-9,]+ (of [0-9,]+ )?bytes/, "the budget line is missing");

  // Over the legacy line and under the 2 MiB cap: both annotations, the second naming 0.2.7.
  if (ceiling < cap) {
    const legacy = candidate(Math.ceil((ceiling * 1.1 * 3) / 4 / (1 + 1 / 2 + 1 / 3)));
    assert.ok(legacy.bytes > ceiling && legacy.bytes <= cap, `the legacy fixture is ${legacy.bytes} bytes, not between ${ceiling} and ${cap}`);
    const l = runStep(legacy.file);
    assert.equal(l.status, 0, `the step failed over the legacy line: ${l.stderr}`);
    const both = warnings(l);
    assert.equal(both.length, 2, `want the early warning and the legacy alert:\n${l.stdout}`);
    assert.ok(both.some((w) => w.includes("INDEX BUDGET") && w.includes("heavy-one")), "the early warning is missing over the legacy line");
    assert.ok(both.some((w) => w.includes("LEGACY CLIENT LINE") && w.includes("0.2.7")), "the legacy alert is missing");
  }

  const gone = runStep(path.join(dir, "absent.json"));
  assert.equal(gone.status, 0, "a missing candidate failed the step; the gate before it is what fails the job");
  fs.rmSync(dir, { recursive: true, force: true });
});

// ── systems-backfill.yml: who reads strangers, and who writes main (BOT-116) ──

test("the systems back-fill: the job that reads sources can write nothing, and the job that writes sees only rows", () => {
  const BACKFILL = "systems-backfill.yml";
  const jobs = Object.fromEntries(allJobs().filter((j) => j.file === BACKFILL).map((j) => [j.job, j]));
  assert.deepEqual(Object.keys(jobs), ["read", "write"]);
  const lines = read(BACKFILL).split("\n").filter((l) => !l.trim().startsWith("#"));

  // No input, no other trigger, and nothing granted above the jobs.
  const on = lines.indexOf("on:");
  assert.equal(lines.slice(on + 1, lines.findIndex((l, i) => i > on && /^\S/.test(l))).join("\n").trim(), "workflow_dispatch:");
  assert.ok(lines.includes("permissions: {}"));

  const granted = (job) => {
    const body = code(job);
    const at = body.indexOf("    permissions:");
    const out = [];
    for (let i = at + 1; at >= 0 && /^ {6}\S/.test(body[i]); i++) out.push(body[i].trim());
    return out.join();
  };
  assert.equal(granted(jobs.read), "contents: read");
  assert.equal(granted(jobs.write), "contents: write");
  for (const job of Object.values(jobs)) {
    const body = code(job).join("\n");
    assert.equal(condition(job), "github.ref == 'refs/heads/main'", where(job));
    assert.doesNotMatch(body, /\bsecrets\b|environment:|actions\/cache|continue-on-error|inputs\./, where(job));
  }

  // The modes: the reader's own, and the three that open no source. `write`
  // builds no probe and names no token, so it could not read one.
  const modes = (job) => code(job).flatMap((l) => [...l.matchAll(/tools\/source-systems\.mjs (--[a-z-]+)/g)].map((m) => m[1])).join();
  assert.equal(modes(jobs.read), "--rows-out");
  assert.equal(modes(jobs.write), "--apply,--level,--served");
  assert.match(jobs.read.body.join("\n"), /persist-credentials: false/);
  assert.doesNotMatch(code(jobs.write).join("\n"), /manifest-probe|cargo|github\.token|GITHUB_TOKEN|\bgh /);

  // One file crosses, by its exact name.
  const steps = Object.values(jobs).flatMap((j) => stepsOf(code(j))).map((s) => s.body.map((l) => l.trim()).join("\n"));
  assert.match(steps.find((s) => s.includes("actions/upload-artifact@")), /\nname: systems-rows\npath: rows\.json\n/);
  assert.match(steps.find((s) => s.includes("actions/download-artifact@")), /\nname: systems-rows\npath: \$\{\{ runner\.temp \}\}\/systems(\n|$)/);
  assert.equal(steps.filter((s) => /actions\/(up|down)load-artifact@/.test(s)).length, 2);

  // Every gate stands before the one push, and nothing can skip one but having no row.
  const body = code(jobs.write).join("\n");
  const order = ["source-systems.mjs --apply", "source-systems.mjs --level", "build-index.mjs --check", "validate.mjs --allow-staging",
    "tree-modes.mjs HEAD", "trust31-refuse.mjs --refuse-commit HEAD", "source-systems.mjs --served", "rev-parse HEAD^", "git push origin HEAD:main"]
    .map((s) => body.indexOf(s));
  assert.ok(order[0] > 0 && order.every((at, i) => i === 0 || at > order[i - 1]), `the write job's gates are out of order or missing: ${order}`);
  assert.equal(body.split("git push").length, 2, "the write job pushes more than once");
  const conditions = stepsOf(code(jobs.write)).flatMap((s) => s.body.filter((l) => /^\s+if:/.test(l)).map((l) => l.trim()));
  assert.deepEqual([...new Set(conditions)], ["if: steps.apply.outputs.count != '0'"]);
});

// ── passkey-pins.yml: `pull_request_target`, and the head's JSON as data only ─
//
// The operator-acts design's review (finding 4) put this workflow on
// `pull_request_target`, because environment `alerts` admits main alone. That
// event runs main's copy with the base repository's secrets, which is safe
// only while nothing from the head runs. These are the lines that keep it so:
// a checkout of the head, a head ref in a script, or any program but main's
// own reader, and this goes red.
test("passkey-pins.yml reads the head's pin as data only: no head checkout, no head value in a script, main's reader alone", () => {
  const text = read("passkey-pins.yml");
  const lines = text.split("\n");
  assert.match(text, /^on:\n  pull_request_target:\n/m, "the workflow is not on pull_request_target");
  assert.doesNotMatch(text, /^\s+(pull_request|push|workflow_dispatch|schedule):/m, "a second trigger runs it outside main's copy");
  const checkouts = lines.map((l, i) => [l, i]).filter(([l]) => /uses:\s*actions\/checkout@/.test(l));
  assert.ok(checkouts.length >= 2);
  for (const [, i] of checkouts) {
    const block = lines.slice(i + 1, i + 5).join("\n");
    assert.match(block, /ref: \$\{\{ github\.sha \}\}/, "a checkout is not main's commit");
    assert.match(block, /persist-credentials: false/);
  }
  assert.doesNotMatch(text, /ref:\s*\$\{\{\s*github\.(event\.pull_request\.head|head_ref)/, "the head is checked out");
  assert.doesNotMatch(text, /git (fetch|checkout|pull)|actions\/download-artifact|actions\/cache|npm |npx |yarn |pnpm /, "the head reaches the runner as something other than the pin's bytes");
  // Every `${{ github.event... }}` sits in an `env:` value, never in a script.
  const inRun = [];
  let inScript = false;
  let scriptIndent = 0;
  for (const l of lines) {
    const ind = l.search(/\S/);
    if (/^\s+run: \|\s*$/.test(l)) { inScript = true; scriptIndent = ind; continue; }
    if (inScript && l.trim() !== "" && ind <= scriptIndent) inScript = false;
    if ((inScript || /^\s+run: [^|]/.test(l)) && /\$\{\{\s*github\.event/.test(l)) inRun.push(l.trim());
  }
  assert.deepEqual(inRun, [], "a pull request's value is interpolated into a script");
  // Main's reader is the only program run, and the head's file only its `--head`.
  const programs = lines.filter((l) => /\bnode\s/.test(l) && !l.trim().startsWith("#")).map((l) => l.trim());
  assert.deepEqual(programs, [
    "node tools/passkey-pins.mjs --base bot/lib/operator-passkeys.json --head head-pin.json --out verdict.json",
    // Contract 6.48.0: the fingerprint channel's own root sender, over the verdict the reader wrote.
    "run: node tools/lib/passkey-pins-send.mjs --verdict verdict.json",
  ]);
  assert.match(text, /Accept: application\/vnd\.github\.raw/);
  const touching = lines.filter((l) => /head-pin\.json/.test(l) && !l.trim().startsWith("#")).map((l) => l.trim());
  assert.equal(touching.length, 2);
  assert.match(touching[0], /^\| head -c \d+ > head-pin\.json \|\| : > head-pin\.json$/, "the fetch does more with the head's bytes than write them");
  assert.equal(touching[1], programs[0], "the head's bytes are opened somewhere besides the reader's `--head`");
});
