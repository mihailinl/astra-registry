#!/usr/bin/env node
//
// Does this pull request change the tree the owner acknowledged for the bot?
//
//   node tools/trust31-pr-check.mjs --base <commit> --head <commit> [--merge <commit>]
//                                   [--branch <name>] [--repo <owner/name>] [--head-repo <owner/name>]
//                                   [--dir <checkout>] [--read-url <service>]
//   node tools/trust31-pr-check.mjs --merge <merge commit>        a merged pull request, out of history
//   node tools/trust31-pr-check.mjs --at <commit> [--expect-set <hex>] [--expect-tree <hex>]
//
// ── the failure this closes ─────────────────────────────────────────────────
//
// The signer signs a commit's catalogue only while the bot-code TREE at that
// commit is the one the plugins service holds as acknowledged (contract
// TRUST-31). The tree is a fixed set of paths. After a merge to `main` that
// changes any of them the bot runs on (since contract 7.0.0; until then every
// bot call went to shadow), but no release is signed until the new tree is
// acknowledged: by the service itself for a change outside the trust root, by
// the owner on the site for the rest.
//
// On 2026-11-09 pull request #498, one line in `policy/spdx-allowlist.json`,
// was merged with a note that said "no acknowledgement needed". The note was
// written from memory. The file IS in the set, and three real releases sat
// unpublished for a day. Since contract 6.8.0 the owner can acknowledge a
// branch's tree BEFORE the merge, and then signing never waits;
// nothing told anyone that #498 needed it. This makes it a machine's answer on
// every pull request, and prints the three values the owner compares.
//
// ── the recipe, which is the service's and not this repository's ───────────
//
// `tracked_set_sha256` is the SHA-256 of every entry followed by a newline,
// entries sorted by bytes. `tree_sha256` is the SHA-256 over one line per
// entry, in that order: `<entry> <mode> <object id>`, mode and object id as
// `git ls-tree --full-tree <commit> -- <entry>` prints them, or `<entry> - -`
// for an entry that resolves to nothing.
//
// `bot/tests/code-paths.test.mjs` prints a "set hash" too. That one hashes
// `<blob> <path>` over FILES and carries no mode. It is not what the service
// compares and it is not computed here.
//
// ── where the set is read from ──────────────────────────────────────────────
//
// The contract publishes the set, in a repository this one cannot read. Two
// things here carry it: `ENTRIES` in `bot/tests/code-paths.test.mjs`, the
// registry's copy of the list, and `trust31_tracked_set_sha256` in
// `schema/contract-tokens-v1.json`, the digest the contract's own generator
// computed over its block. The list is read from the first, AT EACH COMMIT,
// out of git objects, and its digest is held to the second. Where they
// disagree this check says it cannot answer, and is red: a tree digest over
// the wrong list is the "no acknowledgement needed" of #498 with a number on
// it.
//
// `ENTRIES` opens with `...WORKFLOWS`, two paths declared forty lines above
// it. A count of the quoted strings between its brackets finds 72 where the
// set has 74, so the reader below follows a spread to its declaration and
// refuses anything that is neither a string nor a spread.
//
// ── what is compared ────────────────────────────────────────────────────────
//
// The base against the MERGE RESULT, which is what `main` would carry: the
// pull request's merge commit when one is given, otherwise the tree
// `git merge-tree` writes for the two. The head is read as well, because the
// owner acknowledges the head: an acknowledgement binds a tree, so a head
// whose tree is not the merge result's (`main` moved inside the set after the
// branch left it) would be acknowledged and the signer would wait anyway.
//
// Exit 0: nothing in the set or the tree moves, or the service answers that
// exactly this tree is acknowledged. Exit 1: it moves. Exit 2: this check
// could not read what it needed, which is red and is not an answer.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";

import { cleanEnv } from "./lib/git-env.mjs";

/** The registry's copy of TRUST-31's lists, and the contract's token file (tools/lib/trust31-set.mjs). */
export { LEGACY_SET_FILE, SET_FILE, TOKEN_FILE } from "./lib/trust31-set.mjs";
import { LEGACY_SET_FILE, SET_FILE, TOKEN_FILE } from "./lib/trust31-set.mjs";
/** The member that carries the set's digest. */
export const TOKEN_MEMBER = "trust31_tracked_set_sha256";
/** Since contract 6.43.0: the trust root's list (`root` in SET_FILE, `ROOT` in LEGACY_SET_FILE), and its digest's member. */
export const ROOT_LIST = "ROOT";
export const ROOT_TOKEN_MEMBER = "trust31_root_set_sha256";
/** This check and its workflow. A pull request that edits either is told so. */
export const OWN_FILES = ["tools/trust31-pr-check.mjs", ".github/workflows/trust31-set.yml"];

export const NOT_TOUCHED =
  "TRUST-31: this PR does not touch the bot's acknowledged tree; no acknowledgement is needed";
export const CHANGED =
  "TRUST-31: this PR changes the bot's acknowledged tree. If it is merged before the owner acknowledges " +
  "the tree, the bot runs on but no new release is signed until he does.";
export const PRE_ACKNOWLEDGED =
  "TRUST-31: this PR changes the bot's acknowledged tree, and the owner has acknowledged exactly this tree " +
  "before the merge.";
export const ROOT_NEEDS_OWNER =
  "TRUST-31: this PR changes the trust root, so it needs the owner's pre-ack. If it is merged before he " +
  "acknowledges its tree, the signer signs nothing until he does, withdrawals included.";
export const AUTO_ON_MERGE =
  "TRUST-31: this PR changes the bot's acknowledged tree outside the registry's trust root; the service acknowledges " +
  "it on merge when checks pass, unless its own, longer root covers the change (docs/RUNBOOK.md §7.12).";
export const CANNOT_SAY =
  "TRUST-31: this check cannot say what the service will compare.";
export const NO_READ_YET =
  "the service has no read for a pre-acknowledgement yet; this check stays red, and the merge waits for the " +
  "owner's word";

const HEX40 = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

// The set's reader, its grammar and its recipe live in tools/lib/trust31-set.mjs
// since contract 6.43.0, because the bot's writers refuse a commit into the
// set with the same reading (F1). Re-exported here, where they were.
export {
  CannotRead, covers, entryPath, entryProblems, legacyLists, listsAt, parseEntries, parseLists, setDigest, sortEntries,
} from "./lib/trust31-set.mjs";
import { CannotRead, covers, entryPath, legacyLists, listsAt, setDigest, sortEntries } from "./lib/trust31-set.mjs";

// ── the tree ────────────────────────────────────────────────────────────────

/** `git ls-tree`'s lines, by path. A line of another shape is refused, not skipped. */
export function parseLsTree(text) {
  const rows = new Map();
  for (const line of text.split("\n")) {
    if (!line) continue;
    const m = /^([0-7]{6}) (blob|tree|commit) ([0-9a-f]{40}|[0-9a-f]{64})\t(.+)$/.exec(line);
    if (!m) throw new CannotRead(`a line of git ls-tree is not one: ${JSON.stringify(line.slice(0, 120))}`);
    rows.set(m[4], { mode: m[1], type: m[2], oid: m[3] });
  }
  return rows;
}

/** One line per entry, in the set's order: what `tree_sha256` is taken over. */
export function treeLines(entries, rows) {
  return sortEntries(entries).map((entry) => {
    const row = rows.get(entryPath(entry));
    return { entry, mode: row ? row.mode : "-", oid: row ? row.oid : "-" };
  });
}

export const lineText = (l) => `${l.entry} ${l.mode} ${l.oid}`;
export const treeDigest = (lines) => sha256(lines.map((l) => `${lineText(l)}\n`).join(""));

/** A token file's 64-hex member, or null. */
function tokenMember(tokenText, member) {
  if (tokenText === null) return null;
  try {
    const value = JSON.parse(tokenText)?.[member];
    return typeof value === "string" && HEX64.test(value) ? value : null;
  } catch { return null; } // an unreadable token file names no digest, which is said below
}

/** `lists` as given, or LEGACY_SET_FILE's text read as lists (a tree from before contract 6.48.0, and the tests' sources). */
const listsOf = ({ source, lists }) => lists ?? legacyLists(source);

/**
 * The trust root as one tree carries it (contract 6.43.0): its list, its
 * digest by the set's recipe, and the token file's `trust31_root_set_sha256`.
 * `entries` is null where the tree declares no root. `source` is
 * LEGACY_SET_FILE's text, or `lists` what `listsAt` read; root entries are
 * files, which both readers hold.
 */
export function rootOf(source, tokenText = null, lists = null) {
  const token = tokenMember(tokenText, ROOT_TOKEN_MEMBER);
  const read = listsOf({ source, lists });
  if (read.root === null) return { entries: null, set: null, token };
  const dirs = read.root.filter((e) => e.endsWith("/"));
  if (dirs.length) throw new CannotRead(`${read.file}: \`${ROOT_LIST}\` names directories (${dirs.join(", ")}); the trust root is files`);
  return { entries: read.root, set: setDigest(read.root), token };
}

/** Everything this check knows about one tree: the set it carries, the tree under that set, and its root list. */
export function stateOf({ source, lists = null, tokenText = null, lsTree }) {
  const read = listsOf({ source, lists });
  const entries = read.set;
  const token = tokenMember(tokenText, TOKEN_MEMBER);
  const lines = treeLines(entries, typeof lsTree === "string" ? parseLsTree(lsTree) : lsTree);
  return {
    entries,
    file: read.file,
    set: setDigest(entries),
    token,
    lines,
    tree: treeDigest(lines),
    unresolved: lines.filter((l) => l.mode === "-").map((l) => l.entry),
    root: rootOf(source, tokenText, read),
  };
}

/**
 * Does the pull request change the trust root? Its list, or what one of its
 * files holds, base against merge result, under the merge result's list (the
 * base's when the merge result has none). `baseLines`/`mergedLines` are
 * `treeLines` of that list at each side.
 *
 * `known: false` is a merge result with no ROOT: nothing here can say what is
 * root, so the change is read as the owner's, as every change was before 6.43.0.
 */
export function compareRoot({ base, merged, baseLines = [], mergedLines = [] }) {
  const b = base.root ?? { entries: null, set: null, token: null };
  const m = merged.root ?? { entries: null, set: null, token: null };
  if (m.entries === null) return { known: false, touched: true, setChanged: false, added: [], removed: [], changed: [] };
  const setChanged = b.set !== m.set || (b.token !== null && m.token !== null && b.token !== m.token);
  const before = new Map(baseLines.map((l) => [l.entry, l]));
  const changed = mergedLines.filter((l) => {
    const was = before.get(l.entry);
    return !was || was.mode !== l.mode || was.oid !== l.oid;
  }).map((l) => ({ entry: l.entry, base: before.get(l.entry) ?? null, merged: l }));
  const was = new Set(b.entries ?? []);
  const now = new Set(m.entries);
  return {
    known: true,
    touched: setChanged || changed.length > 0,
    setChanged,
    added: m.entries.filter((e) => !was.has(e)),
    removed: (b.entries ?? []).filter((e) => !now.has(e)),
    changed,
  };
}

/**
 * The base against what `main` would carry.
 *
 * `files` is every path that differs between the two trees, set or not (git's
 * own diff). It is asked a second time, a different way: the entries' lines
 * move exactly when one of those paths is at or beneath an entry, so the two
 * must agree, and where they do not `disagreement` says so and the caller
 * refuses to answer.
 */
export function compare(base, merged, files = []) {
  const setChanged = base.set !== merged.set || (base.token !== null && merged.token !== null && base.token !== merged.token);
  const treeChanged = base.tree !== merged.tree;
  const before = new Map(base.lines.map((l) => [l.entry, l]));
  const after = new Map(merged.lines.map((l) => [l.entry, l]));
  const entries = sortEntries([...new Set([...before.keys(), ...after.keys()])]);
  const changed = [];
  for (const entry of entries) {
    const b = before.get(entry) ?? null;
    const a = after.get(entry) ?? null;
    if (b && a && b.mode === a.mode && b.oid === a.oid) continue;
    changed.push({ entry, base: b, merged: a, files: files.filter((f) => covers(entry, f.path)) });
  }
  // The second asking, under the merge result's set alone, so that a change
  // to the list is not counted as a change to what the list holds.
  const sameEntry = merged.entries.filter((e) => before.has(e));
  const linesMoved = sameEntry.some((e) => before.get(e).mode !== after.get(e).mode || before.get(e).oid !== after.get(e).oid);
  const pathsMoved = files.some((f) => sameEntry.some((e) => covers(e, f.path)));
  const disagreement = linesMoved === pathsMoved ? null :
    `the entries' lines ${linesMoved ? "differ" : "do not differ"} between the two trees, and git's diff of the same ` +
    `two trees ${pathsMoved ? "names" : "names no"} path at or beneath an entry`;
  return {
    setChanged,
    treeChanged,
    added: merged.entries.filter((e) => !before.has(e)),
    removed: base.entries.filter((e) => !after.has(e)),
    changed,
    disagreement,
  };
}

// ── the read of a pre-acknowledgement ───────────────────────────────────────

/** The contract's lifetime of a pre-acknowledgement, and the clock difference allowed on top of it. */
const PROPOSED_LIFETIME_MS = 14 * 24 * 3600 * 1000;
/** The lifetime in words, so the printed instructions and the cap are one number. */
const LIFETIME_WORDS = PROPOSED_LIFETIME_MS % (24 * 3600 * 1000) === 0 && PROPOSED_LIFETIME_MS > 3 * 24 * 3600 * 1000
  ? `${PROPOSED_LIFETIME_MS / (24 * 3600 * 1000)} days` : `${PROPOSED_LIFETIME_MS / (3600 * 1000)} hours`;
/** The read's answer, as contract 6.22.0 states it: its schema, its six members and its six state words. */
export const PROPOSED_SCHEMA = "astra.plugins.trust31-proposed/1";
export const PROPOSED_MEMBERS = ["acknowledged", "expires_at", "schema", "state", "tracked_set_sha256", "tree_sha256"];
export const PROPOSED_STATES = ["none", "pending", "acknowledged", "expired", "annulled", "used"];
const CLOCK_SLACK_MS = 5 * 60 * 1000;
const READ_PATH = "/plugins/v1/trust31/proposed";
const MAX_ANSWER_CHARS = 64 * 1024;
// The one spelling the service writes (minice plugins-api bot/proposed.rs): whole seconds, UTC, `Z`.
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
/** `expires_at` as milliseconds, or null when it is not a real time in the service's spelling (2026-11-31, T24:00:00). */
function expiryOf(value) {
  if (typeof value !== "string" || !RFC3339.test(value)) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value.replace("Z", ".000Z") ? ms : null;
}

/** The address asked, from the service's base address (or from the whole endpoint, which is accepted too). */
export function readEndpoint(base, head) {
  let url;
  try { url = new URL(base); } catch { return null; }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) return null;
  const trimmed = url.pathname.replace(/\/+$/, "");
  url.pathname = trimmed.endsWith(READ_PATH) ? trimmed : `${trimmed}${READ_PATH}`;
  url.search = `?head=${head}`;
  return url.href;
}

/**
 * Has the owner acknowledged exactly this tree, at this head, before the merge?
 *
 * The read the service owner agreed (2026-11-10), deployed as contract 6.21.0
 * and, since 6.22.0, with `schema` and `state`: `GET {service}/plugins/v1/
 * trust31/proposed?head=<40 lowercase hex>`, public, no credential. Always 200
 * for a well-formed head, with exactly `{schema, state, acknowledged,
 * tree_sha256, tracked_set_sha256, expires_at}`: `state` is one of none,
 * pending, acknowledged, expired, annulled, used; `acknowledged` is true only
 * for `acknowledged`; `pending` and `acknowledged` carry the two digests and the
 * expiry, the other four carry `null`. A malformed head is 422. Until
 * 2026-12-14 this read wanted the four-member shape the service no longer
 * sends, so every acknowledged pull request read as red "unreadable".
 *
 * `expires_at` is RFC 3339 in whole seconds with `Z`, the one spelling the
 * service writes; a number (the first draft's Unix seconds), an offset, a
 * fraction or a date that does not exist is unreadable. It is also held to the
 * lifetime of a pre-acknowledgement, so a far-off time is never read as one.
 *
 * `ok` is true for one answer only. Everything else is red with its reason,
 * and `kind` keeps "the service did not answer" (429, 5xx, no connection, 10
 * seconds — run it again later) apart from "not acknowledged" (an answer).
 */
export async function proposedRead({ url, head, set, tree, fetch = globalThis.fetch, now = Date.now(), timeoutMs = 10_000 }) {
  const red = (kind, reason) => ({ ok: false, kind, reason });
  if (!url) return red("unset", NO_READ_YET);
  if (!HEX40.test(head)) return red("misconfigured", "the head is not 40 lowercase hex, so there is nothing to ask about");
  const endpoint = readEndpoint(url, head);
  if (!endpoint) {
    return red("misconfigured", "TRUST31_PROPOSED_READ_URL is not an https address without a credential, a query or a fragment");
  }

  let answer;
  const abort = new AbortController();
  let timer;
  try {
    answer = await Promise.race([
      (async () => {
        const res = await fetch(endpoint, { method: "GET", redirect: "error", signal: abort.signal, headers: { accept: "application/json" } });
        return { status: res.status, text: await res.text() };
      })(),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`no answer in ${timeoutMs / 1000} s`)), timeoutMs); }),
    ]);
  } catch (e) {
    abort.abort();
    return red("no-answer", `the service did not answer (${String(e?.message ?? e).split("\n")[0].slice(0, 200)}); run this check again later`);
  } finally {
    clearTimeout(timer);
  }

  const { status, text } = answer;
  if (status === 429 || (Number.isInteger(status) && status >= 500 && status <= 599)) {
    return red("no-answer", `the service did not answer (HTTP ${status}); run this check again later`);
  }
  if (status === 422) return red("refused", "the service calls this head malformed (HTTP 422)");
  if (status !== 200) return red("unreadable", `the service answered HTTP ${JSON.stringify(status)}, which this read does not have`);
  if (typeof text !== "string" || text.length > MAX_ANSWER_CHARS) return red("unreadable", "the service's answer is not a short JSON document");

  let body;
  try { body = JSON.parse(text); } catch { return red("unreadable", "the service's answer is not JSON"); }
  // Contract 6.21.0, with `schema` and `state` since 6.22.0: the answer is exactly these six members. A seventh member,
  // a seventh state or another schema is a body this check does not have, never one it acts on.
  if (body === null || typeof body !== "object" || Array.isArray(body) ||
      JSON.stringify(Object.keys(body).sort()) !== JSON.stringify(PROPOSED_MEMBERS)) {
    return red("unreadable", `the service's answer is not exactly {${PROPOSED_MEMBERS.join(", ")}}`);
  }
  if (body.schema !== PROPOSED_SCHEMA) return red("unreadable", `the service's answer is not \`${PROPOSED_SCHEMA}\``);
  if (!PROPOSED_STATES.includes(body.state)) return red("unreadable", "`state` is not one of the contract's six words");
  // `acknowledged` follows `state`, never the other way round (the service computes it from the state).
  if (body.acknowledged !== (body.state === "acknowledged")) return red("unreadable", "`acknowledged` does not follow `state`");
  if (body.state !== "acknowledged") {
    // `pending` carries the proposed digests and its expiry; the other four carry nulls.
    const carries = body.state === "pending";
    const digestsRead = carries
      ? typeof body.tree_sha256 === "string" && HEX64.test(body.tree_sha256) &&
        typeof body.tracked_set_sha256 === "string" && HEX64.test(body.tracked_set_sha256) && expiryOf(body.expires_at) !== null
      : body.tree_sha256 === null && body.tracked_set_sha256 === null && body.expires_at === null;
    if (!digestsRead) {
      return red("unreadable", `the service says \`state: ${body.state}\` beside values that state does not carry`);
    }
    return red("not-acknowledged", carries
      ? "the tree at this head is proposed and waits for the owner's acknowledgement (state: pending)"
      : `the service holds no live pre-acknowledgement for this head (state: ${body.state})`);
  }
  if (typeof body.tree_sha256 !== "string" || !HEX64.test(body.tree_sha256) ||
      typeof body.tracked_set_sha256 !== "string" || !HEX64.test(body.tracked_set_sha256)) {
    return red("unreadable", "an acknowledged answer's digests are not 64 lowercase hex each");
  }
  const expires = expiryOf(body.expires_at);
  if (expires === null) return red("unreadable", "`expires_at` is not an RFC 3339 time in whole seconds with `Z`");
  if (body.tracked_set_sha256 !== set) {
    return red("mismatch", `the acknowledgement was read under another set: the service says tracked_set_sha256 ${body.tracked_set_sha256}, this check computed ${set}`);
  }
  if (body.tree_sha256 !== tree) {
    return red("mismatch", `the acknowledgement is of another tree: the service says tree_sha256 ${body.tree_sha256}, this check computed ${tree}`);
  }
  if (expires <= now) return red("expired", `the acknowledgement expired at ${new Date(expires).toISOString()}`);
  if (expires > now + PROPOSED_LIFETIME_MS + CLOCK_SLACK_MS) {
    return red("unreadable", `\`expires_at\` is further away than the ${LIFETIME_WORDS} a pre-acknowledgement lasts, so it is not a time this check understands`);
  }
  return { ok: true, kind: "acknowledged", reason: `acknowledged, until ${new Date(expires).toISOString()}`, expiresAt: new Date(expires).toISOString() };
}

// ── the report ──────────────────────────────────────────────────────────────

/** A value a pull request chose (a branch, a file name), as inert text. */
export const shown = (value) => `\`${String(value).replace(/[\u0000-\u001f\u007f`]/g, "?").slice(0, 200)}\``;

const fileLine = (f) =>
  `${f.status} ${shown(f.path)}${f.status === "M" && f.modeBefore !== f.modeAfter ? ` (mode ${f.modeBefore} → ${f.modeAfter})` : ""}`;
const side = (l) => (l ? `${l.mode} ${l.oid}` : "(not in the set)");

/** Where the merge result's root list and the token file's root digest disagree, or null. */
function rootTokenProblem(merged) {
  const r = merged.root;
  if (!r) return null;
  if (r.entries === null) {
    return r.token === null ? null
      : `${TOKEN_FILE} names a trust root (\`${ROOT_TOKEN_MEMBER}\` ${r.token}) and ${merged.file ?? SET_FILE} declares no trust root`;
  }
  if (r.token === null) return `${TOKEN_FILE} names no \`${ROOT_TOKEN_MEMBER}\` at the merge result, and ${merged.file ?? SET_FILE} declares a trust root`;
  if (r.token !== r.set) {
    return `the registry's copy of the trust root (${r.entries.length} files in ${merged.file ?? SET_FILE}, digest ${r.set}) is not ` +
      `the root the contract's token file names (${r.token})`;
  }
  return null;
}

/**
 * The verdict and the text of it. `read` is `proposedRead`'s answer, asked
 * only when the tree changes and an acknowledgement of this head could cover
 * the merge. `root` is `compareRoot`'s answer; without one nothing is known
 * about the root, and a change is the owner's, as before 6.43.0.
 */
export function report({ base, merged, head, diff, refs, read = null, root = null }) {
  const out = [];
  const fork = Boolean(refs.repo && refs.headRepo && refs.repo.toLowerCase() !== refs.headRepo.toLowerCase());
  // The automatic acknowledgement needs a head in the registry's own repository, and that has to be said, not assumed.
  const sameRepo = Boolean(refs.repo && refs.headRepo && !fork);
  const changed = diff.setChanged || diff.treeChanged;
  const rootDiff = root ?? { known: false, touched: true, setChanged: false, added: [], removed: [], changed: [] };
  const tokenProblem = merged.token === null
    ? `${TOKEN_FILE} names no \`${TOKEN_MEMBER}\` at the merge result`
    : merged.token !== merged.set
      ? `the registry's copy of the set (${merged.entries.length} entries in ${merged.file ?? SET_FILE}, digest ${merged.set}) is not the set the ` +
        `contract's token file names (${merged.token})`
      : rootTokenProblem(merged);
  const headCovers = head.set === merged.set && head.tree === merged.tree;
  // Contract 6.43.0: a change outside the trust root, from the registry's own
  // repository, is acknowledged by the service on merge once `suites` and
  // `registry-selftest` pass. The owner's word stays for the root.
  const auto = changed && rootDiff.known && !rootDiff.touched && sameRepo;

  let verdict;
  let exit;
  if (diff.disagreement) {
    verdict = `${CANNOT_SAY} Asked two ways, it got two answers: ${diff.disagreement}.`;
    exit = 2;
  } else if (tokenProblem) {
    verdict = `${CANNOT_SAY} The service compiles the contract's set, and ${tokenProblem}. The digests below are not ones the site will show.`;
    exit = 1;
  } else if (!changed && !(rootDiff.known && rootDiff.touched)) {
    // A root list that moves with nothing in the set is still the owner's:
    // the token file is outside the set.
    verdict = NOT_TOUCHED;
    exit = 0;
  } else if (!fork && headCovers && read?.ok) {
    verdict = `${PRE_ACKNOWLEDGED} Merge it without pushing again, before ${read.expiresAt}.`;
    exit = 0;
  } else if (auto) {
    // Green, as a notice (the narrowing plan's step 0): the service
    // acknowledges such a merge itself once `suites` and `registry-selftest`
    // pass, and the owner gets one notice with «Вернуть». Red here sent
    // agents to ask him for a pre-acknowledgement he did not need to give.
    verdict = AUTO_ON_MERGE;
    exit = 0;
  } else {
    // A root change, or a change whose root cannot be said, stays red: it
    // waits for the owner's pre-acknowledgement.
    verdict = rootDiff.known && rootDiff.touched ? ROOT_NEEDS_OWNER : CHANGED;
    exit = 1;
  }

  out.push("## TRUST-31 set", "", `**${verdict}**`, "");

  if (changed && (exit === 1 || auto) && !tokenProblem) {
    out.push("### What to do", "");
    if (auto) {
      out.push(
        "Nothing from the owner, unless this changes a set file under `bot/` (except `bot/tests/`), `tools/` or `policy/`, " +
        "which the service still counts as its trust root, or `build-index.yml` was edited since the last acknowledged " +
        "version: then have the branch acknowledged first (docs/RUNBOOK.md §7.12). Otherwise, when `suites` and `registry-selftest` pass on the head, the service acknowledges the merge " +
        "commit itself and sends the owner one notice, from which he can pause the bot. " +
        "A pre-acknowledgement of this branch is still possible.",
        "");
    } else if (fork) {
      out.push(
        `This pull request comes from a fork (${shown(refs.headRepo)}). **A fork's branch can never be pre-acknowledged**: the ` +
        `contract lets the owner name only a branch of the registry's own repository (${shown(refs.repo)}). A maintainer pushes ` +
        "the same commits to a branch here and opens the pull request from that branch; this check then prints that branch's values.",
        "");
    } else if (!headCovers) {
      out.push(
        "**Update the branch first.** `main` moved inside the tracked set after this branch left it, so the merge result's tree " +
        `(\`tree_sha256\` ${merged.tree}) is not the head's (${head.tree}). An acknowledgement binds a tree: one given for this ` +
        "head would not cover the merge, and the signer would wait anyway. Merge or rebase `main` into the branch, push, " +
        "and take the new head's values from this check's next run.",
        "");
    } else {
      out.push(
        `The owner acknowledges branch ${shown(refs.branch ?? "(branch not given)")} at head \`${refs.head}\` on the site's operator page ` +
        "(Workshop → operator → \"pre-acknowledge\"), comparing the two digests below with what the page shows. Then merge " +
        "before the acknowledgement expires (the operator page shows when) " +
        "and without pushing again: a new head needs a new acknowledgement.",
        "");
    }
  }

  if (changed || tokenProblem) {
    out.push(
      `### The three values, for ${refs.branch ? `branch ${shown(refs.branch)}` : "the head"}`, "",
      "```",
      `job_workflow_sha (candidate: the head)  ${refs.head}`,
      `tracked_set_sha256                      ${head.set}`,
      `tree_sha256                             ${head.tree}`,
      "```", "");
    if (head.unresolved.length) {
      out.push(`Entries that resolve to nothing at the head (${head.unresolved.length}), which the site lists too: ` +
        `${head.unresolved.map(shown).join(", ")}.`, "");
    }
  }

  if (changed && !tokenProblem && !diff.disagreement) {
    out.push("### Pre-acknowledgement", "");
    if (fork) out.push("Not asked: a fork's branch cannot have one.", "");
    else if (!headCovers) out.push("Not asked: an acknowledgement of this head would not cover the merge (above).", "");
    else if (!read) out.push("Not asked.", "");
    else if (read.ok) out.push(`The service answers that this head is ${read.reason}, with the same two digests.`, "");
    else out.push(`${read.kind === "unset" ? "Not asked: " : "Red: "}${read.reason}.`, "");
  }

  if (changed || (rootDiff.known && rootDiff.touched)) {
    out.push("### The trust root", "");
    if (!rootDiff.known) {
      out.push(`The merge result declares no trust root in ${merged.file ?? SET_FILE}, so what is root cannot be said, and the change is read as the owner's.`, "");
    } else if (!rootDiff.touched) {
      out.push("No root entry and no part of the root list changes.", "");
    } else {
      if (rootDiff.setChanged) {
        out.push(`- the root list: **changed**` +
          (rootDiff.added.length ? `; added ${rootDiff.added.map(shown).join(", ")}` : "") +
          (rootDiff.removed.length ? `; removed ${rootDiff.removed.map(shown).join(", ")}` : "") +
          (!rootDiff.added.length && !rootDiff.removed.length ? "; the token file's root digest moved and the list did not" : ""));
      }
      if (rootDiff.changed.length) {
        out.push(`- root files whose line differs (${rootDiff.changed.length}): ${rootDiff.changed.slice(0, 100).map((c) => shown(c.entry)).join(", ")}` +
          (rootDiff.changed.length > 100 ? `, … and ${rootDiff.changed.length - 100} more` : ""));
      }
      out.push("");
    }
  }

  out.push("### What was read", "",
    `- base: \`${refs.base}\`${refs.baseNote ? ` (${refs.baseNote})` : ""}`,
    `- head: \`${refs.head}\`${refs.branch ? `, branch ${shown(refs.branch)}` : ""}${refs.headRepo ? ` of ${shown(refs.headRepo)}` : ""}`,
    `- merge result, which is what \`main\` would carry: ${refs.mergedNote}`,
    "",
    "| | `tracked_set_sha256` | `tree_sha256` | entries |",
    "|---|---|---|---|",
    `| base | \`${base.set}\` | \`${base.tree}\` | ${base.entries.length} |`,
    `| merge result | \`${merged.set}\` | \`${merged.tree}\` | ${merged.entries.length} |`,
    `| head | \`${head.set}\` | \`${head.tree}\` | ${head.entries.length} |`,
    "",
    `- the set (which paths count): ${diff.setChanged ? "**changed**" : "unchanged"}` +
      (diff.added.length ? `; added ${diff.added.map(shown).join(", ")}` : "") +
      (diff.removed.length ? `; removed ${diff.removed.map(shown).join(", ")}` : "") +
      (diff.setChanged && !diff.added.length && !diff.removed.length ? "; the token file's digest moved and the list did not" : ""),
    `- the tree (what those paths hold): ${diff.treeChanged ? `**changed**, ${diff.changed.length} ${diff.changed.length === 1 ? "entry's line differs" : "entries' lines differ"}` : "unchanged"}`,
    `- the set's digest against \`${TOKEN_MEMBER}\` in the token file, at the merge result: ${tokenProblem ? "**they disagree**" : "equal"}`,
    "");

  if (diff.changed.length) {
    out.push("### Entries whose line differs, base → merge result", "");
    for (const c of diff.changed) {
      out.push(`- ${shown(c.entry)}: ${side(c.base)} → ${side(c.merged)}`);
      const files = c.files.slice(0, 200);
      for (const f of files) out.push(`  - ${fileLine(f)}`);
      if (c.files.length > files.length) out.push(`  - … and ${c.files.length - files.length} more`);
    }
    out.push("");
  }

  if (refs.ownFiles?.length) {
    out.push(
      `Note: this pull request changes the check itself (${refs.ownFiles.map(shown).join(", ")}). ` +
      (refs.judgedBy ? `It was judged by ${refs.judgedBy}.` : "Read the verdict above as the pull request's own."),
      "");
  }
  return { exit, verdict, text: out.join("\n") };
}

// ── git, and the command line ───────────────────────────────────────────────

function git(dir, args, { fail = true } = {}) {
  try {
    return execFileSync("git", ["-C", dir, ...args],
      { encoding: "utf8", env: cleanEnv(), maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  } catch (e) {
    if (!fail) return null;
    throw new CannotRead(`git ${args.slice(0, 3).join(" ")} …: ${String(e.stderr || e.message).trim().split("\n")[0]}`);
  }
}

const commit = (dir, name) => {
  const out = git(dir, ["rev-parse", "--verify", "--quiet", `${name}^{commit}`], { fail: false });
  if (!out) throw new CannotRead(`${JSON.stringify(name)} is not a commit this checkout has (a shallow clone lacks the base; fetch the history)`);
  return out.trim();
};

/** The state of one tree-ish, read out of git objects and never out of the working tree. */
export function readState(dir, treeish) {
  const lists = listsAt((rel) => git(dir, ["show", `${treeish}:${rel}`], { fail: false }));
  if (lists === null) throw new CannotRead(`neither ${SET_FILE} nor ${LEGACY_SET_FILE} is in ${treeish}, so the set cannot be read there`);
  const lsTree = git(dir, ["ls-tree", "--full-tree", treeish, "--", ...lists.set.map(entryPath)]);
  return stateOf({ lists, tokenText: git(dir, ["show", `${treeish}:${TOKEN_FILE}`], { fail: false }), lsTree });
}

/** Every path that differs between two trees, whether the set names it or not. */
export function diffFiles(dir, a, b) {
  const raw = git(dir, ["diff-tree", "-r", "--no-renames", "--raw", "--no-abbrev", "-z", a, b]).split("\0");
  const files = [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const m = /^:([0-7]{6}) ([0-7]{6}) [0-9a-f]+ [0-9a-f]+ ([A-Z])$/.exec(raw[i]);
    if (!m) throw new CannotRead(`a record of git diff-tree is not one: ${JSON.stringify(raw[i].slice(0, 120))}`);
    files.push({ status: m[3], path: raw[i + 1], modeBefore: m[1], modeAfter: m[2] });
  }
  return files;
}

const USAGE = `usage:
  node tools/trust31-pr-check.mjs --base <commit> --head <commit> [--merge <commit>] [--branch <name>]
                                  [--repo <owner/name>] [--head-repo <owner/name>] [--dir <checkout>]
                                  [--read-url <service>] [--judged-by <text>]
  node tools/trust31-pr-check.mjs --merge <merge commit>
  node tools/trust31-pr-check.mjs --at <commit> [--expect-set <hex>] [--expect-tree <hex>]`;

function parseArgs(argv) {
  const known = ["base", "head", "merge", "branch", "repo", "head-repo", "dir", "read-url", "judged-by", "at", "expect-set", "expect-tree"];
  const args = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i].startsWith("--") ? argv[i].slice(2) : null;
    if (!name || !known.includes(name) || argv[i + 1] === undefined || name in args) return null;
    args[name] = argv[i + 1];
  }
  return args;
}

export async function main(argv = process.argv.slice(2), { env = process.env, write = (s) => process.stdout.write(s), fetch = globalThis.fetch } = {}) {
  const args = parseArgs(argv);
  if (!args || !(args.at || args.merge || (args.base && args.head))) {
    process.stderr.write(`${USAGE}\n`);
    return 2;
  }
  const dir = args.dir ?? process.cwd();
  const emit = (text) => {
    write(`${text}\n`);
    if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${text}\n`);
  };

  try {
    if (args.at) {
      const at = commit(dir, args.at);
      const state = readState(dir, at);
      const wrong = [];
      if (args["expect-set"] && args["expect-set"] !== state.set) wrong.push(`tracked_set_sha256 is ${state.set}, and ${args["expect-set"]} was expected`);
      if (args["expect-tree"] && args["expect-tree"] !== state.tree) wrong.push(`tree_sha256 is ${state.tree}, and ${args["expect-tree"]} was expected`);
      write([
        `job_workflow_sha    ${at}`,
        `tracked_set_sha256  ${state.set}   (${state.entries.length} entries${state.token === state.set ? ", the token file's digest" : ", NOT the token file's digest"})`,
        `tree_sha256         ${state.tree}   (${state.unresolved.length} resolving to nothing${state.unresolved.length ? `: ${state.unresolved.join(", ")}` : ""})`,
        ...(state.root.entries ? [`root_set_sha256     ${state.root.set}   (${state.root.entries.length} files${state.root.token === state.root.set ? ", the token file's digest" : ", NOT the token file's digest"})`] : []),
        ...wrong.map((w) => `WRONG: ${w}`),
        "",
      ].join("\n"));
      return wrong.length ? 1 : 0;
    }

    let base = args.base ? commit(dir, args.base) : null;
    let head = args.head ? commit(dir, args.head) : null;
    let baseNote = null;
    let mergedTree;
    let mergedNote;
    if (args.merge) {
      const merge = commit(dir, args.merge);
      const [first, second, ...more] = git(dir, ["show", "--no-patch", "--format=%P", merge]).trim().split(" ");
      if (!first || !second || more.length) throw new CannotRead(`${merge} is not a merge of two commits`);
      if (head && head !== second) throw new CannotRead(`${merge} merges ${second}, and the head named is ${head}`);
      head = second;
      baseNote = base && base !== first
        ? `the merge commit's first parent; \`--base\` named ${base}, which \`main\` has left since`
        : "the merge commit's first parent";
      base = first;
      mergedTree = merge;
      mergedNote = `commit \`${merge}\`, the pull request's merge commit`;
    } else {
      const written = git(dir, ["merge-tree", "--write-tree", "--no-messages", base, head], { fail: false });
      const tree = written?.split("\n")[0].trim();
      if (tree && HEX40.test(tree)) {
        mergedTree = tree;
        mergedNote = `tree \`${tree}\`, which \`git merge-tree\` writes for the base and the head (no merge commit was given)`;
      } else {
        mergedTree = head;
        mergedNote = `**not available**: the two do not merge cleanly here, so the head \`${head}\` was read in its place`;
      }
    }

    const baseState = readState(dir, base);
    const mergedState = readState(dir, mergedTree);
    const headState = readState(dir, head);
    const files = diffFiles(dir, base, mergedTree);
    const diff = compare(baseState, mergedState, files);
    const rootList = mergedState.root.entries ?? baseState.root.entries;
    const rootLinesAt = (treeish) => (rootList
      ? treeLines(rootList, parseLsTree(git(dir, ["ls-tree", "--full-tree", treeish, "--", ...rootList])))
      : []);
    const root = compareRoot({ base: baseState, merged: mergedState, baseLines: rootLinesAt(base), mergedLines: rootLinesAt(mergedTree) });
    const fork = Boolean(args.repo && args["head-repo"] && args.repo.toLowerCase() !== args["head-repo"].toLowerCase());
    const headCovers = headState.set === mergedState.set && headState.tree === mergedState.tree;
    const read = (diff.setChanged || diff.treeChanged) && !fork && headCovers && mergedState.token === mergedState.set
      ? await proposedRead({ url: args["read-url"] ?? env.TRUST31_PROPOSED_READ_URL ?? "", head, set: headState.set, tree: headState.tree, fetch })
      : null;
    const result = report({
      base: baseState, merged: mergedState, head: headState, diff, read, root,
      refs: {
        base, baseNote, head, mergedNote,
        branch: args.branch || null, repo: args.repo || null, headRepo: args["head-repo"] || null,
        ownFiles: OWN_FILES.filter((p) => files.some((f) => f.path === p)),
        judgedBy: args["judged-by"] || null,
      },
    });
    emit(result.text);
    if (env.GITHUB_ACTIONS === "true") write(`::${result.exit === 0 ? "notice" : "error"} title=TRUST-31 set::${result.verdict.split(". ")[0]}\n`);
    return result.exit;
  } catch (e) {
    if (!(e instanceof CannotRead)) throw e;
    emit(`## TRUST-31 set\n\n**${CANNOT_SAY}** ${e.message}\n`);
    return 2;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  // A crash is not a verdict: 2, not the 1 that means "changed".
  process.exit(await main().catch((e) => { process.stderr.write(`${e?.stack ?? e}\n`); return 2; }));
}
