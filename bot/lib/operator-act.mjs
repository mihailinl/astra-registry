// The tree side of the owner's acts: what an act's facts are on the tree
// (checks 10–12 of `verifyAct`), the act records the bot writes, and the
// owner's approvals as the ingest reads them. The verifier itself — the
// canonical body, the caps, the assertion, the pin's rules and the twelve
// checks — is `bot/lib/operator-act-verify.mjs` since contract 6.48.0, a
// trust-root file; everything there is re-exported here, so a caller imports
// either module and gets one verifier.
//
// The owner's acts on the site, each confirmed by one passkey, verified here
// and nowhere else (astra-plugins-ops `dev/operator-acts-by-passkey-design.md`
// §4.3, as amended by its adversarial review of 2026-10-31).
//
// The plugins service relays an act and verifies nothing; minice-id holds no
// key. What makes an act the owner's is a WebAuthn assertion, made on an act
// page the registry owns, under a key pinned in `bot/lib/operator-passkeys.json`
// — a file inside TRUST-31's set through the `bot/lib/` entry, loaded here by
// literal path from this checkout and never from a tree under test.
//
// `verifyAct` runs the twelve checks of §4.3 in order; the first that fails
// names the code, and nothing is written for a refused act. Checks 1–9 need
// only the act and the pin, so the moderation run's `list` job asks them with
// no tree; checks 10–12 read the tree (`treeView`), and the `commit` job asks
// all twelve again before it applies anything.
//
// What the review changed, and where it lives here:
//   * the act page runs top-level, so `crossOrigin` must be `false` and there
//     is no `topOrigin` (check 5);
//   * `exp` is at most 3 h after `iat` for approve, confirm, cancel and revert,
//     and 24 h for deny and revoke_key (check 9, `LIFETIME_S`);
//   * a deny is never `act_already_answered` (check 12);
//   * in a batch, revoke_key and deny apply first, and an approve signed by a
//     key the batch revokes is refused (`verifyBatch`);
//   * a key added to the pin is `pending` until a second change makes it
//     `active`; only an `active` key signs an act (check 3).


import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { cleanEnv } from "../../tools/lib/git-env.mjs";
import { validate as validateSchema } from "../../tools/lib/jsonschema.mjs";
import { isTime } from "../../tools/lib/time.mjs";
import { readHolds } from "./holds.mjs";
import { loadEntries } from "./moderation.mjs";
import { recordDigest } from "./service-decide.mjs";
import {
  ACTS_DIR, ASSERTION_MEMBERS, CAPS, DENY_DIR, HEX32, HEX40, KID_RE, RECORD_MEMBERS, RECORD_SCHEMA, REVERT_ACTIONS,
  REVOKED_DIR, REVOKED_SCHEMA, RUN_RE, b64urlBytes, canonical, canonicalBody, carries, exact, keyByCredential, keyByKid,
  loadPin, newBatch, pinRefusal, shapeOf, signCountOf, verifyAssertion,
} from "./operator-act-verify.mjs";

export * from "./operator-act-verify.mjs";

export const RECORD_SCHEMA_FILE = new URL("../../schema/operator-act-v1.json", import.meta.url);

/** The act record's schema, read by literal path; a tree under test never supplies it. */
export function actRecordSchema() {
  return JSON.parse(fs.readFileSync(RECORD_SCHEMA_FILE, "utf8"));
}
// ── the tree ────────────────────────────────────────────────────────────────

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function listJson(dir) {
  try {
    return fs.readdirSync(dir).filter((n) => n.endsWith(".json")).sort();
  } catch {
    return [];
  }
}

/** Every act record under `state/acts/` of a registry root, by jti. */
export function readActRecords(root) {
  const dir = path.join(root, ...ACTS_DIR.split("/"));
  const out = new Map();
  for (const name of listJson(dir)) {
    const doc = readJson(path.join(dir, name));
    if (doc && typeof doc.jti === "string" && name === `${doc.jti}.json`) out.set(doc.jti, doc);
  }
  return out;
}

/** A decision record by its id, wherever its month files it. */
function decisionRecord(root, id) {
  const top = path.join(root, "log", "decisions");
  let years = [];
  try {
    years = fs.readdirSync(top);
  } catch {
    return null;
  }
  for (const y of years) {
    let months = [];
    try {
      months = fs.readdirSync(path.join(top, y));
    } catch {
      continue;
    }
    for (const m of months) {
      const f = path.join(top, y, m, `${id}.json`);
      if (fs.existsSync(f)) return readJson(f);
    }
  }
  return null;
}

/** The target an act on this tree would carry, from the tree alone; null when there is none. */
export function factsOf(root, act, target, pin) {
  switch (act) {
    case "approve":
    case "deny": {
      const r = decisionRecord(root, target.held_decision_id);
      if (!r || r.state !== "held" || r.decision_id !== target.held_decision_id) return null;
      const digest = recordDigest(r);
      if (!digest) return null;
      const facts = {
        held_decision_id: r.decision_id, digest, fingerprint: r.fingerprint, plugin_id: r.plugin_id,
        version: r.version, tag: r.tag, repo: r.repo, repository_id: r.repository_id, commit: r.commit,
      };
      return Object.values(facts).every((v) => typeof v === "string") ? facts : null;
    }
    case "confirm":
    case "cancel": {
      const hold = readHolds(root).find((h) => h.id === target.service_decision_id);
      if (!hold || hold.problems.length || !hold.entry) return null;
      const facts = {
        service_decision_id: hold.id, code: hold.entry.decision?.code, plugin_id: hold.entry.decision?.plugin_id,
        held_for: hold.entry.held_for, held_at: hold.entry.held_at,
      };
      return Object.values(facts).every((v) => typeof v === "string") ? facts : null;
    }
    case "revert": {
      const { entries, files } = loadEntries({ root });
      const found = entries.map((e, i) => ({ e, file: files[i] })).filter(({ e }) => e.service_decision_id === target.service_decision_id);
      if (found.length !== 1) return null;
      const { e, file } = found[0];
      if (!REVERT_ACTIONS.includes(e.action)) return null;
      const facts = { service_decision_id: e.service_decision_id, action: e.action, plugin_id: e.plugin, entry: path.basename(file) };
      if (e.action !== "delist") facts.advisory = e.advisory;
      return Object.values(facts).every((v) => typeof v === "string") ? facts : null;
    }
    case "revoke_key": {
      const k = keyByKid(pin, target.kid);
      return k ? { kid: k.kid, credential_id: k.credential_id } : null;
    }
    default:
      return null;
  }
}

/**
 * What a registry root says, for checks 10–12. `root` is the moderation run's
 * one checkout, whose bot and tree are the same commit.
 */
export function treeView(root, { pin, git = defaultGit } = {}) {
  const records = readActRecords(root);
  const counts = new Map();
  for (const doc of records.values()) {
    const k = keyByCredential(pin, doc?.assertion?.credential_id);
    const ad = b64urlBytes(doc?.assertion?.authenticator_data, CAPS.authenticator_data);
    if (!k || !ad) continue;
    counts.set(k.kid, Math.max(counts.get(k.kid) ?? 0, signCountOf(ad)));
  }
  const exists = (rel) => fs.existsSync(path.join(root, ...rel.split("/")));
  const revoked = (kid) => KID_RE.test(String(kid)) && (exists(`${REVOKED_DIR}/${kid}.json`) || keyByKid(pin, kid)?.status === "revoked");
  return {
    root,
    actRecord: (jti) => (HEX32.test(String(jti)) ? records.get(jti) ?? null : null),
    records,
    highestSignCount: (kid) => counts.get(kid) ?? 0,
    revoked,
    isAncestor: (main) => HEX40.test(String(main)) && git.isAncestor(root, main),
    facts: (act, target) => factsOf(root, act, target, pin),
    answered(act, target, batch = newBatch()) {
      switch (act) {
        case "approve": {
          if (batch.denies.has(target.fingerprint) || exists(`${DENY_DIR}/${target.fingerprint}.json`)) {
            return `fingerprint ${target.fingerprint} is denied; an approve never stands beside a deny`;
          }
          if (batch.approvals.has(target.held_decision_id)) return "this held record is already approved in this run";
          for (const doc of records.values()) {
            const b = canonicalBody(doc?.body);
            if (b?.act === "approve" && b.target?.held_decision_id === target.held_decision_id) return "this held record already has the owner's approve";
          }
          return null;
        }
        case "deny":
          return null;
        case "confirm":
        case "cancel": {
          if (batch.holds.has(target.service_decision_id)) return "this hold is already answered in this run";
          const hold = readHolds(root).find((h) => h.id === target.service_decision_id);
          if (hold?.confirm || hold?.cancel) return `the hold already carries a${hold.confirm ? " confirm" : " cancel"} record`;
          return null;
        }
        case "revert": {
          if (batch.reverts.has(target.service_decision_id)) return "this decision is already reverted in this run";
          const { entries } = loadEntries({ root });
          if (entries.some((e) => e.reverses === target.service_decision_id)) return "a log entry already reverses this decision";
          return null;
        }
        case "revoke_key":
          return batch.revoked.has(target.kid) || revoked(target.kid) ? `key ${target.kid} is already revoked` : null;
        default:
          return "unknown act";
      }
    },
  };
}

export const defaultGit = {
  isAncestor(root, commit) {
    try {
      execFileSync("git", ["-C", root, "merge-base", "--is-ancestor", commit, "HEAD"], { stdio: "ignore", env: cleanEnv() });
      return true;
    } catch {
      return false;
    }
  },
};

// ── records ─────────────────────────────────────────────────────────────────

/** `state/acts/<jti>.json`, exactly its six members (§4.5). */
export function actRecord(item, { run, at }) {
  return {
    schema: RECORD_SCHEMA,
    jti: item.jti,
    body: item.body,
    assertion: Object.fromEntries(ASSERTION_MEMBERS.map((m) => [m, item.assertion[m]])),
    run,
    at,
  };
}

/** `state/passkeys/revoked/<kid>.json`. */
export const revokedRecord = ({ kid, at, run }) => ({ schema: REVOKED_SCHEMA, kid, at, run });

/**
 * Why an act record is not one (§4.6), or `[]`: its shape, its name, its
 * canonical body, and its signature under the key its credential names,
 * whatever that key's status is now. Time is not re-checked: the run that
 * wrote it did, and a record stays true after its `exp`.
 */
export function actRecordProblems(doc, { file, pin, schema = actRecordSchema() }) {
  const p = [];
  if (!exact(doc, RECORD_MEMBERS)) return [`${file}: carries ${Object.keys(doc ?? {}).sort().join(",")}, not ${[...RECORD_MEMBERS].sort().join(",")}`];
  for (const e of validateSchema(schema, doc)) p.push(`${file}: ${e.path} ${e.message}`);
  if (doc.schema !== RECORD_SCHEMA) p.push(`${file}: schema ${JSON.stringify(doc.schema)}`);
  if (!HEX32.test(String(doc.jti)) || path.posix.basename(file) !== `${doc.jti}.json`) p.push(`${file}: is not named by its jti`);
  if (!RUN_RE.test(String(doc.run))) p.push(`${file}: run is not a workflow run URL`);
  if (!isTime(doc.at)) p.push(`${file}: at is not a §0.7 time`);
  const shape = shapeOf({ jti: doc.jti, body: doc.body, assertion: doc.assertion }, pin);
  if (!shape.ok) {
    p.push(`${file}: ${shape.why}`);
    return p;
  }
  const key = keyByCredential(pin, doc.assertion.credential_id);
  if (!key) {
    p.push(`${file}: its credential is not a pinned key`);
    return p;
  }
  const v = verifyAssertion({ key, bodyText: doc.body, assertion: doc.assertion, pin });
  if (!v.ok) p.push(`${file}: ${v.why}`);
  return p;
}

export const RECORD_RUN_RE = RUN_RE;

// ── the owner's approvals, as the ingest reads them (design §4.7) ───────────

/**
 * Every approve act on the tree at `root` that the ingest may honour now: its
 * record verifies under its pinned key, its `aud` is this registry's, and its
 * key is `active` NOW and may approve — no revocation record and no
 * `revoked` status. A key revoked after the act was applied is not honoured
 * (§4.7): the release falls back to a moderator's approval with its operator
 * window, or stays held. `exp` is not re-checked: the moderation run applied
 * the act inside it.
 *
 * @returns {{jti: string, kid: string, at: string, target: object}[]}
 */
export function ownerApprovalsAt(root, { pin = loadPin() } = {}) {
  const out = [];
  if (pinRefusal(pin).length) return out;
  const revokedAt = (kid) => fs.existsSync(path.join(root, ...REVOKED_DIR.split("/"), `${kid}.json`));
  for (const doc of readActRecords(root).values()) {
    const body = canonicalBody(doc?.body);
    if (body?.act !== "approve" || body.aud !== pin?.aud) continue;
    if (actRecordProblems(doc, { file: `${ACTS_DIR}/${doc.jti}.json`, pin }).length) continue;
    const key = keyByCredential(pin, doc.assertion.credential_id);
    if (!key || key.status !== "active" || revokedAt(key.kid) || !key.acts?.includes("approve")) continue;
    out.push({ jti: doc.jti, kid: key.kid, at: doc.at, target: body.target });
  }
  return out;
}

