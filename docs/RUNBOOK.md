# Runbook

What to type, as the person who runs this registry. `SECURITY.md` says *why*;
this file says *what*.

**§1 is the one you need most nights** — since the cutover (ROLL-33), a
submission is held in the panel and somebody is waiting. Everything from §2 onwards is key custody, and most of it happens
once a year or once ever.

Everything here assumes one maintainer. Where a bigger team would use a second
pair of eyes, this document says what compensates instead.

---

## Contents

1. [A submission is held — what do I do?](#1-a-submission-is-held--what-do-i-do)
2. [Where each thing lives](#2-where-each-thing-lives)
3. [The root ceremony](#3-the-root-ceremony)
4. [Signing `trust.json`](#4-signing-trustjson)
5. [Rotating the index key](#5-rotating-the-index-key)
6. [Promoting the reserve root](#6-promoting-the-reserve-root)
7. [Withdrawing a plugin](#7-withdrawing-a-plugin)
8. [Testing the chain without any real key](#8-testing-the-chain-without-any-real-key)
9. [Upgrades this runbook is written to accept](#9-upgrades-this-runbook-is-written-to-accept)

---

## 1. A submission is held — what do I do?

**Rewritten in the cutover commit set (ROLL-33; registry plan M-T6.2 commit C).**
Until the cutover this section was the issue procedure: check the `listing`
label, read the bot's comment, type `/approve` or `/reject`. None of that reaches
anything any more (DEC-12, BOT-49). The git history of this file keeps it.

**Where the work arrives.** A submission reaches this registry through the
plugins service (FLOW-2), and the bot's decision is published as a decision
record under `log/decisions/`. Since contract 3.0.0 (DEC-19) the bot holds
only a change of hands on a listing that already exists — `R_IDENTITY_CHANGED`
or `R_BINDING_CHANGED` (`docs/POLICY.md` §3; `R_FIRST_BINDING` is not raised
since contract 7.0.0) — and that waits
for a moderator **in Minice's panel**, at <https://astra.minice.ai/plugins>.
Everything else publishes at once, marked not reviewed. A release that would
have waited before 3.0.0 carries `P_REVIEW_PRIORITY`: read those first, and mark
a version reviewed with `M_REVIEW` in the panel (`docs/POLICY.md` §2.1). The
author hears every outcome as a notice (e-mail and panel; OD-17), so there is no
thread to answer on.

**Deciding.** In the panel, as a moderator whose account holds an enrolled TOTP
factor and an enrolled confirmation channel (MOD-11, TRUST-16). An approval is
honoured whatever its age (contract 5.8.0), and an approved release publishes in
the run that reads the approval (`docs/POLICY.md` §3.2). A first binding has no extra wait since
contract 6.7.0: MIG-31's 14 days became a check of who built it, the owner's
own first binding with a live token is not held at all, and an approval
covers the binding, so the next tag under it is not held again.

**Correcting a category.** A decision published under the wrong category
(game-companion's revoke went out as *Malicious*; it harmed users and was
not malice) is corrected in the panel with `M_CORRECT_CATEGORY`, naming the
applied decision. The bot appends a `correct` entry to the moderation log and
changes nothing else: never edit a published entry by hand. Since 6.7.0
`harmful_behaviour` ("Harms users' accounts, data or resources") is the
category for a plugin that harms its users without malice.

**Alarms page once per state** (2026-10-29). A check that stays red pages
when it turns red, again for a new code or id, and at most once a day for
the same state; green after a page sends "resolved". Approval alerts, the
moderation and ingest alarms, the weekly drill and a refused operator act
page every time. A page you expected and did not get: the state is in the
Actions cache under `astra-alert-state-<workflow>-<job>-*`; deleting those
entries makes the next red page. The state is signed with
`ASTRA_ALERT_STATE_HMAC_KEY`, a secret of environment `alerts` (at least 32
characters, created by the owner); without it, or with a state that does not
verify, every red pages and nothing is remembered. Accepted residual: an older
signed state can be replayed only to quiet pairs (check, code, id) it shows
already paged within the last 24 hours; a new code or id, or a state older
than a day, still pages. It still publishes marked not reviewed: an approval is not a
review.

**What only an operator can do, and where.** Nothing in the normal course.
The moderator's step-up in the panel is the one confirmation a decision needs
(contract 6.6.0), and a takedown above the bound releases by itself once the
trailing 24 hours make room (§7.8, §7.10). The break-glass acts — releasing a
held takedown at once, cancelling a hold, reverting a decision applied in
error — are not panel actions: each is a `workflow_dispatch` of the operator
workflow, by an admin or maintainer, naming the `service_decision_id` (MOD-52;
§7.7), the repair path the plugins service cannot block.

**When the bot says nothing.** Silence is a bug, as it always was. Look at the
`Plugins ingest` run for the submission, and at the coverage canary; an alarm in
the alert group names what it saw.

## 2. Where each thing lives

| Thing | Where |
|---|---|
| Root private keys | Offline: paper/steel + an encrypted attachment in the password manager. Never on a networked machine, never in a repository. |
| Root public keys | `registry/v1/root.json` here, **and** `PRODUCTION_ROOT_KEYS` in `astra-rs/astra-daemon/src/plugins/trust.rs`. Two copies of one fact, on purpose. |
| `trust.json` | Published next to the index; cached by each daemon under `<config>/registry/trust.json`. |
| Index private key | GitHub Environment secret `ASTRA_INDEX_SIGNING_KEY` on the `publish` environment. No required reviewer is configured on it (LM-1). |
| Index public key | Inside the current root-signed `trust.json`. Nowhere else — that is what makes it rotatable. |
| Test keys | `tools/testkeys/`. Public *and* private, committed on purpose, trusted by no shipped build. |

The daemon's copy of `trust.json` lives in `<config>/registry/`, a **sibling** of
`<config>/plugins/` and never a child of it. Plugins run with their own install
directory as the working directory; nothing on the trust path may live inside a
tree the subject can write.

---

## 3. The root ceremony

Once, ever, unless §6 happens. Full rationale in `SECURITY.md` §3–4.

```sh
# On a machine with no network, from removable media:
tools/keygen-root.sh --i-am-offline --out /run/media/$USER/ASTRA-ROOT/keys
```

Then, in this order — the order matters, step 5 is irreversible:

1. Back up **both** private keys to paper/steel **and** to the password manager.
2. Verify the paper copy by transcribing it back and diffing.
3. Copy `root.json` (public only) to the online machine; commit it as
   `registry/v1/root.json`.
4. Paste both public keys into `trust.rs`'s `PRODUCTION_ROOT_KEYS` and run
   `cargo test -p astra-daemon plugins::trust`. The tests prove the keys parse,
   are distinct, and are not the test roots.
5. Wipe the ceremony machine's copies.

Do not skip step 4 in the same sitting. A `root.json` in the repository that the
daemon does not have is a catalogue nobody can verify; the reverse is worse.

---

## 4. Signing `trust.json`

`trust.json` is the only document a root ever signs. It names the index signing
keys and their validity windows.

The `signed` block:

```json
{
  "schema": "astra.registry.trust/1",
  "serial": 8,
  "issued_at": "2026-08-10T00:00:00Z",
  "expires_at": "2027-08-10T00:00:00Z",
  "index_keys": [
    {
      "key_id": "astra-reg-2026a",
      "public_key": "<base64 raw 32-byte Ed25519 public key>",
      "not_before": "2026-08-01T00:00:00Z",
      "not_after": "2026-11-01T00:00:00Z"
    }
  ],
  "reusable_workflow_shas": ["<40-hex commit sha>"]
}
```

Rules the daemon enforces, so get them right before you publish:

- **`serial` must be strictly greater** than the one the daemon already has.
  Equal is rejected, not accepted-as-idempotent: equal serials with different
  contents is exactly what a rollback attempt looks like.
- The signature covers `SHA-256("astra.registry.trust/1" ‖ 0x00 ‖ JCS(signed))`.
  Changing one byte of `signed` after signing invalidates it.
- Unknown fields inside `signed` are preserved and signed, and older daemons
  ignore them. Add fields freely; never repurpose one.
- `reusable_workflow_shas` is the allowlist §5.5 of the plan refers to. Changing
  it is a root ceremony, by construction — that is the point.

### 4.1 First, an index key to delegate to

A `trust.json` that delegates to nothing verifies perfectly and grants nothing —
every catalogue still reads `UNSIGNED`. So the index key comes first.

```sh
sh tools/keygen-index.sh --id astra-index-2026a
```

It writes three files and prints **no secret**: the private key
(`.private.pem`), the same key as the base64 raw seed the GitHub secret takes
(`.seed.b64`, mode 0600), and the public half (`.pub.json`) for the next step.

Unlike the root, this key is *meant* to live in CI. It is delegated, so a leak
costs one re-signing rather than a daemon release — which is the whole reason
the indirection exists. Generate it wherever you will paste it from.

```sh
gh secret set ASTRA_INDEX_SIGNING_KEY --env publish \
  --repo mihailinl/astra-registry < astra-index-2026a.seed.b64
gh secret set ASTRA_INDEX_SIGNING_KEY_ID --env publish \
  --repo mihailinl/astra-registry --body astra-index-2026a
```

### 4.2 Then sign, offline, with the root key on removable media

```sh
node tools/sign-trust.mjs \
  --root-key /run/media/$USER/ASTRA-ROOT/keys/astra-root-2026a.private.pem \
  --index-key-file astra-index-2026a.pub.json \
  --workflow-sha <40-hex commit of AstraPlugins' plugin-release.yml> \
  --out registry/v1/trust.json
```

The tool does no network I/O, so it belongs on the offline machine; carry
`registry/v1/trust.json` — and only that — back.

It refuses, rather than writes, when:

- the key is **not one of the roots published in `root.json`**. This is the
  guard worth having: signing with the reserve key, or last year's, produces a
  document that looks perfect, verifies against itself, and is refused by every
  daemon. You would hear about it from a user, and fixing it means another trip.
- no index key was given — §4.1.
- a `--workflow-sha` is not 40 hex characters. A tag will not do: it can be
  repointed, and this workflow runs inside every plugin author's repository.
- the index key is one of the TEST keys whose private half is committed here.

It verifies what it just signed, with the same code the bot uses, before writing.

`--serial` defaults to one more than the published document's. The daemon
requires **strictly greater**; equal is rejected rather than treated as
idempotent, because equal serials with differing contents is what a rollback
looks like.

### 4.3 Verify before you publish

```sh
node tools/sign-trust.mjs --verify registry/v1/trust.json
```

It prints the signing root, the serial, the expiry, every delegated index key
and the workflow allowlist. Read them: a delegation to the wrong key is
invisible until an install fails.

Then the other side of the wire, a separate implementation of the same
construction:

```sh
cargo test -p astra-daemon plugins::trust
```

`the_production_signers_output_verifies_here` is the one that matters — it feeds
this tool's output to the daemon's verifier, so a canonicalisation or
field-shape drift is a red build instead of a wasted ceremony.

### 4.4 By hand, if you ever need to

The tool is a convenience over four steps. They stay written down so that losing
it is an inconvenience rather than a lockout.

```sh
# 1. Write the `signed` block to trust-signed-block.json.
# 2. Canonicalise and hash it. The digest is over the domain string, a NUL, and
#    the JCS form of `signed`; that NUL is what stops one domain that is a
#    prefix of another from colliding with it.
node -e '
  import("./tools/lib/canonical.mjs").then(({ jcs }) => {
    const fs = require("node:fs"), crypto = require("node:crypto");
    const signed = JSON.parse(fs.readFileSync("trust-signed-block.json", "utf8"));
    const d = crypto.createHash("sha256")
      .update(Buffer.from("astra.registry.trust/1", "utf8"))
      .update(Buffer.from([0]))
      .update(Buffer.from(jcs(signed), "utf8"))
      .digest();
    fs.writeFileSync("trust.digest", d);
  })'

# 3. Sign the digest with the ACTIVE root. -rawin because Ed25519 hashes
#    internally; the message we hand it is our own digest.
openssl pkeyutl -sign -inkey /run/media/$USER/ASTRA-ROOT/keys/astra-root-2026a.private.pem \
  -rawin -in trust.digest -out trust.sig

# 4. Assemble { "signed": …, "signatures": [ { "key_id": …, "sig": base64 } ] }
openssl base64 -A -in trust.sig
```

Then copy `trust.json` — and only `trust.json` — back to the online machine,
verify it as in §4.3, and publish it. Confirm the fingerprint the daemon logs on
acceptance matches the one `keygen-root.sh` printed.

---

## 5. Rotating the index key

On suspicion, and at the 2027 renewal (ROLL-45). **Not quarterly** — that line
was here and in `SECURITY.md` until 2026-09-20 and it describes the model
SERVE-30 replaced, in which the outgoing key stopped after an overlap measured
in days. It does not stop: it keeps signing until **R9b**, and what the
rotation does is start a seven-hour window, not a thirty-day one. Four lines
below, this same section has said so correctly the whole time — which is how a
reader could follow the opening sentence, schedule a quarterly rotation, and
find nothing in the procedure that matched it.

**Nothing here publishes anything by hand.** `trust.json` is committed to
`main` like any other file and reaches a client through the signer's next run:
`.github/workflows/sign.yml` builds one `signed` commit holding all four
documents (D2) and lays the same four over Pages. There is no second publisher,
and a `trust.json` sitting on `main` with no signer run behind it is a document
nobody is serving. Watch the run, then read `signed`'s head and Pages, in that
order — §7.6 and RC-R1-4's check do the same thing every fifteen minutes.

### 5.1 What the signer does on its own, so you do not do it twice

SERVE-30's rotation is implemented in `tools/signer/key-window.mjs` rather than
in shell, and you do not drive any of it. From the **first `signed` commit
whose `trust.json` delegates the incoming key**:

- **every withdrawal list is dual-signed** — the outgoing key's signature
  first, then the incoming key's. Either trust.json verifies it, and the list is
  the document clients refresh most often (within 6 hours, §5.1 of the
  contract), so it is what carries the new key into circulation;
- **the catalogue is not signed by the incoming key for seven hours.** Seven
  against a six-hour refresh is the margin: after it, a client that is still
  running has already fetched the trust.json that delegates the incoming key.
  Until then the signer carries the previous catalogue rather than re-signing
  it.

`astra-index-2026a` is exempt from the seven hours, and that exemption is
load-bearing rather than a courtesy: its window never started, because there
was no `signed` branch when it was delegated.

**The outgoing key keeps signing until R9b**, which now follows R5
(OPEN-OWNER-27). Do not drop it earlier to tidy up. A trust.json that drops a
key the head delegated is read by `key-window.mjs` as **compromise mode** unless
`policy/index-key-retirements.json` at the same commit records that key's
planned retirement from a time already reached (§5.2 step 4; D10, decided
2026-09-23). In compromise mode a catalogue whose gates fail is blocked rather
than carried — which also withholds that run's withdrawal list, because one
commit holds all four documents.

### 5.2 The planned rotation, step by step

1. **OPERATOR ONLY, OWNER APPROVAL — the root ceremony.** Generate the incoming
   index key (§4.1) and sign a `trust.json`, serial +1, whose `index_keys`
   holds **both** the outgoing key and the incoming one with `not_before` =
   today. This is §4's offline ceremony with the active root on removable
   media. **The root private key never passes through an agent's environment,
   shell history or tool logs**; `tools/keygen-root.sh` and
   `tools/sign-trust.mjs` are run by the operator, and if a key ever reaches a
   log, treat it as compromised and redo the ceremony. No rotation begins
   without this step, because SERVE-30's windows count from the first `signed`
   commit whose trust.json delegates the incoming key — until that document
   exists there is nothing for them to count from.
2. **OWNER APPROVAL — the secret.** Add `ASTRA_INDEX_SIGNING_KEY_NEXT` and
   `ASTRA_INDEX_SIGNING_KEY_NEXT_ID` to the `publish` environment, holding the
   incoming key's base64 raw seed and its `key_id`. `bot/lib/sign.mjs` refuses
   the pair if the id is missing, and refuses it if the seed is the same
   Ed25519 key as `ASTRA_INDEX_SIGNING_KEY` — a copy of the first key is not a
   rotation, and two signatures by one key look dual-signed to every reader.
3. Commit the new `trust.json` to `main`. The next signer run publishes it and
   the dual signing above starts by itself.
4. After the overlap, and **not before R9b**, a second root ceremony publishes a
   `trust.json`, serial +1, with the outgoing key removed. **Commit it together
   with `policy/index-key-retirements.json`** naming the outgoing key — exactly
   `{"schema": "astra.registry.index-key-retirements/1", "retirements":
   [{"key_id": "<outgoing>", "retired_from": "<a §0.7 time, not later than the
   commit>"}]}`, a row appended if the file exists. That record is what makes
   the drop a planned retirement rather than a compromise: without it, or with
   it malformed, the signer reads the drop as compromise mode (§5.5), and a red
   catalogue that day blocks the whole commit. With it, a red catalogue is
   carried like any other day's, and the carry must still verify under the new
   trust.json — it does, because the head's catalogue is dual-signed by then.
   Then remove `ASTRA_INDEX_SIGNING_KEY_NEXT`/`_NEXT_ID` and promote the
   incoming seed into `ASTRA_INDEX_SIGNING_KEY`.

### 5.3 Changing a root key (SERVE-92), in three steps and this order

Two of the three leave the published set and the compiled set disagreeing, and
only the first of those does so without an alarm. `tools/selftest/roots.mjs`
says which state you are in.

1. Ship an Astra release whose `PRODUCTION_ROOT_KEYS` holds the **new** compiled
   set. From here the compiled set holds a key `registry/v1/root.json` does not
   publish, which is correct for as long as the rotation takes.
2. Commit `registry/v1/root.json` publishing that same set. The two agree again.
3. Drop the outgoing root from the compiled set, in a later release.

### 5.4 An emergency ceremony (BOT-88)

BOT-88's test repository holds the weekly canary tag and its own keepalive, and
a ceremony run in anger is the one nobody has rehearsed. Rehearse it there, on
the **test** roots (§8), before you need it: sign a `trust.json` with the test
reserve root, run a debug-profile daemon that trusts the test roots, and confirm
the document verifies end to end. A ceremony first performed during an incident
is a ceremony whose first failure is discovered by users.

### 5.5 On suspicion: the compromise procedure (D10, decided)

What `tools/signer/key-window.mjs` implements, and what `SECURITY.md` §5.1
describes, is **D10**. OPEN-OWNER-25's compromise half was decided on
2026-09-23 — D10 as proposed, by the coordinator at the owner's delegation — and
published as contract 0.38.0's SERVE-30: **a compromised index key is dropped
and the catalogue re-signed at once; SERVE-30's overlap is for a planned
retirement only** (§5.2). Until that day this section was headed *a PROPOSAL,
not a decision*, and it said so because a decision written down as its expected
branch is false from the moment it is typed.

The procedure, as implemented:

- a root ceremony publishes a `trust.json`, serial +1, that **drops** the
  compromised key. Dropping a key the head delegated, with no
  `policy/index-key-retirements.json` row naming it, is how the signer detects
  compromise mode — there is no flag. **Commit no retirement row for a
  compromised key**: the row is what turns a drop into a planned retirement;
- in that mode the list is signed by the delegated key **alone**: there is no
  outgoing key to go first, because the outgoing key is the compromised one;
- the seven-hour window is **waived**, and the catalogue is re-signed in the
  same run and **must not be carried**. A carried catalogue is the old bytes
  signed by a key the new trust.json no longer delegates; SERVE-91 would refuse
  the whole commit, withholding the repair along with it. The cost of the waiver
  is one refused catalogue fetch on a client that has not refreshed trust.json
  yet, which it does within 6 hours;
- then follow `SECURITY.md` §5.1 — rotation alone undoes nothing already
  published.

**A planned retirement has the same shape as a compromise**, and until 0.38.0
the detector could not tell them apart: R9b's trust.json also drops a key the
head delegated, and on that day a catalogue whose gates failed would have been
blocked rather than carried. It was left that way while D10 was a proposal,
because narrowing it would have answered the owner's question on his behalf.
Now the record in §5.2 step 4 tells them apart, and the default — no record,
a record naming another key, a time not yet reached, a malformed file — is the
compromise, because that is the direction whose mistake is loud.

### 5.6 Renewal (ROLL-45), brought forward to 2026-10

The owner's answer is **one batched ceremony**. On 2026-10-17 he approved the
reusable workflow's notify job and brought the ceremony forward from 2027 to
now (contract 5.8.0, OD-29). It is run by the operator with astra-plugins-ops
`runbooks/root-ceremony.sh`, which builds the document from the committed one
and changes only:

- `serial` (+1) and `issued_at`;
- `reusable_workflow_shas`: every listed commit kept, and the commit that is
  both master's `plugin-release.yml` and the one carrying the notify job
  appended;
- `expires_at`: the new expiry, a year out;
- `astra-index-2026a`'s `not_after`: the same instant as the new `expires_at`,
  so the key gains an end of life without gaining a second date on which the
  catalogue can stop. `SECURITY.md` §5.1 was re-read for that value, and
  `tools/selftest/claims.mjs` (`security/not-after-cutoff`) goes red if a
  `not_after` with any other value appears.

The script and its constants are the source of the values, not this page.
`tools/sign-trust.mjs --verify` prints what was signed. The next renewal is due
before the new expiry. RC-R1-6's runway canary alerts while the expiry, or a
key's `not_after`, is less than 90 days away, and that alert is your reminder.
Re-signing through `tools/sign-trust.mjs` (§4) has to restate the key's
`not_after` with `--not-after`. The tool refuses to drop it by omission.

---

## 6. Promoting the reserve root

When the active root is compromised, or lost, or simply being retired.

1. Sign the next `trust.json` with the **reserve** private key. Serial +1 as
   always. Nothing else changes — every shipped Astra already carries the reserve
   public key, so it verifies on the next refresh with no update and no flag day.
2. Ship an Astra release that removes the retired root from
   `PRODUCTION_ROOT_KEYS` and adds a **newly generated** reserve, restoring the
   two-key invariant. Until that release is broadly installed, you are operating
   with one root; note the date you started and the date you consider it done.
3. Update `registry/v1/root.json` to match, in the same release window.
4. If the retirement is a compromise, publish an advisory naming the retired
   key's fingerprint so users can compare it to what their daemon logs.

The reserve is only real if it works. Exercise the path on the test roots
(§8) before you ever need it in anger — the daemon's own acceptance test signs
with the reserve rather than the active key for exactly this reason.

---

## 7. Withdrawing a plugin

The path a withdrawal actually takes, end to end, and the moderation acts
around it. **§7.1 is the one to follow with somebody on the phone**; everything
after it is the vocabulary that procedure uses and the acts that touch the same
files.

**What exists today, so you find out here and not mid-incident.**
`.github/workflows/sign.yml` is the one publisher of the catalogue and the
withdrawal list, and it is live. It replaces a withdrawal workflow that was
deleted at R0 having failed every scheduled run it ever made; if you remember
that one, the procedure below is not it. What is **not** here yet: `state/holds/**`
has its library (`bot/lib/holds.mjs`) and its schemas, and nothing yet writes
an entry; and the takedown bound of §7.10 **is counted by the moderation run's
`commit` job (`bot/lib/takedown-bound.mjs`), which is dark until R3 opens** —
the same state as the holds beside it. Until the run is live, nothing holds a
withdrawal for the bound: every withdrawal is yours, by hand, and counts.
Each of those says so in its own subsection. Nothing below depends on them for
the withdrawal itself.

### 7.1 The procedure

Target: committed, signed and reachable at the edge within **ten minutes**.

1. **Write the advisory, then regenerate the list.** One file,
   `tools/revocations/ASTRA-<year>-<nnnn>.json`.
   `tools/revocations/README.md` is the format and — more importantly — the
   `kind` table, which is where this goes wrong: a wrong `kind` or a mistyped
   digest matches nothing, silently, and the plugin stays installed.
   **Prefer `digest`, and never ship only a `digest`**: a sideloaded source
   directory has no archive and therefore no bundle digest, so add a `binary`,
   an `id_version` or a `version_range` entry beside it.

   ```sh
   node tools/build-revocations.mjs           # refuses anything the daemon would not read; else writes the list
   node tools/build-revocations.mjs --check   # the list is exactly what the advisories produce
   ```

   Both, in that order, before you commit. `--check` on its own fails on a new
   advisory until the list is regenerated; the first command is the fix its
   message names. The regeneration counts the commit you are about to make, so
   the list carries the serial the signer will give that commit, as long as
   that commit is the one that lands on `main` (step 2).

2. **Commit the advisory and the list together, with the trailer, and push
   that commit to the tip of `main`:**

   ```sh
   git add tools/revocations/ registry/v1/revocations.json
   git commit
   git push origin HEAD:main
   ```

   ```
   revocations: ASTRA-2026-0007, clipboard exfiltration in example-plugin 1.2.0

   Moderation-Exempt: mihailin: hand advisory during an active report; the
   service decision follows
   ```

   §7.3 says what the trailer is for and when it may be left off.

   If the push is refused because `main` moved, run
   `git pull --rebase origin main`, then step 1's two commands again, then
   `git add registry/v1/revocations.json && git commit --amend --no-edit`, and
   push. If the rebase stops on a conflict in the list, the same two commands
   resolve it; then `git add registry/v1/revocations.json` and
   `git rebase --continue` instead of the amend.

   Merged through a pull request with a merge commit instead, the merge counts
   as one more change under `tools/revocations/`: the signer regenerates at its
   own count and is unaffected, but `main`'s unsigned copy stays one serial
   behind, where `--check` cannot see it.

3. **The signer runs.** A human push to `main` starts `Signer` at once; it
   plans against main's head, signs the list, commits it to `signed` and
   deploys Pages. If no run appears within a minute or two, dispatch it — the
   Actions tab, `Signer`, *Run workflow* (it takes no inputs; there is nothing
   to aim it at).

   ```sh
   gh workflow run sign.yml
   gh run watch "$(gh run list --workflow sign.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
   ```

   Read the `publish` job's log. It prints one line per document saying what it
   decided: `changed`, `resign`, `unchanged`, `carry` or `blocked`. **`carry` on
   the withdrawal list means the list did not publish** — the old bytes were
   re-committed and clients are being served yesterday's list. The line says
   why; fix that and run it again. `blocked` means the run committed nothing at
   all, and the reason is in the same log.

4. **Verify at each serving host.** Do not take the workflow's word for it:
   what matters is the bytes a daemon fetches.

   ```sh
   # `signed`'s head, read the way a client reads it
   sha=$(git ls-remote https://github.com/mihailinl/astra-registry refs/heads/signed | cut -f1)
   curl -fsS "https://raw.githubusercontent.com/mihailinl/astra-registry/$sha/registry/v1/revocations.json" > /tmp/r.json

   # Pages
   curl -fsS https://mihailinl.github.io/astra-registry/registry/v1/revocations.json > /tmp/p.json

   # the catalogue host, from R2, once its DNS record resolves
   curl -fsS https://registry.minice.ai/registry/v1/revocations.json > /tmp/h.json
   ```

   For each: the `serial` is higher than the one before, the advisory's entry
   is in it, and the signature verifies against the published `trust.json`:

   ```sh
   node tools/sign-revocations.mjs --verify /tmp/r.json --trust registry/v1/trust.json
   ```

   The freshness window is **7 days**. Past it, daemons block **new installs**
   with "Astra can't check whether this plugin has been withdrawn" — a
   different and much noisier failure than the one you are fixing.

**Two things that are true whatever went wrong.** A stale list never disables a
working plugin: withdrawal takes effect only from a fresh, signature-valid list,
and the last applied serial is persisted, so an attacker cannot un-withdraw by
serving an older one. And digest-keyed withdrawal reaches a bundle however it
arrived — the store, `ImportPluginFile`, or a copy from a friend.

### 7.2 Lifting one

Delete the advisory file, run §7.1 step 1's two commands, and commit the
deletion and the list together as in step 2, **with the same trailer on the
deleting commit**. The list's serial is a commit count over
`tools/revocations/`, so it rises on a deletion exactly as it rose on the
addition — which is why the serial is not the number of advisories, and why an
un-withdrawal cannot make it go backwards. It counts with `--full-history`
(contract DEC-9, from 0.35.0): git's default count can fall at a merge that
follows an un-withdrawal on `main`, and the signer then refuses the next list
as a serial going backwards.

Then §7.1 step 4 again. A lift is the case where verifying at the edge matters
most: the plugin is working for you the moment you delete the file, and it is
still blocked for everybody else until the list they hold expires or is
replaced.

### 7.3 The trailer, on both commits

```
Moderation-Exempt: <actor>: <reason>
```

`<actor>` is a person, `<reason>` is a sentence. It goes on the commit that
**adds** a hand advisory and on the commit that **deletes** it — both, because
the coverage canary (§7.11) walks both directions and a delete with no cover is
the same defect as an add with no cover.

It is not a bridge that disappears. It is the standing escape hatch for any
hand-committed `unlisted`, `yanked` or `tools/revocations/**` change: the
break-glass of §7.5, the withdrawal drills, and anything else a person does
without a service decision behind it. Leave it off **only** when a decision
record covers the commit — a log entry, or an author-action record — which is
the case for everything the bot commits.

A commit that should have carried it and did not is not rewritten. It is
cleared afterwards, from a later commit; see §7.11.

### 7.4 The flag, and the latch

Every shipped 0.2.x daemon reads the withdrawal list **from Pages**, and stays
`NotEnforced` while what it reads carries no valid signature. The moment Pages
serves a list that verifies, those clients arm themselves — and seven days
after each one's last accepted fetch, a stale or unsigned list **blocks
installs** on that machine.

So arming is one-way in the field, whatever git says, and it is one file:

```
policy/pages-withdrawal-list.json     {"schema": "astra.registry.pages-withdrawal-list/1", "armed_at": "…"}
```

* **Before that file exists**, Pages gets `main`'s unsigned list, exactly as it
  does today, and shipped clients stay `NotEnforced`.
* **From the first commit that ADDS it**, Pages gets `signed`'s list.

The latch is the commit, not the file. Reverting the commit changes nothing,
because the clients do not disarm — they block installs a week later while the
person who reverted watches a green build. The flag is therefore **never
changed and never deleted**, and a check fails on any commit that touches it.

**Adding that file needs the owner's approval** (ROLL-14), and the drill in
§7.6 is what the approval is given against. §7.5 is the exception.

### 7.5 Break-glass: withdrawing before the drill

A plugin may have to come down before the flag is armed. That is a real state,
not an oversight: from the day `sign.yml` landed until the day the owner arms
Pages, a withdrawal reaches `signed` and the catalogue host and does **not**
reach a shipped 0.2.x client.

What to do:

1. Do §7.1 anyway. The advisory is published, `signed` carries it, and every
   reader of `signed` and of the catalogue host is protected.
2. Say so, in the commit and in the report: **shipped 0.2.x clients are not
   covered by this withdrawal** until the flag is armed.
3. If the incident warrants it, ask the owner to arm the flag early
   (**owner approval**), accepting that the drill has not run. He is accepting
   one thing: every 0.2.x daemon in the field arms itself, and from then on an
   unsigned or stale list blocks installs on it after seven days. The signer
   is what keeps the list fresh, and §7.1 step 4 is how you know it is.

### 7.6 The drill

Before the flag is armed, once, end to end, on a bundle nobody depends on:

1. publish a test bundle from the test repository and install it on a machine
   running a released 0.2.x daemon pointed at this registry;
2. write and commit a `digest` advisory for that bundle as in §7.1 steps 1
   and 2, with the §7.3 trailer;
3. watch the signer run, and verify at every host as in §7.1 step 4;
4. record what the installed copy does, and when — the build tag, the digest the
   advisory matched, both serials, and the client's state;
5. lift it (§7.2), and record what the copy does after the lift.

A drill with no client is not this drill. The whole question is what an
installed copy does, and that is only observable on one.

### 7.7 Confirming, cancelling or reverting a service decision

**This is break-glass, not a step in any normal flow.** Since contract 6.6.0
(the owner, 2026-10-29) the moderator's step-up in the moderation console is
the only confirmation a decision needs: the bot applies it in the run that
compiles it, and nothing waits for anyone to open GitHub. A takedown held by the
bound (§7.10) releases by itself once the trailing 24 hours make room; an
author's removal request for an unbound listing ends with the moderator's
`author_request` delist in the console (§7.8). `operator.yml` stays as the
repair path the plugins service cannot block (MOD-52): to release a held
takedown at once over the bound, to cancel one, or to revert a decision that
was applied in error.

`.github/workflows/operator.yml` (`Operator`), which runs `tools/operator.mjs`.
Dispatch it from the Actions tab, **on `main`** — any other ref is refused before
the job starts:

    gh workflow run operator.yml -f act=confirm -f service_decision_id=<id>

It is dispatched with one `act` and one `service_decision_id`, and that is the
whole interface:

| `act` | What it writes |
|---|---|
| `confirm` | `state/holds/<id>.confirm.json`. Releases a held decision at once, over the bound — see §7.8 |
| `cancel` | `state/holds/<id>.cancel.json`. Ends the hold without applying the decision |
| `revert` | Finds the log entry by `service_decision_id`; refuses unless it is a `delist`, `deprecate` or `revoke`; removes the `unlisted` flag or deletes the advisory; and writes a `relist` or `unrevoke` entry naming what it reverses |
| `deny` | `state/deny/<fingerprint>.json` — §7.9. This one takes a `fingerprint` instead of a `service_decision_id` |
| `ok` | `state/ok/<fingerprint>.json` — history: nothing reads it since contract 7.0.0 (§7.9). Takes a `fingerprint`; **the owner's account only**, by numeric id (TRUST-32, contract 5.8.0) |

It takes no free text. A revert logs one of two fixed public reasons — "made in
error", or "a test of the withdrawal path" when the reverted decision was one —
so nothing typed into a dispatch form can reach the public log. Every refusal
is a red run with the reason and writes nothing: a hold that is not on `main`
or is already answered, a confirm of an `unbound_yank` (only a cancel ends one),
a revert of a yank or of anything already reverted, a deny of a fingerprint
already denied. A refused or failed run pages through the alarm channel, because
somebody who can dispatch this tried an act and it did not happen.

Three things about it that are load-bearing:

* it runs in the `operator` environment, which admits **only `main`**. That is
  not tidiness. The authority check lives in the tree at the ref the dispatcher
  chooses, the dispatch API takes a ref, and the permission needed to dispatch
  is plain **write** — so without an environment pinned to `main`, anyone with
  write access could push a branch whose role check returns `admin` and confirm
  a hold from it. GitHub refuses the job before it starts; that refusal is the
  boundary, and the role check inside is defence in depth;
* it refuses anyone who is not an **admin or a maintainer**, and it checks both
  the actor and the triggering actor;
* a **revert is outside the takedown bound** (§7.10) — it is the one act the
  bound deliberately does not count, because a revert un-does a withdrawal.

### 7.8 Holds

A hold is a decision that has been made and **not applied**. It is a file under
`state/holds/`, and it ends in exactly one of three ways: a release, a cancel,
or a hand deletion that a later commit names.

**Nothing is held for a person's confirmation** (contract 6.6.0, the owner,
2026-10-29). He revoked a plugin with `disable`, confirmed it with the
console's two-factor step, and the registry then held it for a second
confirmation that only a dispatch of `operator.yml` could give — while the site
showed nothing. So an `M_REVOKE` with `disable`, an `M_RELIST`, an
`M_UNREVOKE` and an `M_IDENTITY_RESET` all apply in the run that compiles them.
A reset still checks MOD-10's condition then, and is refused if it fails.

What is held:

| Held | Kind | Ends |
|---|---|---|
| Any takedown over the bound (§7.10), `disable` and `block_install` included | `bound` | **By itself**, in the first moderation run whose trailing 24 hours, re-counted from the tree, admit it. Oldest held first, never more in one run than the bound admits. A confirm record releases it at once (break-glass) |
| `A_REMOVAL_REQUEST` for a listing with no identity record | `unbound_removal` | The moderator's `M_DELIST` (`author_request`) for that plugin, from the console — the normal end. Or a cancel record, or a confirm record |
| `A_YANK` for a listing with no identity record | `unbound_yank` | **Never applied.** A cancel record, or the entry's deletion |

**How a `bound` hold ends now.** Every run counts the window from the tree
first and spends it on what is already held, before anything new is compiled:
a takedown an operator confirmed (it goes whatever the bound says, and its
withdrawal counts), then the `bound` holds in the order they were held, each
only while the count is under the bound. So a hold is never overtaken by a
takedown that arrived after it, and one run never takes away more than the
bound allows. A count that cannot be made is over the bound, so a run that
cannot count releases nothing by itself. There is nothing to do: a fourth
withdrawal on a busy day waits for the 24 hours, and goes.

`unbound_yank` is the one that surprises people: it is never applied, not on a
confirm, not after any period, not by an applied delist of the same plugin. An
author yank can only come from the bound account, so an unbound one means the
service got something wrong, and no confirmation makes it right.

**Entries left from before 6.6.0.** Two kinds the old rule wrote can still be
met on a tree: `reversal` (a relist, unrevoke or reset that waited 24 hours and
a confirmation) and `disable_confirmation`. The bot never writes either again.
A run that meets one ends it: a `reversal` is released at once, with no
confirmation; a `disable_confirmation` is released as a `bound` hold, because
the old rule filed a `disable` that was also over the bound under this kind.

**How a release reaches git.** One commit: it applies the held decision from the
entry, writes the log entry, deletes the hold entry **and** any confirm record,
and carries `Service-Decision:`. A cancel is one commit that deletes the entry
with a trailer. An entry that disappears with neither is a hand cancellation,
and the commit that removed it is what records that.

**Its result is posted until the service settles it, and then never again.**
The moderation run's `list` job posts the `applied` or `cancelled` that such a
commit decided, and the `commit` job records each one the service answered
`accepted` or `duplicate` in `state/moderation-settled.json`, with the answer,
its time and the run. Later runs skip a recorded result and stop warning about
it. Do not edit the file by hand: deleting a row only makes the result post
again, which the service answers `duplicate`; adding one withholds a result the
service may never have received, and the decision then sits `held` at the
service with nothing on this side to notice. A file that is not valid is read
as empty, and every run says so until one rewrites it.

**A red coverage canary holds back a leftover `reversal` entry and nothing
else** (§7.11). It never blocks a takedown, a `bound` hold's release, or a fresh
relist or unrevoke: a withdrawal that waits for a transparency check is a
withdrawal a transparency check can stop.

### 7.9 Operator deny

`state/deny/<fingerprint>.json` withholds a release **permanently**, by the
submission's fingerprint. It is written by the operator workflow's `deny` act
and by nothing else, and there is no expiry and no undo but deleting the file.

The record is four members and no prose: `schema`, `fingerprint`, `run`, `at`.
Nothing about the person, nothing about the submission — that is PRIV-2, and
the scan in §7.11 reads this directory.

Use it when a release must not be published again however many times it is
re-submitted. Anything short of that is a decision with a reason, and belongs in
the log where a reader can find it.

**The operator OK is history** (contract 5.8.0 to 7.0.0). An approved release
publishes in the run that reads the approval; nothing reads `state/ok/`. To stop
one, write the deny before the approval is read; after publication, revert it
(§7.7).

### 7.10 The takedown bound

**10 in any trailing 24 hours, estate-wide** (3 until contract 6.32.0).
From the fourth withdrawal of a day on, the `settled` job of each moderation
run that withdrew more pages the owner (`TRUST_26_TAKEDOWNS_ABOVE_ALERT`, with
the plugin ids that run took away, which are what a revert, §7.7, names).
Above the bound, a moderator's
takedown — `block_install` and `disable` included — is held (`bound`), and
released by itself in the first moderation run whose trailing 24 hours admit
it, oldest first (§7.8). An operator's confirm (§7.7) releases it at once; it is
break-glass, and nothing waits for it.

What counts toward it: every listed plugin id that moved to `yanked` or
`unlisted`; every listed id newly matched by an entry added under
`tools/revocations/`, siblings included; a bound account's removal request; and
an author's yank. **Whatever trailer the commit carries** — the count is taken
from the tree, so the hand advisories of §7.1 and §7.5 count exactly as a
service decision does. Two exclusions and only two: a MOD-52 revert (§7.7), and
the staging listing, excluded by its reserved id.

The consequence to keep in mind on a bad day: **ten hand advisories fill the
bound**, and the eleventh withdrawal that day — a moderator's `disable`, say —
waits until the oldest of the ten is 24 hours old, then goes by itself. That
is the bound working, not a fault, and it is the registry's one guard against a
compromised panel or service withdrawing the catalogue: it caps the blast
radius at ten withdrawals a day, and the alarm from the fourth on is what
tells you one is under way. If the eleventh cannot wait, confirm it (§7.7)
and it goes at once.

An admin's safety takedown still counts. The report of 2026-11-18 asked that
it should not; a service decision carries no fact this bot can verify that
says an admin made it (only `category` and a `moderator` handle), so the
exclusion waits for the plugins service to send one.

Author actions count. The service caps each account's listed plugin ids in
any trailing 24 hours, so filling the bound by author actions takes several
distinct accounts; the registry cannot see accounts and does not try to.

### 7.11 Clearing a red coverage canary

`Moderation coverage` runs every fifteen minutes and asks one question: did
whoever took a moderation action leave a record a reader can find? It has no
opinion about whether the action was right, and it **gates nothing** — the one
thing it holds back is the release of a `reversal` entry left from before
contract 6.6.0 (§7.8). A fresh relist or unrevoke is no hold, so it never waits
for it.

Three ways to clear a red one, in order of preference:

1. **Write the log entry that was owed.** The honest repair, and the only one
   that makes the transparency log true.
2. **On the commit itself**, if it has not been pushed yet:
   `Moderation-Exempt: <actor>: <reason>`.
3. **Afterwards, from a later commit**, naming the commit being cleared:
   `Moderation-Exempt: <sha>: <actor>: <reason>`.

History is not rewritten to clear a canary. The third form exists precisely so
that it never has to be.

The tool refuses edits to existing `bot/moderation/*.json` and to `log/**`
outright, and it will not accept a deleted advisory unless a log entry names it
as reversed or the deleting commit carries the trailer — which is why §7.2 puts
the trailer on the deletion.

### 7.12 The `TRUST-31 set` check on a pull request

`TRUST-31 set` runs on every pull request to `main` and says whether merging it
would change the bot's code or its rules; its summary names the entries that
differ and the files under them. It is red when the change touches `root` in
`tools/lib/trust31-lists.json`, comes from a fork, or cannot be judged. For
another change it is green, and the summary says that the service acknowledges
it on merge.

Since 2026-12-22 (contract 7.0.0) no merge pauses the bot. What happens to the
signing depends on the files:

- **None of them in the trust root the service compiles.** Until its list is
  cut to `root` in `tools/lib/trust31-lists.json`, that root is longer (97
  files): count any changed set file under `bot/` (except `bot/tests/`),
  `tools/` or `policy/` as root. Otherwise merge through a pull request from
  this repository once `suites` and `registry-selftest` are green; the service
  acknowledges the change itself and tells the owner, unless
  `.github/workflows/build-index.yml` was edited since the last acknowledged
  version: then it waits for the owner. **Do not merge before both are green**:
  the service waits 15 minutes after the merge for them and for GitHub's other
  answers, then refuses that commit for good (`github_unanswered` in the
  worker's log; pull request 573, 2026-12-23). Publishing goes on meanwhile,
  and nobody has to click: the next commit on `main`, a bot commit included, is
  judged afresh and takes the refused change with it.
- **One of them in that root** (the signing workflow and what its key job loads,
  the passkey pins and the key lists among them): the bot runs on, but the
  signer signs nothing at the new commit until the owner acknowledges it, so no
  release and no withdrawal reaches users meanwhile. **Do not merge yet**; have
  the branch acknowledged first:

1. The owner acknowledges the branch on the site's operator page (Workshop →
   operator → "pre-acknowledge"), comparing the head and the two digests the
   summary prints with what the page shows.
2. Merge before the acknowledgement expires (the operator page shows the time),
   and **do not push to the
   branch again**: a new head
   is a new tree, and needs a new acknowledgement.

If the summary says to update the branch first, `main` has moved inside the
set since the branch left it; do that before step 1. A fork's branch cannot be
acknowledged at all: push the same commits to a branch of this repository and
open the pull request from there.

The check stays red after the owner's acknowledgement until the service
publishes the read it would ask (`TRUST31_PROPOSED_READ_URL`, unset today), so
for a root change the merge waits for the owner's word and not for a green
check. It **gates nothing**: `main` has no required checks. Green means nothing
in the set changed, or only files outside the registry's `root`: read the
summary, and apply the longer list above.

`node tools/trust31-pr-check.mjs --base origin/main --head <branch>` gives the
same answer on a desk, and `--at <commit>` prints the three values for any
commit.

---

### 7.13 A run that hangs: the `Run watchdog`

A run whose job never gets a runner holds its workflow's concurrency group for
ever. `timeout-minutes` counts only once a job is on a runner; the group has
one running and one pending slot, so every newer run waits and is cancelled by
the next. That is how `Moderation coverage` did not run from 2026-11-05 16:37
to 2026-11-10 11:00 UTC (its `alert` job, environment `alerts`, never got a
runner; 69 runs cancelled).

**What is stale.** A run in status `queued`, `in_progress`, `pending`,
`waiting` or `requested` for more than 30 minutes. Age decides, never status:
a healthy running run can report `queued`, and a young one is fine.

**What the watchdog says.** `.github/workflows/run-watchdog.yml` runs every ten
minutes and after each of the frequent workflows (GitHub delivers this
repository's crons only every few hours, so the wakers matter). A waker
must not itself be woken by `workflow_run`. A run woken that way gets a
read-only Actions cache and cannot save the alarm state. On 2026-12-15 that
made the same alarm repeat on every run from 10:31Z, so Signer, Moderation
coverage and Registry index are no longer wakers. Its summary
page lists each stale run with its age, each workflow with no successful run
inside its bound (`tools/run-watchdog-data.mjs`: 16 h ingest and moderation, 12 h
coverage, signer, detectors and the index, 36 h served-set and the daily ones),
and the known ghosts. A workflow that computes its own alert verdict and ends its
run red on purpose when the verdict is red (Moderation coverage and
Detectors: the `verdict` of their rows in that file) is alive when its newest run
inside the bound reached the verdict, red or not: it is listed apart as "alive,
own verdict red" and its own alert pages for the verdict, so it is neither
SILENT nor a red watchdog. A run that failed before its verdict (checkout, setup,
a crash in the verdict step), was cancelled or never started is not alive: such a
workflow is SILENT after its bound as before. It is red, in the Actions tab and
in GitHub's failure e-mail, when anything is stale or silent; the verdict job needs no runner from
environment `alerts`, so it turns red even when the alarm job hangs. The
alarm to Telegram is sent once per state through the same action as every
other check, and its alert job posts the heartbeat of receiver check
`run-watchdog` (secret `ASTRA_DEADMAN_URL_RUN_WATCHDOG` in environment
`alerts`). The check exists on the receiver (created 2026-12-14), so a missing
secret turns that step red, like every other check's. Its stale-run and
silent-workflow alarms go to the owner's quiet chat once
`ASTRA_ALERT_OWNER_CHAT_ID` is set (§7.14).

**What to do.** Open the stale run. Re-run it (`gh run rerun <id>`); if it
stays stale, cancel it (`gh run cancel <id>`), which frees the group. The next
run of a workflow that cancels in progress (`Moderation coverage`) also ends
it. If GitHub refuses to cancel (the run stays `queued` or `in_progress` after
a force-cancel), it is a ghost: do not retry; add its id to `ghosts` in
`tools/run-watchdog-data.mjs` so it is reported once and not as stale, and ask
support to purge it. For the six known ghosts (37655506182, 39698520903,
39698355160, 42066476714, 42066736817, 42066989559) nothing is to be done.

**A Signer run the gate never answered (UNANSWERED).** Signer run 50756341127
(2026-12-21, 08:02Z to 20:58Z): its commit's root WAS acknowledged, and the gate
still sent nothing for 13 hours; every later Signer run was cancelled behind it.
The watchdog now cancels such a run itself once the gate has left it more than
10 minutes and main's head is acknowledged too, then dispatches the next Signer.
The held run never reached a runner, so the cancel interrupts nothing.

**A run whose job never got a runner (LOST).** Signer run 50102488474
(2026-12-17 16:33Z): the gate approved its `publish` job and GitHub never
started it (queued, no runner, no step, 18 hours), and 15 later Signer runs were
cancelled behind it. The held rule could not take it (its root IS acknowledged).
The watchdog now cancels such a run itself, in every workflow: when a job has
been `queued` for 30 minutes (a Signer run: 10) with no runner and no step (a job `waiting` is on a
protection rule, which the held path owns), the run itself has not been updated
for 30 minutes, no job of the run is in progress, and no deployment waits for an
answer, its `cancel-held` job cancels the run (after reading all of it again),
and a Signer is dispatched on main when none is on its way. Before it cancels
it waits until two minutes after the watchdog job read the jobs, and the same
jobs must still be `queued` with no runner and no step (a job a `queue: max`
group has just released gets its runner within about a minute). It says
"CANCELLED" only when the run reads `completed`, five seconds after the cancel
or twenty seconds after that (a slow cancel is not an ignored one).
A cancel is not a kill: the run's `always()` jobs (a heartbeat, a page, a state
save) still run after it. It force-cancels only when GitHub ignored the cancel,
at both of those looks: the jobs it was handed still read `queued` with no
conclusion, no job is in progress, and no job has an id that was not in the
list read before the cancel.
Otherwise nothing is force-cancelled and the summary says "cleanup jobs running"
or "the lost job no longer reads queued"; a later pass looks again. A cancel
GitHub refuses gets one force-cancel at once.

The workflow's concurrency is per job (it was one group for the whole run, and
a newer watchdog run, which comes every few minutes, cancelled the older one
with its `cancel-held` job in the middle of the two-minute wait: more than half
of the runs ended that way on 2026-12-18). `watchdog`, `alert-state` and `alert`
cancel in progress, so an `alerts` job that never got a runner is still ended by
the next run; `alert-save` and `cancel-held` never do, so a save or a cancel in
progress is never killed. The summary marks the run `LOST` and says what
was done; the alarm is the ordinary `A_RUN_STALE` with the run's id. Nothing for
a person to do unless the cancel is refused: the job then tries one
force-cancel, and if that is refused too the summary names `gh run cancel <id>`,
and the ghost rule above applies. The same goes for a ghost row with
`cancel_tried: false` in `tools/run-watchdog-data.mjs` (nobody has asked GitHub
yet) that has a job with no runner: it is cancelled the same way, and pages
nothing, since a ghost is never stale. If GitHub refuses the cancel and the
force-cancel, the `cancel-held` job is red and a person sets that row's
`cancel_tried` to `true`; from then on it is a known ghost and is left alone.
The five 2026-12-07 incident rows have no jobs at all, so they never qualify:
for them the summary keeps the old advice, `gh run cancel <id>` for each, then
drop the row.

**Ingest and moderation hold no workflow-level group (since fix No. 2).** In
`Plugins ingest` and `Plugins moderation` only the job that pushes to `main`
(`publish`, `commit`) is in a group, and that group queues (`queue: max`) and
never cancels. A hung read (`claim`, `verify`, `check`) blocks only its own
run, and the next run goes past it; leases it held expire (60 minutes) and the
service leases them again (FLOW-19).

**A hung writer is the expensive case, live.** A hung ingest `publish` — or a
hung `alert` that `publish` needs — makes every later run claim, queue behind
it and let its leases expire too. After 3 counted lease ends a submission is
**parked** for 6 hours and its author sees `W_LEASE_EXPIRED` (BOT-15). The
watchdog pages at 30 minutes, well inside the first lease period, so act then:

1. cancel the hung run as above; if GitHub refuses, set (or bump) the
   repository variable `ASTRA_BOT_WRITER_EPOCH` (`gh variable set
   ASTRA_BOT_WRITER_EPOCH --body 1 -R mihailinl/astra-registry`). The group
   names end in it, so the next run uses a fresh group, with no edit to the
   workflows, which are inside TRUST-31's set;
2. then, for any submission the service shows parked with `W_LEASE_EXPIRED`,
   use the operator **unpark** in the plugins service panel (BOT-15's
   "operator action"; the author's own Retry does the same), so it does not
   wait out the 6 hours.

A hung moderation `commit` parks nothing (moderation takes no leases), but no
decision lands until it is cleared the same way.

**What overlapping runs cost.** Runs can now overlap, and the last saver wins
two small states: the poll memory (a polled tag offered again; the BOT-92
shadow streak can undercount, so the owner's shadow alarm comes a run late,
never falsely) and an alert job's once-per-state memory (an occasional
duplicate page, or a lost or doubled "resolved"). Two overlapping moderation
runs can each alert for the same decision. `Signer` keeps its workflow-level group with
`cancel-in-progress: false`, so a hung signer run blocks it until somebody
cancels it; the watchdog is how somebody finds out in 30 minutes instead of
five days.

**A Signer held by the TRUST-31 gate (`A_SIGNER_GATE_HELD`).** sign.yml's
`publish` environment has a custom deployment protection rule, the
`astra-trust-31-gate` App of the plugins service. It approves a run only when
`GET https://api.minice.ai/plugins/v1/trust31/verdict?sha=<commit>` says
`root_acknowledged: true`; otherwise it waits, and rejects the run once `main`
has moved past it or after an hour. Until contract 6.51.0 it never rejected, and
a run whose event it never received still waits for ever, holding the Signer's
group: Signer run 49413588128
(1b0bbe01) waited from 2026-12-14 22:53Z after the owner acknowledged a later
root (#546 with #539), 99 later Signer runs were cancelled before starting,
and nothing was signed for 17 hours. The watchdog names such a run once its
`publish` job has waited 10 minutes (`gate_held_minutes`; time spent queued
behind another Signer run does not count): which run, its commit, that commit's verdict and
main's head verdict as read, and what was done. It is reported under this code
only, not also as stale. Its `cancel-held` job then cancels the run itself, and
only when everything holds when checked again just before the cancel: the run
still waits on `publish`, it is a sign.yml run whose `publish` job has waited
more than 10 minutes, its
commit's verdict is `root_acknowledged: false`, and main's head is another
commit whose verdict is `root_acknowledged: true`. That is safe because the
held run can never receive the key, and the next Signer run, at main, will be
approved. If no other Signer run is on its way after the cancel, the job
dispatches sign.yml on main itself. When a read fails or any condition is false, it only alarms, and the
summary says why it did not cancel. Then the owner acknowledges
`main`'s root on the site. The gate then approves the waiting run if its
root is the same one; if it rejected it (`main` moved past it, or an hour passed)
or never heard of it, the next Signer run or
this watchdog gets signing going again. `gh run cancel <id>` ends a run at once.

### 7.14 The owner's quiet chat

The alarm group carries everything (160 to 206 messages a day in the week to
2026-11-10). The few alarms only the owner can act on are marked in ONE place,
the `owner_codes` of their check's row in `bot/lib/alert-checks.mjs`:

| check | codes | the owner's act |
|---|---|---|
| `run-watchdog` | `A_RUN_STALE`, `A_WORKFLOW_SILENT`, `A_SIGNER_GATE_HELD` | a run GitHub will not end; a bot workflow that stopped succeeding; a Signer the TRUST-31 gate will not release (acknowledge the root, or cancel the run) |
| `served-set` | `ROLL_45_TRUST_EXPIRES_SOON`, `ROLL_45_INDEX_KEY_EXPIRES_SOON` | the root ceremony |
| `poll-and-sweep` | `BOT_92_SHADOW_RUNS` | see on the operator page why the bot is paused (since contract 7.0.0 a pause by hand or a cause outside TRUST-31, never a merge) and return it to live: the service answered `claim` in shadow 3 ingest runs in a row |

With secret `ASTRA_ALERT_OWNER_CHAT_ID` (environment `alerts`) set to a chat of
his own, those pages go there ONLY — the first page, the daily repeat and
"resolved". A page carrying both kinds of code goes to both chats. Unset,
blank, or equal to `ASTRA_ALERT_CHAT_ID`, nothing changes: every page goes to
the alarm group as before. An owner chat equal to `ASTRA_ALERT_COPY_CHAT_ID` is
refused the same way, with a warning in every alert job, because the copy chat
gets every shared page. If the owner chat is unreachable, the alert job is red,
the alarm group is NOT paged again for it, and the owner page is retried on
the next run until it lands. To set it: create the chat with the registry's bot
in it, then `gh secret set ASTRA_ALERT_OWNER_CHAT_ID --env alerts -R
mihailinl/astra-registry` and paste the chat id.

### 7.15 A release whose archive is gone

The moderation run withholds a listed version by itself when its release is
gone: for every artifact, both catalogue hosts' mirror and the GitHub download
answer 404 or serve other bytes than the pinned sha256, on two reads at least
30 minutes apart (`bot/lib/asset-gone.mjs`). A 5xx, a rate limit or a timeout
never counts, and a first sighting with no second gone read within six hours
expires. It writes `plugins/<id>/withheld.json`, and the catalogue
leaves those versions out, so the newest version still installable is the
latest; a listing with none left leaves the catalogue as an all-yanked one
does. The record carries the author's notice, in English and Russian, once per
episode. It is not a yank and no person decides it, so there is no trailer and
no moderation-log entry, and it counts toward no takedown bound.

It lifts itself: a withheld version whose archive is reachable again as the
same bytes (its sha256 on a mirror, or the GitHub download hashing to it)
leaves the record in the next run. A new version is the latest at once. To
lift one by hand, delete its entry (or the whole file) in a reviewed commit;
if the archive is still gone, the run will withhold it again an hour later.
At most three listings are withheld in one run, the ones seen gone first; the
rest wait for the next run, and the commit job warns (`asset_gone_cap`), since
many at once is more often GitHub misbehaving than many authors.

### 7.16 Naming the systems of releases already listed (BOT-116)

A script plugin whose author wrote `os = ["windows"]` and whose bundle was
packed for every system is offered on every system until its version record
names `systems`. New releases get the member when they are published. For the
ones listed before that, run once, from `main`:

    gh workflow run systems-backfill.yml

It takes no input, finds the plugins itself, and makes one commit whose message
names every record it changed; the signer and the detectors hear it. Green with
no commit means there was nothing left to name. Red means nothing was pushed,
and the last step says why; run it again once that has passed. The usual one is
`main holds N change(s) under plugins/ that no signed catalogue carries`: the
signer is behind and catches up on its own.

The same run adds `starts_with` (`node`, `python`, `deno` or `bun`) where the
author's `entry.command` is that program, so the catalogue can say before the
install what the computer needs. `languages` it cannot add: no author wrote
them down before the member existed.

Two plugins named only Windows and were seen running on Linux; their authors
have been asked, and until they answer the run leaves their systems alone
(`tools/systems-asked.json`, which says when a line goes).

To take `systems` off a record again, the author publishes a new release whose
`plugin.toml` names the system. An edit by hand is what detector A11 pages for,
and TRUST-51 serves the old record regardless.

## 8. Testing the chain without any real key

Never rehearse with the production root. `tools/testkeys/` exists so you do not
have to.

```sh
# Rederive the test keys and prove the committed files match their seed phrases
node tools/testkeys/regenerate.mjs --check

# Sign a trust.json with the TEST reserve root
node tools/testkeys/sign-trust.mjs \
  --key TEST-ONLY-DO-NOT-TRUST-root-b \
  --in  tools/testkeys/fixtures/trust-unsigned.json \
  --out /tmp/trust.json

# Run a daemon that trusts the test roots — debug profile only; asking for this
# feature in a release profile is a compile error, by design.
cargo run -p astra-daemon --features insecure-test-trust-roots
```

The fixtures in `tools/testkeys/fixtures/` are the negative cases too: a
document signed by a well-formed non-root key, a genuinely-signed older serial,
and one whose serial was edited after signing. `astra-daemon` embeds them
byte-for-byte, so a change to either repository's canonicaliser breaks the other
repository's tests.

---

## 9. Upgrades this runbook is written to accept

Written down so they are decisions rather than aspirations. None is required
today; each becomes worth its friction at a specific moment.

| Upgrade | Take it when |
|---|---|
| Root private keys in a KMS / HSM instead of paper | The signing frequency stops being "a few times a year", or an audit asks. |
| A hardware security key for the root | Same trigger. A YubiKey with Ed25519 signs `trust.json` fine and removes the paper-transcription step. |
| A second custodian and an m-of-n root | The team reaches two people who are not on the same continent. Before that it is theatre: one person holding two shares is one person. |
| A transparency log for the index | Third-party clients appear, or someone asks to verify history without trusting a `git log`. |
| Automated `root.json` ↔ `trust.rs` drift check in CI | The moment the ceremony runs. Until the roots exist there is nothing to compare. |
