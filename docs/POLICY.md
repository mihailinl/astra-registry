# Publication policy

What happens to a release **after** every check has passed: whether it goes live
by itself, waits, or waits for a person — and how long each of those takes.

`POLICY.md` at the root of this repository says what may be listed at all.
`docs/BOT-CHECKS.md` says what the bot checks and what each failure code means.
This document says what the registry *does* with a submission that got nothing
wrong, which is a different question and the one every author actually has.

It is implemented in `bot/lib/policy.mjs`. Every number below is declared there
and asserted against this file by `bot/tests/policy.test.mjs`, so a published
promise cannot drift from the code that keeps it. A published SLA that has
quietly stopped being true is worse than no SLA, because it teaches people the
document is decoration.

**Two paths, and they do not wait for the same things.** *Amended 2026-09-26
(contract 3.0.0, DEC-19).* Until the cutover, a release reaches this registry
either through an issue here, **the issue path**, or through the Astra plugins
panel, **the service path**. The owner asked for publication when the publisher
publishes, with a warning for users rather than a block, so the two now differ:

- **On the service path, a release that passes every automatic check publishes
  at once**, marked *not reviewed by Astra moderators*. A moderator may mark a
  version reviewed later (§2.1). Nothing on this path is delayed, and only a
  change of hands on a listing that already exists waits for a moderator (§3).
- **The issue path keeps its holds and delays until the cutover removes it.**
  Where a section below describes only one path, it says which.

---

## 0. You always get an answer

> **Since the cutover (ROLL-33).** A listing is requested in Minice's panel at
> <https://astra.minice.ai/plugins>, and the answer reaches your Minice account
> as a notice, by e-mail and in the panel, and by Telegram only if you linked it
> (OD-17). A first listing needs a binding line in
> `.well-known/astra-plugin-owner` that your account minted, instead of your
> login on a line of its own. Silence is still a bug in this registry or in the
> plugins service. The rest of this section describes the issue path as it
> worked until the cutover; it stays as the record of what applied to
> submissions made before it, and none of it applies to a new one.

Open a listing request and the bot comments on it. Every time.

That is worth stating because it was not true. Two submissions — `#13` and
`#14` — arrived without the `listing` label, because blank issues were on and
they bypassed the form that applies it. The bot only acts on a labelled issue,
so it decided there was nothing to do, every later job was skipped, and the
Actions run went green. Neither author was told anything at all. Not refused;
nothing.

Three things changed, and together they close it:

1. **Blank issues are off.** Every way into this repository is a form now, and
   the listing form applies the label itself.
2. **An unlabelled listing request gets a comment** naming the label, the
   one-click fix, and why the bot will not apply the label for you.
3. **A held submission has a next move.** `/approve` and `/reject` are §3.1.

If you ever get silence from this registry, that is a bug in it. Say so on the
issue.

### The one thing to do before you open the request

**Commit `.well-known/astra-plugin-owner` to your default branch, containing
your GitHub login on a line of its own.**

```
mkdir -p .well-known
echo YOUR-GITHUB-LOGIN > .well-known/astra-plugin-owner
```

One commit, no CI. The listing form asks for it as a required confirmation,
because the alternative — finding out from a refusal — is what used to happen to
every honest first submission, and it happened for structural reasons rather
than by accident. `astra-registry#13` and `#14` are the record: every
cryptographic check passed, and the run refused them on ownership alone.

The registry has to know that the account asking for the listing controls the
repository, or a stranger could list your plugin and become the account through
which its updates reach Astra users. The file is how you say so, and it is read
**live from the default branch on every run** — so removing a line stops that
login opening a new listing request or passing a `/recheck`, and a person
removed from an organisation stops being able to submit as soon as the file is
updated. What it does **not** do is reach a plugin that is already listed; that
is the second bullet below.

Be clear about what it proves: **that somebody who can write to that branch
vouches for that login.** It is a proof of write access, not of legal ownership,
not of authorship, and not of identity. That is the right size for what this
check defends against, and `docs/BOT-CHECKS.md` states its residual risk rather
than hiding it.

**Nothing spares you the commit on a first listing.** Two things are worth
knowing about the checks either side of it, and neither is a shortcut you can
take:

- The bot does ask GitHub who has `admin` or `maintain`, first and for free.
  GitHub answers that endpoint only for a caller that can already see the
  repository, and the bot's token belongs to this registry — so for a repository
  this registry does not itself own the answer is `403`, meaning "I will not
  tell you" rather than "no". **That silence is never held against you**, it is
  never printed as a failed check, and it is never an answer either. There is
  nothing you can install that changes this.
- Once a plugin is listed, later releases prove ownership against the account
  that published the release rather than against whoever pinged (§5). That is a
  different question with a different answer: it is why routine releases need no
  file update and no form, and also why editing the file does not revoke
  anybody's ability to ship a release of a plugin that is already listed.

## 1. The outcomes

> **Since the cutover (ROLL-33).** Only the service path's three outcomes
> apply, in the second table below: published at once and marked not reviewed
> (§2.1), held for a change of hands (§3), or refused. Nothing new is delayed.
> They reach you as notices (`notice.published`, `notice.held`,
> `notice.refused`) and in the panel, not as comments, and there is no issue to
> close. A held release is decided by a moderator in the panel. A refused
> release is fixed by a new release, and a refusal can be appealed in the panel.
> The issue path's four outcomes, and what this section says about closing its
> issues, stay as the record of what applied to submissions made before the
> cutover, and none of it applies to a new one.

On the issue path, until the cutover:

| Outcome | What it means | Who is involved |
|---|---|---|
| **Published** | The listing is committed and reaches the catalogue on the next index build. | Nobody. |
| **Delayed** | Everything passed. It publishes itself at a stated time. | Nobody, unless the author objects. |
| **Held** | A decision this registry is not entitled to make automatically. | A maintainer, within **48 h**. |
| **Refused** | A check failed. The policy never got a say. | The author, who fixes it and comments `/recheck`. |

The bot posts the outcome on the listing issue with the reason and, when there
is one, the exact time it will publish.

A **published** submission also closes its issue, marked *completed*. Two things
that closes on, both deliberate: the comment goes up first, so nothing is ever
closed silently, and the close waits for the commit that puts the listing in the
catalogue — not for the decision to make one. A publication that fails to land
leaves the thread open, because that is the thread you would go back to.

A **delayed** release closes its issue the same way, when it drains — which can
be a day after the last thing anybody said on it. Until then the issue stays
open on purpose: it is where you object.

**On the service path there are three outcomes, and none of them is a delay.**

| Outcome | What it means | Who is involved |
|---|---|---|
| **Published** | Every check passed. It is committed in the run that checked it, marked not reviewed by Astra moderators (§2.1). | Nobody. A moderator may review it later. |
| **Held** | A change of hands on a listing that already exists (§3). | A moderator, and then the windows in §3.2. |
| **Refused** | A check failed. The policy never got a say. | The author, who fixes what the code names. |

The author is told through the plugins service, not on an issue.

## 2. When a release publishes itself

**On the service path**, a release publishes itself in the run that checks it
when every check in `docs/BOT-CHECKS.md` is green and it is not a change of
hands (§3). A first listing, a newly requested high-risk permission, a wider
permission set and a name a check flags all publish at once. Each of those
carries `P_REVIEW_PRIORITY` beside `P_PUBLISHED`, so that moderators read it
first. An operator's deny record still withholds one exact build
(`P_OPERATOR_DENIED`). A release also waits, with no verdict, while a fact the
checks need cannot be read — GitHub rate-limits the bot, or the plugins service
does not answer — because that is a missing fact, not a review.

**On the issue path, until the cutover**, all five of these, and it goes live
with no human:

- the repository it comes from is the one already listed for that plugin;
- every check in `docs/BOT-CHECKS.md` is green;
- the version is strictly greater than the newest listed version;
- it asks for no **high-risk** permission it did not already have;
- it asks for no permission or capability at all that the previous release did
  not have.

Drop the last condition and it still publishes itself — after a delay.

**A version is reserved once Astra users can see it** (2026-12-17), which is
when a signed catalogue first lists it, not when it is accepted. Until then the
author may re-cut the same version and the newest accepted release replaces
the earlier record — unless a moderator marked it reviewed or it was yanked.
A published version can never change: other bytes are refused
`E_VERSION_NOT_NEW`, the same bytes are answered with the publication that
already happened, and a version older than the newest published one is
refused. A re-cut starts `unreviewed` like any new record.

### 2.1 Reviewed and not reviewed

*New 2026-09-26 (contract 3.0.0, DEC-19).* Every version record added since
`schema/version-v1.json` gained the member carries a **review mark**, `review`,
whichever path published it, and the signed catalogue carries it for each
release as `releases[].review`. It has two values:

| Mark | What it says |
|---|---|
| `unreviewed` | No Astra moderator has marked this version reviewed. Every version starts here when it is published. |
| `reviewed` | An Astra moderator read this version and marked it reviewed. |

**The mark belongs to one version.** A new version starts `unreviewed`, however
its earlier versions are marked. A review is a reading of bytes, and the update
a hijacked author account ships is exactly the release a carried-over mark
would hide. A change of hands a moderator approved (§3) also starts
`unreviewed`: **an approval is not a review.** A version published before this
rule carries no mark at all, which means neither.

**What `reviewed` claims, and what it does not.** It claims that an Astra
moderator read that version and marked it. It is not a security review, not a
code audit, not an endorsement, and not a sandbox: a plugin is still a native
program with the user's full privileges (root `POLICY.md` §0). A later
advisory, yank or delist always wins over it.

**Who sets it.** Only a moderator's review, `M_REVIEW`, in the plugins panel,
which the moderator confirms through a separate channel. The bot applies it in
one commit with a moderation-log entry `review`, and nothing else changes a
mark: it moves once, to `reviewed`, and never back. A review is never held and
does not count toward the takedown bound (root `POLICY.md` §7). A review found
wrong is answered by a withdrawal (§9), not by undoing the mark.

**Which versions can be reviewed.** Any version of a listed plugin: its
listing is not `unlisted`, and its version record exists and is not yanked.
That includes a version published before this rule, which carries no mark and
then carries `reviewed`, and a version of a `grandfathered` or `frozen` listing
(root `POLICY.md` §6.1).

**What users see.** The plugins panel shows the mark beside each release on a
plugin's page. From the Astra release that adds the mark:

- Astra warns before it installs a version that is not reviewed, on the screen
  where the user confirms the install.
- An install that Astra's AI tools ask for shows the same warning on its
  confirmation. Where Astra's settings show no confirmation for that tool, the
  install is refused, and the user is sent to the plugins page.
- Astra warns wherever the user starts an update to a version that is not
  reviewed: the plugin's card, the update list, and before "update all". It
  applies such an update only with the user's acknowledgement of that warning.

Astra 0.2.x, and every Astra release before the one that adds the mark, shows no
mark and no warning. A version with no mark shows no warning anywhere.

**What moderators read first.** A release that would have been held or delayed
before contract 3.0.0 — a first listing, a newly requested high-risk permission,
a wider permission set, a name a check flags — carries `P_REVIEW_PRIORITY`, so
that moderators read it first.

## 3. What waits for a person

> **Since the cutover (ROLL-33).** Only the service path's table below
> applies: a change of hands on a listing that already exists, decided by a
> moderator in the panel and then waiting out every window in §3.2. Everything
> else publishes at once, marked not reviewed (§2.1). `/approve`, `/reject` and
> `/publish` on an issue decide nothing any more (BOT-49). The issue path's
> three events, its `R_CHECK_HELD`, §3.1 and its 48-hour SLA stay as the record
> of what applied to submissions made before the cutover, and none of it
> applies to a new one.

**On the service path, one kind of release waits: a change of hands on a
listing that already exists.** *Amended 2026-09-26 (contract 3.0.0, DEC-19).*

| Event | Code | Why a person |
|---|---|---|
| The repository or identity changed | `R_IDENTITY_CHANGED` | Every installed copy carries a pin to the old repository. A repository change is an author change until somebody says otherwise. |
| The first release of a published listing to carry a binding line | `R_FIRST_BINDING` | It makes the account whose line it carries the listing's bound account, which can delist it and yank its versions at once, for everybody already running it. |
| A binding line with a different token from the one the listing is bound with | `R_BINDING_CHANGED` | Control of the listing moves to another account. The previously bound account is told first. |

Each of these ships another party's code, or another party's control, as an
update to people who already trust the listing, and a warning on an update is
the one a user is least likely to read. So each still waits for a moderator's
approval, and then for every window in §3.2. `P_APPROVAL_STALE` can stand
beside them. The approved release still publishes marked `unreviewed` (§2.1).

**For now, a second kind waits, on both paths: a release that asks for
`dom_access`** (`R_DOM_ACCESS_HOLD`). Every such release — a first listing or a
new version, whether or not the listed version already had it, declared under
`[capabilities]` or `[permissions]` — waits for a moderator's approval, which
clears it exactly as it clears a change of hands. Releases built in the
first-party SDK repository (`mihailinl/AstraPlugins`, matched by its repository
and owner ids, never its name) are not held for it. There is nothing for the
author to change. dom_access holds for review until a fixed Astra ships, and
this paragraph goes when the hold does.

Everything else that used to wait for a person on this path publishes at once,
with `P_REVIEW_PRIORITY`: a first listing, a newly requested high-risk
permission, and a check's own flag — a name one edit away from a listed plugin,
a display name that collides with one or mixes scripts, a high-risk host RPC
named inside a vendored directory.

**On the issue path, until the cutover**, these three events wait for a
maintainer, and this list does not grow without a change to this document:

| Event | Code | Why a person |
|---|---|---|
| First listing of a plugin | `R_FIRST_LISTING` | Once, ever. Nothing is pinned yet, so nothing later can be checked against it. Every later release from the same repository is zero-touch. |
| A newly requested high-risk permission | `R_NEW_HIGH_RISK` | The user will be asked to consent to it; somebody should have read what it is for before they are. |
| The repository or identity changed | `R_IDENTITY_CHANGED` | Every installed copy carries a pin to the old repository. A repository change is an author change until somebody says otherwise. |

A check may separately hand a decision to a person — a name one edit away from a
listed plugin, a display name that collides with one. That arrives as
`R_CHECK_HELD`, is not one of the three, and carries the same SLA.

**The high-risk set is four names:** `client`, `dom_access`,
`send_chat_message`, `set_theme_contribution`. Each of them reaches outside the
plugin's own surface — into the chat session, the theme, or the Astra window —
and each is refused outright to an unverified local import (PRODUCTION_PLAN
§5.5). They are matched in `[capabilities]` and in `[permissions]` alike: the
section a manifest declares them in is not the point, the authority requested is.

`push_to_ui` is high-risk on the *consent sheet* (§5.6) and is deliberately not
in the set above. A consent checkbox costs a user one read; blocking review, on
the issue path, costs an author days. `push_to_ui` draws inside a panel the
plugin already owns, so a first request for it is a widening — see below — not
a review.

`read_ai_settings` (`GetAiSettings`, 2026-11-10) is not in the set either, and
is not high-risk anywhere: it reads the provider, model and endpoint the user's
chat already uses, never a key, and acts on nothing. A first request for it is a
widening like any other: the release publishes at once with `P_REVIEW_PRIORITY`
naming it, and a release the issue path queued before the cutover waited for it
as `P_DELAY_WIDENED`.

**What a declaration is worth now that Phase 4 has landed.** A declaration is
enforced at run time. `require_permission` runs at the top of every host RPC
that needs one: `HOST_RPC_PERMISSIONS` in
`astra-daemon/src/plugins/host_service.rs` is the table, and it names all sixteen
RPCs — twelve gated (`SubscribeEvents`, `SendChatMessage`, `FireTrigger`,
`SetVariable`, `SetThemeContribution`, `PushToUi`, `GetAiSettings`, `Speak`,
`StopSpeaking`, `GetUserIdentity`, `RequestSettingsChange`, `ProposeCommand`) and four deliberately not
(`Register`, `GetPluginSelfConfig`, `PluginLog`, `GetDaemonInfo`, none of which
acts on anything outside the plugin). A canary reads that table rather than the
methods, so a new RPC with no gate is a failing test instead of a silent
omission. `dom_access` and `client` gate no RPC because they are not calls: they
are *surface*, refused where the surface is handed out — the tier ceiling on
`PluginStatusMsg` and on the UI-contribution and theme responses.

So an undeclared call is now refused on the user's machine, with
`permission_denied` and a message naming the permission and where the plugin's
granted set came from. What that changes here: the string search over a bundle's
source is no longer the only lever, and declaring honestly is no longer more
expensive than not declaring — an undeclared authority simply does not work.

**What it still does not buy.** A permission decides what the daemon will do
*for* a plugin. It decides nothing about what the plugin's own process may do to
the machine, because there is no sandbox, and there will not be one: a plugin is
a native process with the user's full privileges, deliberately, so that people
can build what Astra does not ship. (*Amended 2026-09-24:* this sentence used to
name a later phase in which that would change. No such phase is planned.) Read
the table above
as "what the daemon will permit", and root `POLICY.md` §0 for the part no
permission model reaches.

### 3.1 What happens to a held submission

This subsection is the issue path's, until the cutover. On the service path a
moderator decides in the plugins panel, and §3.2 says what an approval there
waits for.

A maintainer answers on the issue with one of two commands. You will see it.

**`/approve <owner/repo>@<tag> <fingerprint>`** — the hold is cleared and the
release goes back through the pipeline. The bot comments again with a full table
of checks and a line saying who cleared the hold, when, and which submission they
cleared it for.

The bot prints that whole line, ready to copy, in the **Held for a maintainer**
comment. It is not decoration and it is not optional:

> ```
> /approve you/dice-roller@v0.2.0 4f1c9a02be773d15
> ```

The fingerprint is a short hash of the repository, the tag, the plugin id, the
version and the digest of every release asset **that run downloaded and hashed**.
When the approval is processed the registry works the fingerprint out again from
the release as it is at that moment, and honours the approval only if the two
match. If they do not — the tag moved, an asset was replaced, the issue's fields
were edited — the answer is `P_APPROVAL_STALE`: nothing publishes, the hold
stands, and the comment names both the submission that was approved and the one
that is there now.

**Why the command carries arguments at all.** A submission is described by the
issue body, and the issue body belongs to its author, who can edit it at any
time — including between the bot posting the hold and the maintainer answering
it. A bare `/approve` meant *approve whatever this issue says right now*, so two
edited fields were enough to make a maintainer's yes land on a release nobody had
looked at. Naming the submission is how the yes and the thing read stay the same
thing. It is the same rule as "the digest that reaches the catalogue is the
digest this run hashed", applied one layer up, to the form that names the bytes
rather than to the bytes.

**`/reject <reason>`** — the reason is posted on the issue and the issue is
closed. A rejection is about *this* submission and is not permanent: fix what
the reason names and open a fresh request. Nothing counts against a later one.
It takes no fingerprint: it publishes nothing, so there is nothing for one to
protect.

Four things an approval is deliberately **not**:

- **It is not a skip.** Every check runs again, from scratch, against the
  release as it is at that moment. Nothing verified in the earlier run is
  reused. A tag can be moved and a release asset can be replaced between the
  hold and the yes, so the digest that reaches the catalogue is the digest of
  the bytes this run downloaded and hashed.
- **It cannot clear a failed check.** A refusal outranks it. A bad signature, an
  unproved ownership or a licence this registry does not allow are facts about
  the bytes, and the answer to one is a new release.
- **It does not waive the publication delay.** If your release also widens its
  permissions, it still waits out §4's window and then publishes itself. The
  hold and the delay answer different questions: *may this be listed at all*,
  and *has the author had a chance to notice*.
- **It is not a review of your code.** §7.

Who may run them: only an account GitHub reports as `admin` or `maintain` on
**this** repository. It is asked of the GitHub API at the moment the command is
typed, not read off the comment. If you run one and are not a maintainer, the
bot says so and nothing changes — the command is not secret and trying it is not
a fault.

Every approval leaves three records that cannot disagree: `P_APPROVED` in the
comment on your issue, `approved_by` / `approved_at` / `fingerprint` in the run's
`decision.json`, and the commit the publication makes. An approval that was
*refused* is recorded too — `approval_refused` in the same file, and
`P_APPROVAL_STALE` in the same comment — because "a maintainer typed the command
and the registry did not honour it" is a thing the thread has to be able to say.

### The SLA, and what happens when it slips

On the issue path, **48 h** for all four review codes, measured from the moment
the bot posts the comment. There is one maintainer, and that number is a
commitment about *those three events only* — which is the reason the list is
three items long and not thirty.

When the queue starts running past it, the answer is **to make fewer things need
review — not to review harder.** Concretely: if listings sit past 96 h, the
maintainer must either publish them or move the triggering event out of the
blocking set in `bot/lib/policy.mjs`, in a reviewed commit that also edits this
paragraph. Letting the queue rot is not an available option, and the reason is
not politeness: an author who cannot ship routes around the registry, and a
release that auto-published after 24 h is safer for everybody than one that
shipped through a side channel, because at least the registry saw it.

On the service path that answer has been taken in full: since contract 3.0.0
only a change of hands waits for a person there (§3), and everything else
publishes at once, marked not reviewed (§2.1).

The cron job prints the queue's age on every run (`node bot/watch.mjs --sla`) so
a breach is loud rather than something a maintainer has to go and look for.

### 3.2 On the plugins-service path: approvals, and the windows around them

From R3 a submission can also reach this registry through the plugins service
(a panel request, an author's CI, or the release poll) rather than through an
issue. On that path a moderator's approval arrives from the service, and four
numbers bound what it can do. The first three are the owner's answers of
2026-09-13, as contract 0.12.0 and 0.20.0 record them; the fourth is
TRUST-27's. There used to be two more: an approval maximum of 7 days, which
contract 5.8.0 withdrew, and MIG-31's 14-day floor, which 6.7.0 replaced
with a check. Since contract 3.0.0 an approval there clears only a change of hands
(§3), because nothing else is held on that path and nothing on it is delayed.
`bot/lib/service-decide.mjs` enforces exactly these:

- **An approval does not expire.** The bot re-runs every check in the run
  that acts on an approval, and it honours the approval only when a record on
  `main` shows the release held under exactly that fingerprint and nothing is
  blocking (BOT-26). "Exactly" is the whole SHA-256 of the release's six facts,
  derived from the held record, and its repository id, not the 16-character
  fingerprint a person reads: an author controls both releases, and two of its
  own can share a 16-character label (since contract 6.7.0). The operator's
  alert and an OK bind the same digest. How long ago it was given does not matter: if the release
  changes, the fingerprint changes and the approval clears nothing
  (`P_APPROVAL_STALE`), which is all an age limit ever guarded. From contract
  3.7.0 to 5.7.0 an approval older than 7 days was refused and the release
  held again with `P_APPROVAL_STALE`; those records stay on `main`, and no new
  one is written.
- **An approved change of hands that moves the binding waits 6 hours after
  its notice.** A change of hands is always an update, because it happens to a
  listing that already exists. When it changes which account the listing is
  bound to (`R_BINDING_CHANGED`), or carries no binding line at all, it is
  published only once the service reports the notice was accepted at least
  **6 hours** earlier — for a changed binding, the notice to the account the
  listing was bound to (BOT-28; ID-60). When the release carries exactly one
  binding line and neither the hold nor this run names `R_BINDING_CHANGED` —
  a renamed repository, a first binding — every notice goes to the one account
  that made the release, and telling it about its own release protects
  nobody: it waits for no notice, only for a stop and the checks (since
  contract 5.8.0). An approval clears a hold and nothing
  else.
- **Every approval is shown to an operator, and an approved change of hands
  waits for no operator window** (since contract 6.32.0, for a change of
  hands the operator window is **0 hours**; the 6 hours after its notice,
  above, still apply to a changed binding; an approval that clears
  `R_DOM_ACCESS_HOLD` still waits **6 hours** after the alert is reported
  delivered, or until an operator OK, as below until 6.31). The
  alert goes out in the run that publishes the approved release, and names
  the release's fingerprint, whole digest, held record and binding, which is
  what a deny or a revert of it names. Before publication a deny record
  withholds it (`P_OPERATOR_DENIED`); after, a revert takes it down. A channel
  that reports no delivery no longer holds the release: no alert record is
  written and the alert job's own failure says so. From contract 5.8.0 to
  6.31 the release waited 6 hours after the channel reported the alert
  delivered, or until an operator OK (`state/ok/<fingerprint>.json`, written
  by the operator workflow's act `ok`); a waiting author saw
  `W_OPERATOR_WINDOW`, or `W_ALERT_UNDELIVERED` while no delivery was
  reported (TRUST-14, TRUST-32). Neither wait is used now.
- **A first binding the owner built waits no extra time.** An approval of
  `R_FIRST_BINDING` — the first release of a published listing that carries a
  binding line — is honoured from **0 days** after the record of that hold
  reached `main` (TRUST-27; 0 since contract 2.1.0, and in this code since
  2026-10-06), so it waits only for the checks below.
- **Who built a first binding is checked, not waited out** (MIG-31, since
  contract 6.7.0). The bot asks GitHub whether the account that started the
  release's build is the repository's owner, holds `admin` or `maintain` on
  it, or is a public member of the organisation that owns it. Nothing waits
  on the answer: a moderator's approval takes effect when it is given. A
  failed read waits and is asked again. Until 6.7.0 an account other than the
  owner deferred an approval 14 days, which hit every organisation's plugin.
- **The owner's own first binding needs no moderator** (MIG-10, since 6.7.0).
  When the owner, or an account GitHub shows `admin` or `maintain` on the
  repository, built it and the binding token is live for the repository, it
  is not held. Public membership of the organisation alone does not count:
  a member binding the organisation's plugin to their own account is what
  this hold is for. GitHub shows `admin` and `maintain` only to a reader with
  push access, which this registry does not have to authors' repositories, so
  in practice an organisation's first binding is a moderator's.
- **Astra's own first binding needs no moderator either** (since contract
  6.32.0). When the repository's owner is one of Astra's own GitHub accounts
  by NUMERIC id (`policy/first-party.json`: MINICE-AI, KnlCE, mihailinl;
  never by login), the build's triggering actor, when read, is one of them
  too, and the owner file's newest commit is one of theirs and not from a
  pull request, the first binding is not held. Anyone outside that set in
  the binding's history holds it as above.
- **Astra's own rename is not held** (since 2026-11-19). A bound repository
  renamed inside ONE of Astra's own accounts — the repository id, the owner id
  (in `policy/first-party.json`) and the owner login all unchanged — publishes
  under its new name, marked for moderators to read first, and the listing's
  `source.repo` and identity record move with it. Its older versions stay
  listed under the old name when a published decision record shows they came
  from the same repository. A third party's rename, an organisation rename
  (the login changes and the old one is freed), a listing with no identity
  record, and any change of either id are held as above.
- **A moderator approves a binding once** (since 6.7.0). A later release
  under the same binding token, plugin and repository is not held again; it
  publishes once the approved release's alert is recorded as delivered (there
  is no operator window since 6.32.0), and not at all if an operator denied
  that release.

There is no `/publish` on that path, and since contract 3.0.0 no first listing
on it is held or delayed: it publishes at once, marked not reviewed (§2.1).

## 4. The publication delay

> **Since the cutover (ROLL-33).** Nothing new is delayed. The service path
> is the only way in, and on it a release that would have waited here
> publishes at once, marked not reviewed (§2.1), with `P_REVIEW_PRIORITY`;
> **What the service path has instead**, below, says what stands in the
> delay's place. A release the issue path queued before the cutover still
> waits out its delay and drains from `state/queue/` (MIG-23). Its date can be
> brought forward by editing `publish_after`, as below, and never by a comment.
> The rest of this section describes the issue path as it worked until the
> cutover; it stays as the record of what applied to submissions made before
> it, and none of it applies to a new one.

**This section is the issue path's, until the cutover.** *Amended 2026-09-26
(contract 3.0.0, DEC-19).* On the service path nothing is delayed: a release
that would have waited here publishes at once, marked not reviewed (§2.1), with
`P_REVIEW_PRIORITY`. **What the service path has instead**, below, says what
stands in the delay's place there, and what that buys.

On the issue path, some releases publish themselves, but not immediately.

| Situation | Code | Delay |
|---|---|---|
| The plugin holds **any** high-risk permission, whether or not this release changed anything | `P_DELAY_HIGH_RISK` | 24 h |
| The release asks for a permission or capability the previous one did not, inside the non-high-risk set | `P_DELAY_WIDENED` | 24 h |
| Either of the above, from an author with **5 clean** releases in this registry | `P_TRUSTED_AUTHOR` | 6 h |
| Either of the above, on a **first listing a maintainer approved** | `P_FIRST_LISTING_APPROVED` | none |
| Any of the above, when a maintainer typed `/publish` | `P_DELAY_WAIVED_BY_COMMAND` | none |

**Why an approved first listing does not wait, and every later release does.**
The delay buys a window in which the real author can say *"that release is not
mine"* before a hijacked build reaches anybody. For an **update** that window is
worth a great deal: every existing install follows it, and the people carried
along never chose to take the risk.

A first listing has no installs. Nobody is carried along; the only people who
can be harmed are those who go and choose it after it appears, and a day's delay
does not prevent that — it postpones it. What a first listing does have is the
strongest check this registry performs: a person reading the submission. That is
what an approval is, and stacking a day on top of it asks a maintainer to wait
out a window that protects nobody who has not already decided to trust them.

So: approval publishes a first listing. The delay stays exactly as it was for
every release after it.

**And a maintainer can always publish now.** `/publish <owner/repo>@<tag>
<fingerprint>` — the same shape as `/approve`, the same GitHub permission
question asked before anything happens, and the same binding to the exact bytes,
so a submission that moved between the hold and the answer is refused rather
than published. It waives the **wait** and nothing else: every check in the
comment it produces ran again, from scratch, first.

The line is matched against the submission the issue body describes **or against
a release this registry is holding in its queue**, and the second half is not a
loophole — it is what makes the command usable at all for an update. A release
after the first arrives as a `/release` ping in a comment; the issue body keeps
naming the tag of the first listing for ever, because nothing rewrites it. Match
against the body alone and every `/publish` this bot prints for an update is
refused for naming something the issue "no longer describes". A queue entry is
safe to match against for the reason the body is not: it is a committed file in
this repository, written by the bot from a run that downloaded and hashed the
release, and no submitter can edit it.

It grants no authority that did not already exist. Whoever can run it could edit
`publish_after` in the queue entry, or write the listing into this repository by
hand. The difference is that this path re-verifies everything and leaves the
waiver on the issue where the author can see it; a hand-written listing does
neither.

A maintainer of this registry can waive part of the window by editing
`publish_after` in the queue entry, which reports `P_DELAY_BROUGHT_FORWARD`. It
moves the date **earlier only** — the delay is a maximum that may be waived, not
a dial — and it takes a commit here, so who shortened it and when is in the
history. Every check still runs again from scratch first. This grants nobody new
authority: anyone able to edit that file could publish a listing by hand, and
that path skips the checks entirely.

While a release waits, `P_DELAY_WAITING` states the exact publication time; when
the clock runs out, the **entire ingest runs again from scratch** against the
bytes as they are at that moment, and `P_DELAY_ELAPSED` says so. Nothing is
resumed and nothing queued is trusted.

**You are told, either way.** The bot comments on your listing issue. If the
release reached the registry by a ping or by the backstop and there is no issue
behind it, the bot opens one — titled `[notice]`, saying what will happen and
when. A routine publication gets no issue (the commit and the index serial are
the record, and an issue per patch release teaches everybody to ignore the ones
that matter), but every release that waits gets one, and every release of a
plugin holding a high-risk permission waits.

**Why a delay at all, and what it honestly buys.** PRODUCTION_PLAN §5.5 is blunt
about the one threat this whole chain cannot touch: *an author's GitHub account
compromised — nothing cryptographic; provenance will be perfect and will attest a
malicious build.* The signature chain is exactly as strong as the author's GitHub
account. The delay plus the notification is the only defence there is, and it
buys one thing: a window in which the author, who did not publish that release,
can see that it happened and say so. It buys nothing at all from an attacker
nobody is watching, and this registry does not claim otherwise.

That is also why the high-risk delay fires on *every* release of a plugin holding
one of those permissions rather than only on changes. §5.5's realistic takeover
case is a malicious version shipping with **identical** permissions, and a delay
that only fired on a change would never fire on the case it exists for.

**What the service path has instead, and what it honestly buys.** No window.
A release from a hijacked author account publishes at once there, like any
other, and the account bound to the listing is told after it has published. What
stands in the delay's place is the review mark. The release is published
`unreviewed`, and every new version starts `unreviewed` whatever its
predecessors were (§2.1). From the Astra release that adds the mark, Astra
warns before installing such a version and where the user starts an update to
one, and applies that update only with the user's acknowledgement of the
warning. That is less than a delay against an attacker nobody is
watching, and it is nothing at all on Astra 0.2.x, which shows no mark. This
registry does not claim otherwise.

**The clock is pinned to the bytes.** The queue entry records the sha256 of every
artifact it is waiting on. Replace an asset mid-window and `P_DELAY_BYTES_CHANGED`
restarts the clock — otherwise the window is a schedule an attacker can publish
against.

**Why a track record shortens it.** Not because an established author is more
trustworthy; a compromised account is a compromised account. Because the delay's
value decays: it is a window for somebody to notice, and an author with a release
history has watchers, subscribers, and four earlier notifications from this bot.
The first release from an account nobody has ever seen is where 24 hours buys the
most. A revocation against any of an author's plugins resets the counter; a yank
does not (yanking is the author's own "do not use this one", not a fault signal),
and a `staging` listing never counted, because nobody could verify its artifact.

### The queue is a directory

A waiting release is `state/queue/<id>@<version>.json`, committed like everything
else here. It survives a runner, `git log state/queue/` is the record of every
release that ever waited and why, and a maintainer with no tooling can bring one
forward by editing `publish_after` or cancel it by deleting the file. A queued
release whose re-check now fails, or now needs a person, stops waiting rather
than being retried for ever.

## 5. How this registry hears that you released

> **Since the cutover (ROLL-33).** Neither a comment nor the daily backstop: the
> registry polls every listed, grandfathered and frozen listing's release feed
> every 30 minutes (BOT-41) and registers each new tag that carries the
> listing's tag prefix (BOT-74). The bot takes a registered release up at its
> next run, every 10 minutes (BOT-51). The rest of this section describes the
> issue path as it worked until the cutover; it stays as the record of what
> applied to submissions made before it, and none of it applies to a new one.

Three ways in, all of which end in the same verification. None of them requires
you to hold a credential for this repository — the bot verifies everything from
scratch every time, so a notification is a *request to re-check*, never a claim.

1. **Comment `/release v0.2.0` on your listing issue.** One line, on its own,
   first line of the comment. This is the fast path and it is the one to use.
   Anyone may say it — the bot re-verifies everything from scratch anyway.
2. **Open "A release of a plugin that is already listed"** from the issue
   template chooser, if you cannot find your listing issue. It is honoured only
   for a repository that is **already listed**, so the worst a stranger achieves
   is causing a re-check of a listing already pinned to a repository identity. A
   first listing still goes through the listing form.
3. **The backstop.** A daily cron polls listings whose newest known release is
   more than 7 days old, using each repository's `releases.atom` with
   `If-None-Match`. An unchanged repository costs one 304 and no API quota. It is
   a safety net for a missed notification, not the fast path: use 1 or 2 and your
   release is in the catalogue in minutes.

**One thing does not work today.** `astra-plugin publish --notify` prints a
prefilled `issues/new?title=…&body=…` link. Blank issues are now off, so that
link lands on the template chooser and the prefilled text is dropped. Pick "A
release of a plugin that is already listed" and paste the `/release` line, or
use option 1 instead. Fixing the CLI to link the template directly is a change
in AstraPlugins and has not been made.

For 2 and 3, the ownership that gets proved is the **release author's** — the
account that published the bytes, which required push access to the pinned
repository — not whoever typed the notification. Whoever pinged is not part of
the decision. In practice that account is `github-actions[bot]`, because
`plugin-release.yml` is what creates the Release, and so this arm is
deliberately **circular**: the release's author is checked against the release's
author. Saying that out loud is the point. What actually protects these two
paths is not the check but the pin — a ping may only name a repository that is
**already listed**, so the worst it can do is re-verify a listing that is
already tied to that repository's identity, and the two events that could change
that identity (a first listing, a repository change) always block on a human.
It is capped at 90 days, so "they published something once" cannot stand in for
"they have access now".

None of this applies to a first listing, where the release author is a bot and
cannot be you. That is why the owner file above is what the form asks for, and
why a first-listing refusal never mentions who published the release: it is not
a fact you can act on.

The planned upgrade to 2 is a **GitHub App** subscribed to `release` on the
author's repository, posting the same line automatically. It needs the
maintainer's account to create and install it, which is why the comment path
exists first; nothing downstream changes when it arrives.

## 6. Every code this policy can post

| Code | Meaning |
|---|---|
| `P_PUBLISHED` | Live, nobody in the loop. What a routine release looks like. On the service path it is published marked not reviewed (§2.1). |
| `P_REVIEW_PRIORITY` | Published at once on the service path, marked not reviewed, and read first by moderators: before contract 3.0.0 this release would have waited for a person or a delay, and the message says which. Nothing to do. |
| `P_REFUSED` | A check failed; the policy never ran. The reason is above it in the same comment. |
| `P_OPERATOR_DENIED` | The registry's operator withheld this exact build with a deny record. Only the operator can lift it; a new tag is judged afresh. |
| `B_UNBOUND` | No binding line where one is needed: a first listing from cutover, or a frozen listing's next release. Commit the line and tag again. |
| `B_BINDING_MALFORMED` | The binding file is not exactly one `astra-binding:` line. Fix it and tag again. |
| `B_BINDING_UNUSABLE` | The binding token on the tagged commit cannot bind this repository. The panel tells the token's owner why; tag again with a usable line. |
| `B_OWNER_CHANGED` | The repository's owner changed since it was bound. A moderator decides. |
| `B_REPOSITORY_RECYCLED` | The repository was re-created by another owner. Permanent, until a moderator resets the listing's identity. |
| `R_FIRST_LISTING` | First listing, on the issue path — a person reads it, once, ever. On the service path a first listing publishes at once instead, with `P_REVIEW_PRIORITY`. |
| `R_NEW_HIGH_RISK` | A high-risk permission this plugin did not have before. |
| `R_DOM_ACCESS_HOLD` | This release asks for `dom_access`, which is held for review for now, on both paths. Nothing for the author to change: a moderator reviews it. dom_access holds for review until a fixed Astra ships. |
| `R_IDENTITY_CHANGED` | The repository this plugin is listed from changed. |
| `R_FIRST_BINDING` | The first release of an already published listing to carry a binding line, unless the repository's owner (or an admin or maintainer) built it with a live token. A moderator approves it once; later releases under that binding are not held for it again (since contract 6.7.0). |
| `R_BINDING_CHANGED` | The binding line carries a different token from the one the listing was bound with. The previously bound account is told, and a moderator can approve it only after that account's objection window. |
| `R_CHECK_HELD` | A check handed the decision to a person; not one of the three, same SLA. |
| `P_DELAY_HIGH_RISK` | Waiting, because the plugin holds a high-risk permission. |
| `P_FIRST_LISTING_APPROVED` | Approved and published without waiting, because a first listing has no installed copies for a delay to protect. |
| `P_DELAY_WAIVED_BY_COMMAND` | A maintainer typed `/publish`, which waives the wait and nothing else. |
| `P_DELAY_WIDENED` | Waiting, because the permission set grew. |
| `P_TRUSTED_AUTHOR` | Shorter delay: a clean release history in this registry. |
| `P_DELAY_WAITING` | The publication time, stated. |
| `P_DELAY_ELAPSED` | The delay is over and every check has just been re-run. |
| `P_DELAY_BROUGHT_FORWARD` | A maintainer waived part of the window, on the record. |
| `P_DELAY_BYTES_CHANGED` | The assets changed mid-window, so the clock restarted. |
| `P_APPROVED` | A maintainer cleared the hold. Every check above it ran again from scratch in that same run. |
| `P_APPROVAL_STALE` | The approval does not clear this hold: it named a different submission, because the release changed after it was given. Nothing published; the hold stands. |
| `P_UNKNOWN_PERMISSION` | A permission name this registry cannot describe. Reported, never blocking — the daemon default-denies, so it grants nothing. |
| `P_SLA` | What happens next, and by when. |

Since contract 3.0.0, `R_FIRST_LISTING`, `R_NEW_HIGH_RISK`, `R_CHECK_HELD`,
`P_FIRST_LISTING_APPROVED`, `P_TRUSTED_AUTHOR` and every `P_DELAY_` code arise
on the issue path alone, until the cutover removes it. The service path holds
only a change of hands and, for now, `R_DOM_ACCESS_HOLD` (§3), and delays
nothing.

### Codes the plugins panel shows

On the plugins-service path the Astra plugins panel shows each of these with
its title, what clears it, and what to do, from the same table as the codes
above (FLOW-13).

| Code | Meaning | What clears it |
|---|---|---|
| `M_APPROVE` | A moderator approved the submission. An approval clears holds only; it never shortens a delay, a stop or a pending notice. On this path only a change of hands is held, and an approved one still publishes not reviewed (§2.1). | Nothing needs clearing. |
| `M_REJECT` | A moderator rejected the submission. A Recheck does not reopen it. | An appeal a moderator reverses, which opens exactly one Recheck. |
| `M_APPEAL` | An appeal was decided, `stands` or `reversed`, with the moderator's public reason and never the appeal's text. | Nothing; the outcome is final. |
| `A_STOP` | The submission was stopped from its notice link. A stop cannot be lifted. | Only a release under a new tag. |
| `A_WITHDRAW` | The submission was withdrawn before it was checked. | Only a release under a new tag. |
| `A_YANK` | The listing's bound account yanked versions from the panel. A yank cannot be undone by anyone, and installed copies keep running. | Nothing. |
| `B_BINDING_INVALID` | Shown only to the token's owner and moderators, behind `B_BINDING_UNUSABLE`: the token is unknown, revoked, expired or superseded, or was minted for another repository. | Only a new tag carrying a usable line. |
| `B_ACCOUNT_INELIGIBLE` | Shown only to the token's owner and moderators, behind `B_BINDING_UNUSABLE`: the account holding the token is not eligible. | A Recheck of the same tag, once the account is eligible. |
| `W_REGISTRY_UNACKNOWLEDGED` | The registry changed its bot and an operator has not yet acknowledged it, so the service holds the bot's calls. Nothing is decided and nothing is lost. | The registry's operator acknowledging the change. |
| `A_BINDING_REVOKE` | The listing's bound account revoked its binding token. From the next verdict a release still carrying the old line is refused `B_BINDING_UNUSABLE`, and one carrying a fresh token's line is held for a moderator. | Nothing needs clearing. |
| `A_REMOVAL_REQUEST` | The listing's author asked for it to be removed. From the bound account it is delisted at once; for a listing with no bound account, a moderator decides. Installed copies are not removed. | Nothing. Only a moderator lists it again, and the author asks for that with a report from the panel's report page. |
| `M_YANK` | A moderator yanked versions. They leave the catalogue and installed copies keep running. No decision brings them back. | Nothing. |
| `M_DELIST` | A moderator delisted the plugin. It leaves the catalogue and gets no updates, and installed copies keep running. A new release does not list it again. | A moderator's relist, which the author can ask for by appealing. |
| `M_RELIST` | A moderator lifted a delisting. The plugin is back in the catalogue. | Nothing needs clearing. |
| `M_DEPRECATE` | A moderator published an advisory with action `warn`. The versions stay listed and installable; Astra badges them and tells the user. | A moderator lifting the advisory, which the author can ask for by appealing. |
| `M_REVOKE` | A moderator published an advisory with action `block_install` or `disable` (§9). | A moderator lifting the advisory, which the author can ask for by appealing. |
| `M_UNREVOKE` | A moderator deleted an advisory. Its effect lifts at the withdrawal list's next higher serial. | Nothing needs clearing. |
| `M_BINDING_REVOKE` | A moderator revoked the repository's binding token. Listed versions are not touched, and the next release is refused `B_BINDING_UNUSABLE`. | Nothing on this code. `B_BINDING_UNUSABLE` says what clears that refusal. |
| `M_IDENTITY_RESET` | A moderator reset the listing's recorded identity (§9, **Reset**). It clears `B_REPOSITORY_RECYCLED` for the identities it voided. | Nothing. |
| `M_REVIEW` | A moderator marked these versions reviewed (§2.1): a moderator read each of them. It is one person's reading, not a safety guarantee, and a later advisory, yank or delist overrides it. The next version starts not reviewed. | Nothing needs clearing. |
| `M_CORRECT_CATEGORY` | A moderator changed the published category of an earlier decision about this plugin. The decision, and anything it withdrew, stands as it was; only the words that say why moved. | Nothing needs clearing. |

The waits the bot reports are not in this table: `W_LEASE_EXPIRED`,
`W_ELIGIBILITY_UNREADABLE`, `W_NOTICE_PENDING`, `W_GITHUB_RATE_LIMITED`,
`W_SERVICE_UNREACHABLE`, `W_MODERATION_HOLD`, `W_ALERT_UNDELIVERED`,
`W_OPERATOR_WINDOW` and `W_APPROVAL_DEFERRED`. The panel shows each one from the bot's result, with when
it started, why, and the earliest retry (FLOW-10). Only
`W_REGISTRY_UNACKNOWLEDGED`, which the service alone shows, has a row.

## 7. The publisher badge

A badge belongs to the **account**, never to the plugin, and never to the
`author` string. That string is read out of the plugin's own manifest, inside
the bundle, and it is whatever the author typed — a badge keyed on it would be
forged by a one-line edit. A badge is keyed on the GitHub owner of
`source.repo`, because that is what the ownership check binds to, so that is
what carries a tier.

*Amended 2026-09-24, for rollout step R4a, and since contract 4.0.0
(2026-10-10) `publish:plugin`.* This section used to say that the
GitHub owner was the only identity the registry proves. From R4a that is no
longer the whole of it: binding a repository to its listing needs a Minice
account carrying `publish:plugin` (every Astra owner, or a `publisher`), and that account is the one told about each of the
listing's releases, with the means to stop one. The registry itself still has no
accounts, and a badge still names the GitHub owner — never the Minice account,
which is not published here.

Records live in `publishers/<owner>.json`, hand-written and hand-reviewed like a
listing. They are joined into `signed.publishers` at generation time and are
inside the signature a client already verifies; a claim outside it is one
whoever serves the bytes could invent.

| tier | what it says | evidence | how it is withdrawn |
|---|---|---|---|
| `astra_team` | published by the Astra project itself | membership of this repository, and the owner id listed in `policy/first-party.json` (the build refuses the badge without both) — the claim IS the reviewed file | deleting the file |
| `verified` | the registry has confirmed who this account is | a URL on a domain the publisher controls, serving their owner login | the re-check stops finding it, or `expires_at` passes |
| *(no record)* | **no claim at all** | — | — |

Each record also carries **one line saying who the publisher is to Astra** —
"Astra's creator and main developer", not "verified". The tier says what kind
of claim the registry is making; that line says what the publisher actually
is, which is the thing a person wanted to know when they looked. It is free
text rendered beside a trust mark, which is exactly where an impersonation
would want to live, so it is reviewed like everything else here and signed
with the rest of the catalogue. A client renders nothing when it is absent
rather than inventing a default.

**`verified` is stored as live evidence and the date it last held, not as a
verdict.** A tier granted once and never revisited becomes a claim about who
somebody *used to be*, and this registry is the only place that can notice. So
the evidence must be re-fetchable, it is re-fetched on a schedule, and
`expires_at` is the backstop for a re-check that has been failing quietly: a
record nobody has confirmed inside its window is reported by the build rather
than shipped on the strength of having once been true.

**`astra_team` and `verified` are not degrees of one thing**, and the difference is
what each rests on rather than how much we like the publisher. `astra_team` says
the account belongs to this project, and its evidence is a reviewed commit in
this repository — it cannot rot, because the claim *is* the file. `verified`
says we confirmed who a stranger is, and its evidence lives outside: a document
on their own domain that we re-fetch, and take the badge away when it stops
saying what it said. One is an assertion about ourselves; the other is a fact
about somebody else that we keep re-checking.

**The tier is named `astra_team` and not `official` for a reason worth keeping.**
"Official" is relative to nothing. Beside a plugin that plays DOOM, or renders
*Bad Apple!!*, a reader finishes the sentence with the plugin's SUBJECT — "the
official DOOM plugin" — and that is a claim about somebody else's rights that
this registry has no business making on a publisher's behalf. Naming Astra
leaves nothing to finish. A client must render it the same way: the words a
user sees have to say *whose* team, never a bare "Official".

**Asking for `verified`.** Open a *Publisher verification* issue with three
things: the account that publishes your plugins, a URL on a domain you control
serving that account's login on a line of its own, and one line saying who you
are. A maintainer fetches the URL themselves and writes the record by hand —
nothing here is automatic, because the record is the registry making a claim
about you, and a claim nobody read is not worth making.

There is no queue to climb and nothing to earn. A badge is not given for being
popular, prolific or long-standing: either the evidence holds or it does not.
Popularity is a number the catalogue can count; identity is a fact somebody has
to check, and mixing them would make the mark mean whichever one is convenient.

**Keeping it.** `.github/workflows/publisher-recheck.yml` re-fetches every
`verified` publisher's document daily. A confirmation pushes the window forward
by 180 days; a failure moves nothing at all, because a certificate renewing is
not a publisher ceasing to exist and a badge that flickered would be one nobody
read. What withdraws a badge is therefore the **absence of confirmations**
rather than the presence of a failure: the window runs out, the record is
deleted in a commit anyone can read, and an issue says so where the publisher
will see it. Putting the document back is how it comes back.

**Two publishers may not render as the same word.** The display name is what a
person reads beside a trust mark, so an account whose name is confusable with
another's is an impersonation whether or not anyone meant one — and a client
cannot catch it, because homoglyphs are exactly as indistinguishable to a
renderer as to a reader. The build refuses it instead, using the same
confusable folding the catalogue already applies to plugin names: `KNICE` and
`KnlCE` differ by a capital i against a lowercase L, and collapse to one word.
A publisher's own login and display name are allowed to collide — that is one
account spelling its own name, which is what the field is for.

**What the badge does not mean.** It is not a safety claim. "We know who
published this" is not "this code is safe" — §8 below is unchanged by it, and a
client that lets a badge stand in for the permission sheet has made the user
worse off, not better. For the same reason a client must render on explicit
membership — the tier being exactly `official` or exactly `verified` — and never
on a value merely being present, non-empty, or not-some-default. An
unrecognised tier is not a badge.

---

## 8. What none of this proves

Auto-publication is not a safety review, and neither is human review — a
maintainer reading a listing issue is checking a name, a repository and a
permission request, not auditing a compiled binary. Nor is a review mark:
`reviewed` says that an Astra moderator read that version, and nothing more
(§2.1). Being in this catalogue means the bytes are the bytes CI built from a
repository somebody proved they control, and that this document's rules were
applied to the result. Root POLICY.md §0 says the rest, and it is the sentence
this policy cannot get around.

---

## 9. Taking something back

Four actions, and they escalate by **what they cost somebody who already
installed the plugin** — which is the only ordering a user cares about. None of
them is a new mechanism; each is a thing the code already does, and naming them
in one table is the whole point.

| Action | Expressed as | Signed | A copy already installed | Reversible by |
|---|---|---|---|---|
| **Yank** | `"yanked": true` on `plugins/<id>/versions/<semver>.json` | no | **Nothing.** The version leaves the catalogue and stops being offered. | deleting the field |
| **Delist** | `"unlisted": true` on `plugins/<id>/plugin.json` | no | **Nothing.** The whole plugin leaves the catalogue and stops being offered updates. | deleting the field |
| **Deprecate** | an advisory with `"action": "warn"` | yes | Badged, and the user is told. Nothing is blocked and nothing is stopped. | a higher serial without it |
| **Revoke** | an advisory with `"action": "block_install"` or `"disable"` | yes | `block_install` — new installs and updates refused, a running copy left alone. `disable` — also stopped, and it will not start again. | a higher serial without it |

The first two are catalogue edits and reach nobody's machine; the last two are
signed statements that do. The behaviour in the fourth column is
`RevocationAction` in `astra-daemon/src/plugins/trust.rs`: `blocks_install()` is
true for everything except `warn`, and `stops_installed()` is true only for
`disable`.

An author's yank is not a moderation action — it means "do not use this one".
Since the cutover (ROLL-33) an author yanks from Minice's panel (`A_YANK`,
FLOW-79), the bot compiles it to `"yanked": true` with an author-action decision
record, and nobody can undo it. It appears in the moderation log when the
registry does it; when an author does it, the decision record is the record.

**A revocation is deliberately undoable.** The daemon replaces its set on a
strictly greater serial and may only *add* on an equal one, so a mistaken
advisory is withdrawn by publishing a higher serial without it. That has to be
possible, or the only way to correct a mistake would be to delete files and hope.

### Undoing one, and saying so

Four more things go in the same public log, and they exist because a log that
records only the taking overstates what this estate has done, for ever: a reader
who finds the delist and not the relist reads a listed plugin as withdrawn.

| Action | What it undoes | What is published |
|---|---|---|
| **Relist** | a delist. `unlisted` is removed. | the entry, naming the decision it reverses |
| **Unrevoke** | a deprecate or a revoke. The advisory is deleted and the effect lifts at the next higher serial. | the entry, naming the advisory and the decision it reverses |
| **Reset** | a permanent `B_REPOSITORY_RECYCLED`. A moderator's identity reset (`M_IDENTITY_RESET`), applied in the run that reads it and refused if no `B_REPOSITORY_RECYCLED` refusal is left for it to lift, voids every recorded identity of the plugin id and deletes its identity record if it has one. | the entry, category `identity_reset`, and a decision record saying the id's earlier identities no longer count |
| **Appeal** | nothing by itself. It records that an appeal was decided, and how. | the outcome — `stands` or `reversed` — and the public reason, **never the appeal's text** |

None of the four costs a user anything, which is why they are not in the
escalation table above: they are the other direction. An appeal that is
`reversed` is followed by whichever of the first two it calls for.

**Review** goes in the same log, and costs nobody anything either. A
moderator's `M_REVIEW` marks versions reviewed (§2.1), and its entry, category
`review_passed`, names the versions it marked. It undoes nothing, and nothing
undoes it: a review found wrong is answered by one of the four actions at the
top of this section.

**Correct** goes in the same log too (contract 6.7.0). A moderator's
`M_CORRECT_CATEGORY` changes the published category of an earlier yank,
delist, deprecate or revoke, and nothing else: no listing, advisory or
withdrawal list moves, and nothing installed notices. It is a new entry that
names the decision it corrects and the category it replaces; the earlier entry
is never rewritten, and everywhere the log is shown the decision reads under
its newest category, with its history. The category `harmful_behaviour` —
published as *Harms users' accounts, data or resources* — exists for a plugin
that harms the people who run it without being malicious: one that spends
their AI quota, their storage or their accounts' allowances against their
interest.

The category `put_back` — published as *Restored after a counter-notice* — is
what a relist or an unrevoke carries when the plugin comes back because its
author answered a notice about it. It is not a mistake of the registry's, and
is not published as one.

**A reset binds nothing and publishes nothing.** After it the listing is
*frozen* — a listing that ever had an identity record is never grandfathered
again — so the next release needs a binding line, or it is refused
`B_UNBOUND`. A release that has one is held for a moderator as a first binding
and as an identity change (`R_FIRST_BINDING`, `R_IDENTITY_CHANGED`), and it is
never refused `B_REPOSITORY_RECYCLED` again against the identities the reset
voided.

A reverted delist, deprecate or revoke applies **at once** — unheld, and outside
the takedown bound (root `POLICY.md` §7 states it and what counts toward it) —
because a correction that queues behind a bound designed to slow takedowns down
is a correction that leaves a wrongly-withdrawn plugin withdrawn for longer.

### How it reaches a machine, and how fast

The withdrawal workflow built at R1 regenerates, signs and pushes
`registry/v1/revocations.json` — and it exists as a separate workflow precisely
so a withdrawal never queues behind a listing build. The target is **signed and
on the CDN within five minutes**; the job stamps its own elapsed time on every
run and warns past 300 s, so a miss is a fact in the log rather than a belief.

The document carries a **seven-day** expiry against the catalogue's thirty. Past
that window Astra blocks new installs outright — "Astra can't check whether this
plugin has been withdrawn" — which is the one hard block in the whole freshness
policy, and why the list is re-signed on a schedule even when no advisory has
changed.

### Advisories

One file per advisory, `tools/revocations/ASTRA-YYYY-NNNN.json`, and the id is
**stable for as long as the advisory exists**: the file name, the `id` field and
every entry in the signed document must agree, or the build fails. Each advisory
carries a severity, exactly one action, a reason a user can act on, and one or
more keys — a bundle digest, a binary digest, an id, an `id@version`, a version
range, an author identity, or a publisher key.

At least one key must be one that can match a **sideloaded source directory**
(`binary`, `id`, `id_version` or `version_range`). A digest-only advisory leaves
"copy the files into a folder and sideload it" open by default rather than by
exception, and `tools/lib/revocations.mjs` refuses one.

### The transparency log

Every action above is recorded in `bot/moderation/<date>-<plugin>-<action>.json`
and published, machine-readable, at `/transparency/moderation-log.json`. An entry
claiming a `deprecate` or a `revoke` must name an advisory that is **actually in
the signed withdrawal list**, with a matching action, or the build fails. A
transparency log that can claim an unsigned revocation is a tool for scaring
people off a competitor.

What the log does not contain, stated on the page itself: submissions refused
before they were ever listed (since the cutover, those are public in the decision
log, `log/decisions/`, never as issues — MOD-40), reports received and not
acted on (publishing those publishes an unsubstantiated accusation), and anything
about installed copies — this registry has no telemetry and cannot tell you how
many people are running a withdrawn version.

## 10. Triage: how long a report takes

A report is somebody telling this registry that a **listed** plugin is not what
it says it is. Reports about behaviour beat every heuristic in this repository,
and they are the mechanism it actually relies on, so the clock on them is
published.

| From | To | Target |
|---|---|---|
| A report arriving | a human has read it and said so on the thread | **72 h** |
| A report of active harm becoming credible | the first action taken | **24 h** |
| Acknowledgement | a decision, for everything that is not active harm | **7 days** |
| An appeal being filed | a reasoned answer | **7 days** |

"Active harm" means malware, credential harvesting, undisclosed exfiltration of
conversation content, or a plugin whose behaviour differs from its description in
a way that costs the user something. Everything else — a licence mismatch, a name
that looks like impersonation, a disclosure that should have been on the store
card — is the third row.

**The first action is allowed to be the reversible one.** Delisting inside the
24 h and deciding afterwards is not a failure of process, it is the process: a
delist costs an author a listing and is undone in a commit, while `disable` stops
software on somebody's machine. Speed comes from the reversible end of the table,
never from the other one.

**And when this slips.** The same answer as §3's review queue, for the same
reason: the fix is to make fewer things need a person, not to promise harder. One
maintainer cannot audit binaries and will not pretend to. If triage is
consistently late, what changes is this table, in a reviewed commit — because a
published clock nobody meets teaches people the document is decoration, and this
one is load-bearing.

These four numbers are declared in `bot/lib/moderation.mjs` and asserted against
this file by `bot/tests/policy.test.mjs`, exactly like §3's and §4's.

### The nightly asset check

Every night, every artifact the catalogue pins is checked against the signed
index with **one conditional request** — `Content-Length` compared to the `size`
the index records, and `ETag` compared to what the previous run saw. A body is
downloaded only when a header disagrees. Measured against a real server in
`bot/tests/asset-check.test.mjs`: two artifacts totalling 15.9 MB cost 326 bytes
of headers and no body on a cold run, against 15.9 MB per run for the
unconditional version of the same job.

A mismatch means the release this catalogue points at is no longer the release
that was reviewed. It does **not** mean anybody is in danger: Astra verifies the
digest before it unpacks anything, so a swapped asset is uninstallable rather
than dangerous. The job opens an issue and touches nothing; what happens next is
one of the four actions in §9, and that is a person's decision.

## 11. Appeals

Every action in §9 can be appealed, including one that has already taken effect,
and the answer arrives within **7 days**. Since the cutover (ROLL-33) an appeal is
made in Minice's panel, at <https://astra.minice.ai/plugins>: against a refusal,
from the account the refusal's notice reached, and against a moderation action,
from the account the listing is bound to (MOD-31). Say what the registry decided,
what you say happened, what has changed since, and what you are asking for —
relist, reduce the action to a warning, or withdraw the advisory entirely.

What happens: a moderator answers in the panel, naming the rule that was applied
and whether it still applies, and the outcome is published in the moderation log
as an `appeal` entry (MOD-33), without your text. If the appeal succeeds, the
correction is a commit — a field deleted, or an advisory withdrawn by publishing
a higher serial without it — and the moderation log keeps both the original entry
and the reversal. Nothing is quietly deleted; a log that can be edited is not a
log.

If the action was taken in error by this registry rather than by a rule, say so
plainly in the appeal. That is a bug report about the bot or about this document,
and it is worth making on its own.

## 12. Embargoed reports

For anything that would let somebody **ship code to a user** — a hole in the
verification chain, a way to get a listing past the checks, a compromised
publisher — do not put it anywhere public.

**Since the cutover (ROLL-33) the channel is e-mail: security@minice.ai** (MOD-45).
It is read by the project owner. It is **not encrypted**: there is no PGP key, and
this document will not pretend otherwise, because whether a channel is readable by
anyone but us decides how much detail somebody pastes into a first message. Say
you have a report, without the mechanism, if you want to agree how to send the
rest. This registry offers no issue form and no GitHub private reporting for it,
and an issue opened here reaches nobody (DEC-12). A report to the panel's
report page (<https://astra.minice.ai/plugins/_/report>) is not embargoed either:
it is for behaviour, not for a vulnerability.

A report that arrives the wrong way is still a report. Nothing here is a reason
to sit on a finding, and the registry will deal with the disclosure rather than
blame the reporter.

**What you get for reporting privately:** an acknowledgement inside the §10
window, a coordinated disclosure date agreed with you rather than announced at
you, credit in the advisory unless you ask otherwise, and — if the finding leads
to a withdrawal — a stable `ASTRA-YYYY-NNNN` id that points at what you found.
