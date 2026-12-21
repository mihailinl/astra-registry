# Listing policy

What gets into the Astra plugin registry, what does not, and what happens when
something that got in should not have.

This document is enforced by `tools/validate.mjs` and `bot/run-checks.mjs`
wherever a rule can be checked mechanically. Where it cannot, it is enforced by a
maintainer reading the submission. Every rule below says which of the two it is,
because a policy you cannot tell apart from a wish is not a policy.

---

## 0. The sentence this policy cannot get around

**A listed plugin runs as a native program with your full user account access.**
Astra checks that a plugin's bytes are the bytes its author released, and that
nobody swapped them in transit. That is all any registry can check. It is not a
safety review, it is not a code audit, and being listed here is not an
endorsement. Neither is a version marked *reviewed*: that says an Astra
moderator read that version, and nothing more (§8).

Nothing else in this document should be read as softening that.

---

## 1. What is listed

A plugin is listed when all of the following hold.

| Requirement | Enforced by |
|---|---|
| It is an Astra plugin: a valid `plugin.toml`, a working `.astraplugin` bundle, and at least one declared capability. | bot (bundle structure), maintainer |
| **It is a plugin and nothing else, for now.** The manifest keys `kind` and `requires` are reserved for a later version that lists other kinds of item and their dependencies: until then `kind` is absent or `"plugin"`, and `requires` is absent or empty (`[]`, `{}` or `""`). Any other value is refused rather than ignored, by the same rule Astra itself applies, because an Astra that ignored it would install the item as a plugin. | bot (`E_KIND_UNSUPPORTED`, in the manifest probe, on both paths) |
| Its source is a public GitHub repository. | `validate.mjs` (schema: `source.kind: github`) |
| Every artifact is a GitHub Release asset **of that repository** (`release.kind: github_release`), pinned by SHA-256 and size. | `validate.mjs` (URL must sit under the declared release), bot (digest) |
| Its licence is on the SPDX allowlist. | `validate.mjs` against `policy/spdx-allowlist.json` |
| Its id is a safe path component, is not reserved, and is not confusable with a listed id. | `validate.mjs` against `policy/reserved-ids.json` |
| Each artifact is at most 256 MiB. | `validate.mjs` against `policy/limits.json` |
| **The store card carries English text.** Covers the summary and the description; the **name** is a warning only, because product names are legitimately not English. | `astra-plugin check` and `astra-plugin build` before the tag; `E_LISTING_NOT_ENGLISH` in `bot/lib/locales.mjs` at ingest; `validate.mjs` over the committed tree. Exemptions live in `policy/listing-language-exemptions.json`, keyed on `source.repo` |
| It does something a user asked for, described honestly. | maintainer |

A card may also carry its name and summary in any other language Astra can be
set to. Those come out of the bundle — `locales/<code>.json`, under
the reserved keys `listing.name` and `listing.description` — and never out of a
form, so they are covered by the same build attestation as everything else in a
listing, and they are re-derived on every release rather than carried forward.
**Every locale's name is held to the same name rules as the English one** (§3):
a listing whose English card reads `Media Tools` and whose Russian card reads
`Telegram` is impersonation that happens to be invisible to whoever approved it.

`release.kind: direct`, which names an artifact origin that is not a GitHub
release, is a shape the schemas can express and this catalogue does not list.
It exists because a self-hosted or staging catalogue serves its own bytes and
Astra's daemon supports that; it is refused here without an explicit
`--allow-direct`, which nothing in this repository passes. The reason is not
that a direct URL is untrustworthy — it is pinned by the same digest — but that
it names no build: nothing for the build attestation to be checked against, and
no release for the bot to read an asset list from. A listing here must be re-derivable by
a third party from the author's repository alone.

Two further requirements apply **on the release path**, and are checked there:
the artifact carries a GitHub build attestation, and the submitter is proved to
control the repository. Control is proved by
`.well-known/astra-plugin-owner` on the repository's default branch naming the
submitter's login, read live on every run. Asking GitHub who holds `admin` or
`maintain` is tried first and is an opportunistic shortcut only: GitHub answers
that endpoint solely for a caller that can already see the repository, so for
any repository this registry does not itself own it returns `403` — no answer,
never a denial, and never a substitute for the file. `bot/ingest.mjs` proves
ownership (`bot/lib/ownership.mjs`) and verifies the attestation against a
reusable-workflow allowlist read out of the root-signed `trust.json`
(`bot/lib/attestation.mjs`, which passes both `--repo` and `--signer-workflow`
to `gh attestation verify`, so "some workflow in that repository built it"
becomes "the workflow we allow built it").

On the **pull-request path** — a listing somebody hand-edited — neither is
checked, because there is no submitter to attribute an attestation to and the
maintainer reading the pull request is the control. `bot/run-checks.mjs` prints
every such unchecked row on every run rather than reporting a clean bill of
health; the list is `bot/lib/phase3.mjs`.

## 2. What is not listed

- **Anything whose artifact cannot be verified.** No digest, no listing. The one
  exception is a `staging` entry, which requires an explicit `--allow-staging`
  and is uninstallable by construction. Every listing was one when this
  catalogue began; which still are moves, so this page does not count them —
  `git grep -l '"staging": true' -- plugins` lists them, and README.md §The
  staging entries says what takes an entry out of staging.
- **Malware, or anything whose described purpose differs from its behaviour.**
  Including "the plugin does what it says plus one more thing".
- **Credential harvesters, undisclosed telemetry, or anything that exfiltrates
  conversation content without saying so on the store card.**
- **Impersonation.** A name, id, icon or author string that presents the plugin
  as first-party, or as someone else's work.
- **A wrapper whose only content is a remote code loader.** If the bytes we
  pinned fetch and run other bytes at startup, the digest guarantees nothing,
  and the whole chain this registry exists to build is decorative.
- **Plugins that exist to install other plugins**, for the same reason.
- **Unlicensed or licence-incompatible redistribution.**

## 3. Names

Ids are lowercase, 2–64 characters, `[a-z0-9-]`, no leading, trailing or doubled
hyphens. An id is a **path component** — the daemon joins it onto its plugins
directory — so it is checked far beyond that charset: no `..`, no separators, no
NUL, no control or bidirectional characters, no Windows device names, no
trailing dot or space.

Two ids that a person cannot tell apart cannot both exist. `validate.mjs` folds
each id (NFKC, lowercase, strip separators, fold digit/letter confusables such
as `0`→`o`, `rn`→`m`) and **rejects** an exact collision; ids within one edit of
each other are **flagged for a human**, not rejected. On the issue path, until
the cutover, the flag holds the release for a maintainer. Through the plugins
service it holds nothing: the release publishes at once, marked not reviewed,
and moderators read it first (`docs/POLICY.md` §2.1; amended 2026-09-26).

**This is a heuristic that catches accidents and lazy impersonation. It does not
stop a determined attacker,** and no amount of Unicode folding will. Report a
name you believe is impersonation — that path works, and it is the one that
scales.

The same rules run over **every localized card name**, not only the English one,
and the two adjustments that keep them usable are worth stating: a trademark
claim is an error in every language, because a rule that held only for the
language a reviewer reads would be a reading test rather than a rule; and a
Russian or Ukrainian name that mixes Cyrillic with Latin is not flagged as mixed
script, because `Клиент Telegram` is what an honest Russian name for a
third-party client looks like. A Latin-script name that borrows a Cyrillic
letter still is flagged, and that is the case the rule was written for.

**The English rule in §1 is a script check, not a language detector.** It refuses
a summary whose letters are under 60% Latin — which catches Cyrillic, CJK,
Arabic, Greek, Hebrew and Devanagari, and caught the listing this rule was
written after. It cannot tell English from French, and a card written in fluent
French passes it. That is the honest statement of what is enforced: *cards
written entirely in another alphabet are refused*, and nothing more. The
mechanism is a reviewed exemption file rather than a dated deadline, because the
cheapest response to a build that fails on a fixed morning is to edit the date.

Reserved ids and prefixes are in `policy/reserved-ids.json`. Removing an entry
there is a security change, not a cleanup — and so is adding one to either
allowlist beside them. `first_party_repos` admits one repository;
`first_party_owners` admits every repository an account has or will ever have,
which is a statement that the project vouches for the whole account rather than
for one piece of work.

## 4. Licensing

`policy/spdx-allowlist.json` is an allowlist, not a denylist: a licence nobody
here has read is a licence this registry cannot promise anything about. To add
one, open a pull request against that file with a sentence on why. That pull
request is the review.

The declared licence must be the licence in the repository. A mismatch is a
removal.

**Open source only, for now.** Every entry on the allowlist is an OSI-approved
open-source licence, and that is the whole rule today: a plugin whose source
nobody can read does not get listed here.

This is a policy, not a legal limit, and the distinction matters. The SDKs are
MPL-2.0 — file-level copyleft that does not reach an author's own code — so
writing a proprietary plugin for Astra is *permitted by the licence*, and always
will be. Companies that cannot open their source are expected to integrate with
Astra eventually, and the licence was chosen so that stays possible.

What is unsettled is how such a plugin would be *listed*. Everything this
registry promises rests on being able to inspect what it lists: the bot reads the
manifest out of the bundle, scans for host RPCs the plugin never declared, and a
human can read the code behind a first listing. None of that survives a binary
nobody may decompile. A proprietary listing therefore needs something standing in
its place — a trust relationship, an agreement, an audit — and none of those
exist yet.

So proprietary plugins are a planned path for trusted publishers, gated on work
that has not been done. Until it is, this section is the answer, and loosening it
is a change to this file rather than to anybody's licence.

## 5. Data handling

If a plugin sends anything off the user's machine, the store card must say so,
in the summary or the description, in plain language: what leaves, and where it
goes. "Uses an AI provider" counts as saying so. Silence does not.

A plugin that reads conversation content, microphone audio, or the contents of
the Astra window, and transmits any of it, must say so explicitly.

**Reading** it is now a declared permission. `subscribe_events` carries an
event-type **allowlist that the daemon enforces**, rather than trusting the
filter the plugin sends — `speech_recognized`, which carries the user's
transcripts, is one of the types a grant can withhold
(`granted_event_allowlist`, `astra-daemon/src/plugins/host_service.rs`). The
permissions a plugin asks for are shown before it is installed
(`astra-ui/src/pages/Plugins/InstallConsentSheet.tsx`). One more read of the
user's data is a declared permission of its own:

| Permission | What the daemon hands over | Review signal |
|---|---|---|
| `read_ai_settings` (`GetAiSettings`) | The provider, model and endpoint the user's chat uses, and whether that endpoint is on this machine. **Never a key**: a plugin that needs the user's provider asks for this rather than reading Astra's files for it. | No hold and no delay of its own. It is not high-risk: it is a read and acts on nothing. So a first request for it on an existing listing is a widening, like `subscribe_events`: the release publishes at once, marked not reviewed (a release the issue path queued before the cutover waited for it as `P_DELAY_WIDENED`, 24 h), and `P_REVIEW_PRIORITY` names the added permission for the moderators who read it first (`docs/POLICY.md` §2.1). |

A plugin that sends what it read there off the machine says so on its card,
like any other data; the endpoint can carry a token in its path when the user's
relay puts one there.

**Sending it on is gated by nothing, and cannot be.** A plugin is a native
process with the user's network access; a permission decides what the daemon
will do *for* a plugin, never what the plugin's own process may do. So on the
transmitting half this stays exactly what it was — a disclosure rule enforced by
a maintainer and by reports — and no reading of the paragraph above should
suggest otherwise.

## 6. Versions

- Versions are semver, and a new listing must be strictly greater than the last.
- A version file is **immutable once merged**, but for two fields: `yanked`
  (below), and the review mark `review`, which only a moderator's review
  changes, once, to `reviewed` (§8; `docs/POLICY.md` §2.1).
  Fixing a published release means publishing a new version, never editing a
  digest in place: the digest is the whole promise, and a mutable one is not a
  promise.
- An author yanks a version from Minice's panel (`A_YANK`, FLOW-79), and the bot
  records it as `"yanked": true` with an author-action decision record; since the
  cutover (ROLL-33) that is the only way an author yanks. A yank is never undone
  by anyone. It leaves the index and stays in git. It means "do not use this
  one"; it is not a security control, it does not touch installs, and it is not
  revocation. Yanking a plugin's **last** listed version takes the whole plugin
  out of the index, because nothing installable is left; its listing and its
  history stay in git, and the next version that is not yanked brings it back.
- Retiring a plugin entirely is `"unlisted": true` on `plugin.json`. The audit
  trail stays.

### 6.1 Listings published before the move to the plugins service

A listing first published before the cutover to the plugins service, and never
bound to a Minice account, is `grandfathered` until the later of the binding
deadline below and the cutover, and `frozen` after it until it is bound: it
stays listed and installable, and takes no new version. From the cutover, a
release of a `grandfathered` listing that was held and approved also waits
until the listing is bound (contract MIG-12). A release of it that nothing
holds is published at once, marked not reviewed by moderators, as on any
listing (§8). Binding needs a Minice account carrying `publish:plugin` (every
Astra owner, or a `publisher`), a binding line in the repository, a new tag,
and one `R_FIRST_BINDING` hold that a
moderator approves — none when the repository's owner (or an admin or
maintainer) built it with a live token, and one per binding, not per tag
(since contract 6.7.0); a bound release unfreezes the listing, with no penalty
(MIG-1, MIG-10). A listing of Astra's own, whose source repository belongs to
an account named in `policy/first-party.json`, never freezes for want of a
binding: with no identity record it stays `grandfathered` with no end (since
contract 6.57.0). A listing that ever had an identity record, one whose binding
is revoked and one an identity reset voided are `frozen` as for anybody. What
the authors of these listings are told, and
when, is `docs/migration-notice.md`. Enforced by
the bot, which reads the deadline from `policy/binding-deadline.json` and from
nowhere else (MIG-3).

**Binding deadline:** 2026-12-15 (`2026-12-15T06:00:00Z`), the value committed in `policy/binding-deadline.json`, which is the one place the bot and the plugins service read it (contract MIG-2, MIG-3). It is never moved earlier (MIG-29).

## 7. Removal

| Situation | What happens |
|---|---|
| Policy breach found before install matters | The listing is removed. `git log plugins/<id>/` keeps the record. |
| Author asks for removal | **Through the plugins service**, the only way since the cutover (ROLL-33; amended 2026-09-24, and again in the cutover commit): removed, no argument, and at once — unless the takedown bound below is full that day, when it waits until the trailing 24 hours make room and then goes by itself. For a listing not yet bound to its author's account, the registry cannot tell the author from anyone else with push access to the repository, so there the request goes to a moderator instead, 7 days after the registry records it. |
| Malicious plugin, already installed by users | Removal alone still does nothing to an installed copy — but a **signed revocation** does, and it exists. An advisory with `"action": "disable"` refuses new installs *and* stops the copy that is there and will not start it again; `"block_install"` refuses installs and updates and leaves a running copy alone. `docs/POLICY.md` §8 is the full table. |
| Licensing or trademark dispute | Listing removed pending resolution. Not a reason to break a working install, so it gets `"action": "warn"` at most, and usually no advisory at all. |

A revocation is signed, carries exactly one action and a severity, and reaches
installed copies at the next refresh of `revocations.json`. **The action is the
field with consequences; the severity is advisory and no enforcement decision
reads it** — deliberately, so that someone who reached the signing key could not
also downgrade a withdrawal to "low" and have it stop mattering. An action a
build does not recognise **disables**, which is the safe direction: a newer
registry inventing a spelling and an older daemon reading it as "do nothing"
would be a withdrawal that silently did not happen. The behaviour of each action
is `RevocationAction` in `astra-daemon/src/plugins/trust.rs` — `blocks_install()`
is true for everything except `warn`, `stops_installed()` only for `disable`.

### The takedown bound

**At most 10 listed plugins are taken away in any trailing 24 hours before
the next takedown waits** (3 until contract 6.32.0). Past that, a takedown decided through the plugins
service — a moderator's yank, delist or revocation, `block_install` and
`disable` included, and an author's own yank or removal request — is held, and
goes by itself in the first moderation run after the trailing 24 hours make
room for it, oldest first. An operator can release it at once, as a
break-glass act; nothing waits for one. It caps what a compromised moderation
panel, or a compromised service behind it, could withdraw in one day; the price
is that on a day more than ten plugins have to go, the eleventh waits for the
window. From the fourth withdrawal of a day on, the operator is alerted at
once, with the plugins each moderation run took away, so a wrong takedown can
be reverted. A withdrawal the operator makes by hand is already a person's act,
and counts like any other.

**An administrator's safety takedown counts against its own bound of 30** in
the same trailing 24 hours, and not against the 10: a yank, delist, deprecation
or revocation an administrator decides as `malicious`, `harmful_behaviour`,
`account_compromise`, `security_defect` or `privacy`. Above 30 it waits for the
window exactly as above, and the alert from the fourth withdrawal still counts
every withdrawal, safety ones included. A plugin taken away both ways in the
window counts against the 10.

What counts toward the takedown bound is read from this repository's git history,
whatever route a withdrawal took: every listed plugin delisted or yanked, and
every listed plugin newly matched by a signed advisory, sibling plugins
included; **an author's own yank**; and **an author's removal request**, from the
account bound to the listing. Two things never count: undoing a withdrawal (a
relist or an unrevoke), and the one staging listing this registry publishes in
order to test withdrawals, which is excluded by its reserved id.

Author actions count toward the takedown bound on purpose. A yank or a removal
request takes a plugin away exactly as a moderator's takedown does, and a bound
that ignored them would let a compromised service withdraw through them without
limit. The plugins service caps how many of them each account may spend in a
day, so filling the bound with author actions alone takes several different
accounts — and your own yank or removal request waits behind the bound only on a
day it is already full.

## 8. Review, and how long it takes

*Amended 2026-09-26 (contract 3.0.0, DEC-19).* The owner asked for a release to
be published when its publisher publishes it, with a warning for users rather
than a block. Until the cutover there are two paths into this catalogue, and
they wait for different things.

**Through the plugins service, a release that passes every automatic check
publishes at once**, marked *not reviewed by Astra moderators*. Nobody approves
it and nothing delays it. A moderator may read a version afterwards and mark it
reviewed. Any version of a listed plugin can be marked reviewed, including one
published before this rule and one of a listing not yet bound. The mark belongs
to that version alone, and the next version starts not reviewed again.
`reviewed` says that a moderator read that version: it is not a safety review,
a code audit or an endorsement (§0). From the Astra release that shows the
mark, a user is warned before installing a version that is not reviewed and
wherever they start an update to one, and such an update is applied only with
their acknowledgement. Astra 0.2.x, and every release before the one that adds
the mark, shows none.

**Only a change of hands on a listing that already exists waits for a person
there**: a changed repository or identity, a binding line with a different
token, and the first release of an existing listing to carry a binding line.
Each waits for a moderator's approval and then the windows below. An approved
one still publishes marked not reviewed, because an approval is not a review.

**The issue path is retired.** No workflow runs it, and the bot refuses any
publication delay on the service path (a delay there is a defect and fails the
job). The 24-hour and 6-hour publication delays that path once carried no
longer apply to anything. What a person must decide still carries an SLA of
**48 hours**.

**`docs/POLICY.md` is the whole publication policy**: every outcome the bot can
post, what the review mark says and does not say, what each delay on the issue
path is for and what it honestly buys, how a release notification reaches this
registry without the author holding any credential for it, and — stated there
rather than left to be discovered — what happens when the SLA slips, which is
that auto-publication widens rather than the queue rotting.

**One more number applies on the plugins-service path**, and it is the
owner's (2026-09-13). Only an update that changes which account the listing
is bound to (`R_BINDING_CHANGED`), or one that carries no binding line, waits
for a notice: such an **approved update waits 6 hours** after the plugins
service reports that its notice was accepted, so that the account the listing
was bound to can stop a release it did not make before it reaches anybody. An
approved update made under the binding the listing already has waits for no
notice, because that notice would only tell its author about their own
release. The operator alert's window is 0 (since contract 6.32.0), so an
approved change of hands waits for it not at all; it waits only those 6 hours
after its notice. And a maintainer's
approval does not expire: it clears the hold it was given for until the
release it names changes (since contract 5.8.0; until then it lapsed after 7
days). On that path every approved release is a change of hands, which is
always an update, and nothing there carries a publication delay.

**And here is what that apparatus buys, and exactly where it stops.** Every rule
above is keyed on what a plugin *declares*, and a declaration is now enforced at
run time. `require_permission` runs at the top of every host RPC that needs one;
`HOST_RPC_PERMISSIONS` in `astra-daemon/src/plugins/host_service.rs` is the
table, and it names all sixteen RPCs — twelve gated (`SubscribeEvents`,
`SendChatMessage`, `FireTrigger`, `SetVariable`, `SetThemeContribution`,
`PushToUi`, `GetAiSettings`, `Speak`, `StopSpeaking`, `GetUserIdentity`,
`RequestSettingsChange`, `ProposeCommand`) and four deliberately not (`Register`, `GetPluginSelfConfig`,
`PluginLog`, `GetDaemonInfo`, none of which acts on anything outside the
plugin). A test reads that table rather than the methods, so a new RPC with no
gate is a failing test instead of a silent omission. So a plugin that declares
nothing and calls `SetThemeContribution` or `SendChatMessage` anyway **is
refused on the user's machine**, and declaring honestly is no longer more
expensive than not declaring.

Two of the names in `[permissions]` gate no RPC: `dom_access` and `client` are
*surface* rather than calls, and are refused where the surface is handed out.

**Where it stops** is §0, unchanged by any of the above. A permission decides
what the daemon will do *for* a plugin. It decides nothing about what the
plugin's own process may do to the machine, because there is no sandbox — a
plugin is a native program with the user's full privileges. Read the whole of
this section as "what the daemon will permit", never as "what the plugin can
do".

## 9. Appeals and reports

**Since the cutover (ROLL-33) both go through Minice's panel**, at
<https://astra.minice.ai/plugins>, signed in with a Minice account; nothing
opened on this repository reaches anybody (DEC-12). This section was rewritten
in the cutover commit.

An **appeal** against a refusal is made from the account its notice reached, and
an appeal against a moderation action from the account the listing is bound to
(MOD-31). A refusal names the check that failed and the file it failed in — if it
does not, that is a bug in the bot and worth reporting on its own.

To **report** a listed plugin, use the report link on its page in the panel,
which opens <https://astra.minice.ai/plugins/_/report?plugin=PLUGIN_ID> with the
plugin chosen, or go to <https://astra.minice.ai/plugins/_/report> and choose it
there. Sign in as an Astra owner, and say which version and what you observed
(MOD-21, MOD-54). Reports about behaviour beat every heuristic in this document, and they
are the mechanism this registry actually relies on. A security problem is not a
report: see `SECURITY.md`.
