// The dead-man receiver's checks: every one this estate posts to, what posts
// to it, how long its silence may last, and which of them are created
// disarmed.
//
// Why this list is in the repository at all, rather than only in the receiver.
// The receiver is a product the owner creates (registry plan RC-R1-0, §2.12's
// R1 row), and the act he performs is "one check per scheduled job, with the
// bounds below, plus one `ASTRA_DEADMAN_URL_<CHECK>` secret each". That act
// needs a list. A list that exists only in a plan document is a list nobody can
// diff against the jobs that post, and the failure it permits is the quiet one:
// a job posts to a check nobody created, the POST 404s, the step goes red for a
// reason that reads like a typo, and — worse in the other direction — a check
// is created and no job ever posts to it, so it pages once and is switched off.
// `bot/heartbeat.mjs` refuses a name that is not here, and this file is what
// the owner's receiver is built from.
//
// **It is not the credential.** Nothing here is a URL. Each check's whole ping
// URL lives in its own secret in environment `alerts`, and this file only says
// what that secret is called. That split is attack M-5's rule and the reason
// there is no base URL anywhere in this repository: a base plus a name is a
// project-level ping key, and whoever held it could silence the three checks the
// plugins service pages through — including `minice-alarm-relay-almaty`, which
// fires when the Almaty box, and with it the service's own on-box Telegram
// path, is gone.
//
// **Unknown intervals are null, deliberately.** Several of these checks belong
// to tasks that have not landed, and their schedules are theirs to fix. An
// invented number here would become the bound the receiver was built with and
// would outlive its truth in the one place nobody re-reads. A null interval
// means the bound cannot be computed yet, `boundMinutes` says so, and the task
// named in `source` is the one that fills it in.

// §0.7's time grammar, spelled HERE and not imported from tools/lib/time.mjs,
// which is where every other reader in this repository takes it (contract
// 0.34.0). Every alert job's sparse checkout carries this file and not that one
// — the alert action's own step names the five files it needs, and nine
// workflows copy that list — so an import would fail each of them at the first
// alert. The copy is not trusted to stay a copy: tools/selftest/times.mjs holds
// this pattern to `TIME_PATTERN` byte for byte and drives `isArmedAt` with
// second 60, hour 24 and `2026-02-30`. Until 0.34.0 this admitted all three.
const ARMED_AT_RE = /^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$/;

/** `armed_at`: a §0.7 time — the grammar, and a day its month has. */
export function isArmedAt(value) {
  if (typeof value !== "string" || !ARMED_AT_RE.test(value)) return false;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z") === value;
}

/** The `<CHECK>` grammar: what may appear in a check name and in a secret's suffix.
 * At most 40 characters since contract 2.12.0: `minice-plugins-evaluator-operator`, the
 * name the plugins service builds and 2.12.0 publishes, is 33, and the old cap of 32 refused
 * the whole table, so every alert job would have posted nothing. bot/lib/alert-verdict.mjs
 * carries the same pattern for the verdict record's `check`, and the two must stay equal. */
export const CHECK_NAME_PATTERN = "^[a-z][a-z0-9-]{1,38}[a-z0-9]$";
const CHECK_NAME_RE = new RegExp(CHECK_NAME_PATTERN);

/**
 * The alarm-code grammar, for `owner_codes`. bot/lib/alert-verdict.mjs's
 * `CODE_PATTERN` is the original; this file imports nothing (the header of
 * `alertsEnvironmentSecrets` says why), so it is spelled again here and
 * `bot/tests/alert.test.mjs` holds the two equal.
 */
export const OWNER_CODE_PATTERN = "^[A-Z][A-Z0-9_]{0,47}$";
const OWNER_CODE_RE = new RegExp(OWNER_CODE_PATTERN);

/** BOT-85's floor: no bound is shorter than this, whatever the interval. */
export const MIN_BOUND_MINUTES = 90;

/**
 * The floor for a check whose poster runs on GitHub Actions' `schedule`:
 * 24 hours. Why a day, and the measurement it rests on, are at `boundMinutes`.
 */
export const GITHUB_SCHEDULE_FLOOR_MINUTES = 1440;

/**
 * Who posts. `registry` is a job in this repository. The other three are
 * checks the owner creates here, with the rest, and that this repository must
 * never hold a URL for: `test-repository` is BOT-88's separate repository,
 * whose secret is stored there; `probe-host` is ROLL-15's prober, which runs
 * on the owner's chosen machine with its own credentials in 0600 files
 * (RC-R1-7); `plugins-service` is minice-be's host. One receiver, four
 * parties, and no credential of one resolving a check of another.
 */
export const PARTIES = ["registry", "test-repository", "probe-host", "plugins-service"];

/**
 * The parties whose posters GitHub's scheduler feeds, and so the checks
 * `boundMinutes` gives `GITHUB_SCHEDULE_FLOOR_MINUTES`. Decided by party, not
 * per row, because the party IS where the poster runs:
 *
 *   * `registry` — a job in this repository's `.github/workflows/`. Every
 *     heartbeat here goes through `.github/actions/alert`, and
 *     `bot/tests/workflows.test.mjs` holds each armed registry check to a
 *     poster on a live `schedule:` ("a registry check is armed exactly when a
 *     workflow here posts to it on a live schedule");
 *   * `test-repository` — B-T1.6's `canary-tag.yml`, a weekly `schedule:` in
 *     BOT-88's test repository, which is a GitHub repository too;
 *
 * and not the other two: ROLL-15's prober runs on the probe host (RC-R1-7) and
 * the service's three posters on minice-be's hosts, each on a clock of its own
 * that GitHub does not hold back. `bot/tests/alert.test.mjs` pins this list,
 * and is red until a party added to `PARTIES` is put on one side or the other.
 */
export const GITHUB_SCHEDULED_PARTIES = ["registry", "test-repository"];

// ── which registry checks are created ARMED ──────────────────────────────────
//
// **Decided 2026-09-22 by the coordinator session (astra-plugins-ops,
// `dev/couplings.md` entry 25):** a registry check is created armed only if a
// poster for it runs on a live trigger in this repository today; otherwise it
// is created disarmed and arms at its first heartbeat.
//
// Why. Armed with no running poster, a check can only page falsely, and it
// starts doing so on the day the owner creates the receiver (R1) — the first
// thing a new alarm channel would say is an absence that is not an outage,
// which is how a person learns the channel is noise. A check created disarmed
// that arms at its first post loses nothing while its poster does not run.
// The residual risk is a poster that runs but fails before its first
// successful post and so never arms its check; that is why a check whose
// poster already runs stays armed.
//
// Until 2026-09-22 every registry row said `created_disarmed: false` and a test
// asserted it with the message "has a poster in this repository", which was
// false for five of the thirteen. The rule is COMPUTED now, not listed:
// `bot/tests/workflows.test.mjs` finds every job that calls
// `.github/actions/alert` with `check:` or `ack-check:`, asks whether its
// workflow has a live `schedule:` — the one trigger that counts as live here,
// for the reason that test gives — and fails by name in both directions. So a
// poster that goes live — R3's open commit un-commenting
// `plugins-moderation.yml`'s schedule is the first — is red until its row here
// is armed, in the same commit.
//
// **Extended 2026-09-23 by the coordinator session, under the owner's
// delegation of that day, to the checks another party posts to** (the same
// entry 25): those are created disarmed too, and arm at their first post. The
// two this changed are `probe` and `canary-tag`, which said
// `created_disarmed: false` while neither poster existed — the probe host was
// still the owner's to choose, and BOT-88's test repository had not been
// created — so each would have paged from R1 about a silence that is not an
// outage, exactly as the five registry rows did. The rule cannot be computed
// for them the way it is for registry rows: their posters run on another
// machine or in another repository, where nothing here can see a schedule. So
// it is asserted as the rule itself — `bot/tests/alert.test.mjs`, "a check
// another party posts to is created disarmed" — and the residual risk named
// above (a poster that runs and fails before its first successful post never
// arms its check) is accepted for these, because the alternative is a check
// armed on a promise.
//
// Arming after creation is recorded in `armed_at`, as it is for the service
// checks below. Nothing in this repository arms a check. The receiver is one
// healthchecks.io project (contract SERVE-104a, 2.11.0; Q-O2, decided for the
// owner 2026-09-23 and confirmed by him 2026-09-24), and a check created
// disarmed arms at its first post, because healthchecks.io alerts on no check
// that has never been pinged. This field is the record of that post
// (SERVE-104a: "The post that arms a check is recorded as its armed_at in
// CHECKS"). Arming is recorded or it did not happen.
//
// ── `workflow`: which file may hold a registry check's ping URL ─────────────
//
// **Added 2026-09-25 (sprint lane S19).** On a registry row only: the file in
// `.github/workflows/` whose alert job posts to the check, and so the one
// workflow whose alert job may map the check's ping URL, meaning its
// `secretName()` for each of its `signals`. Another party's row has none,
// because nothing here posts to it and no workflow here may hold its URL
// (attack M-5).
//
// Why a field, and not `source` or the job's own `check:`. `source` names the
// file in prose, and on `keepalive` not at all (2026-09-25), and a sentence is
// not a key a test should parse. The job's `check:` cannot be the answer either: an
// ownership read off the job moves with the job, so a poster re-pointed at
// another workflow's check, with that check's URL mapped beside it, would
// prove its own case. So this row and the workflow are two statements of
// who posts where. `bot/tests/workflows.test.mjs` holds them to agree both
// ways. Every post is to a row naming the posting file. Every registry row
// names a file that exists and posts to it. Each alert job maps the channel
// and the ping URLs of the rows it posts to and nothing else. The one job that
// maps more is RC-R1-0's reach step, which `bot/tests/alert.test.mjs` holds to
// exactly `credentials()`.
//
// ── `receiver_pending`: a check the owner has not created yet ───────────────
//
// An optional sentence on a registry row naming the owner's act that creates
// the check on the receiver (and stores its ping URL in environment `alerts`).
// While a row carries it, a missing ping secret is said where a person reads
// it — the heartbeat step's log and job summary (`bot/heartbeat.mjs`), a
// `warn` line in the reach assertion (`tools/reach-assertion.mjs`) — and is
// not red, because nothing can page for a check that does not exist, and
// once it exists a lost secret is silence the receiver pages on. Without the
// member a missing secret is red, as it is on every row.
//
// No row carries it today: `run-watchdog`, the last, lost it the day its
// check was created and pinged (2026-12-14). It stays as a mechanism for the
// next row that is added before its receiver check exists, with one
// obligation: delete the member in the first change to this file after the
// secret exists. `bot/tests/alert.test.mjs` proves the mechanism on a
// synthetic row and holds the committed table to carrying none.

export const CHECKS = [
  {
    name: "detectors",
    party: "registry",
    workflow: "detectors.yml",
    source: "B-T3.8 (BOT-43), .github/workflows/detectors.yml",
    interval_seconds: 3600,
    created_disarmed: false,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "moderation-run",
    party: "registry",
    workflow: "plugins-moderation.yml",
    // 600 s is a contract MUST since A6, recorded in the token file and in
    // ROLL-7's file; a cron edit waits for a contract MINOR (SCOPE-1). So this
    // interval is pinned rather than guessed. 3 × 600 s is 30 minutes, under
    // both floors: BOT-85's 90 minutes made it 90, and since 2026-09-23 its
    // poster being a GitHub schedule makes it a day (`boundMinutes`). The
    // service's own moderation bound (BOT-84) is a different number and is
    // not this one.
    //
    // Created disarmed: its poster is the `settled` job, and the workflow's
    // schedule was commented out until R3 opened, so it ran only on a
    // dispatch. Armed by its first post, from the `settled` job of dispatched
    // run 38525175920 ("success posted for receiver check moderation-run",
    // 2026-10-14T06:58:24Z); the plugins service's waker has dispatched the
    // workflow about every five minutes since 2026-10-15. Recorded here on
    // 2026-10-17 in the commit that restores the schedule (the plugins
    // friction plan's item 13(d)), which keeps the waker as the primary
    // trigger and makes the schedule the floor under it.
    source: "M-T3.4 (BOT-83), .github/workflows/plugins-moderation.yml",
    interval_seconds: 600,
    created_disarmed: true,
    armed_at: "2026-10-14T06:58:24Z",
    signals: ["success"],
  },
  {
    name: "signer",
    party: "registry",
    workflow: "sign.yml",
    // ROLL-62's row in RC-R1-0's own table reads "the signer, RC-R1-2", and
    // this is it. One check for the whole workflow and not one per job:
    // `publish` and `pages` sit behind one `alert` job, as `served-set`'s two
    // comparisons do below, and two checks would page twice for one silence.
    //
    // The interval is the signer's cron, `23 * * * *`, and it is the CADENCE
    // rather than the publication rate on purpose. D4 re-signs an unchanged
    // document only once `signed`'s copy is 20 hours old, so about one run in
    // twenty commits anything — but every completed run posts a heartbeat,
    // because what this check watches for is the signer not RUNNING. A signer
    // that stopped looks exactly like an hour in which nothing changed, and
    // the withdrawal list it is not refreshing expires in seven days, at
    // which point every armed client blocks installs.
    source: "RC-R1-2 (ROLL-62), .github/workflows/sign.yml",
    interval_seconds: 3600,
    created_disarmed: false,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "served-set",
    party: "registry",
    workflow: "served-set.yml",
    // SERVE-85 and SERVE-39 are two jobs of one workflow behind one `alert`
    // job (RC-R1-5: "Same `alert` job"), so they are one heartbeat and one
    // check. Two checks here would page twice for one silence and would need a
    // second poster that does not exist.
    source: "RC-R1-4, RC-R1-5 (SERVE-85, SERVE-39), .github/workflows/served-set.yml",
    interval_seconds: 900,
    created_disarmed: false,
    armed_at: null,
    signals: ["success"],
    // ROLL-45's runway (tools/served-set/runway.mjs): the trust document or an
    // index key inside 90 days of running out. The remedy is a root ceremony,
    // which only the owner runs, so these go to his quiet chat; the three
    // comparisons beside them stay in the shared one.
    owner_codes: ["ROLL_45_TRUST_EXPIRES_SOON", "ROLL_45_INDEX_KEY_EXPIRES_SOON"],
  },
  {
    name: "coverage-canary",
    party: "registry",
    workflow: "moderation-coverage.yml",
    source: "M-T1.5 (MOD-39), .github/workflows/moderation-coverage.yml",
    interval_seconds: 900,
    created_disarmed: false,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "probe",
    party: "probe-host",
    // ROLL-15's probe runs on the owner's chosen host at 96 runs a day
    // (RC-R1-7, §2.12's probe-host decision), which is one run every 15
    // minutes. The host is the mac-mini (decided 2026-09-24); the cadence is
    // the one ROLL-21 counts against. Its ping URL lives on that host in a 0600
    // file beside its own Telegram credential, never in `alerts`: the prober
    // pages through a bot of its own precisely so that a lost catalogue host
    // cannot take the alarm with it, and a registry job holding its ping URL
    // would put both back in one place.
    //
    // Disarmed (2026-09-23, the block above `CHECKS`), when the prober ran
    // nowhere. **Armed 2026-09-24T01:43:59Z, by its first post.** The prober
    // sends its first heartbeat whatever it holds, so that this check arms
    // (ops tools/probe-signed-set/lib/run.mjs). Its own record, the public
    // probe log, puts that post inside its first tick: `run_at`
    // 2026-09-24T01:43:55Z, then the first push, `pushed_at` 01:43:59Z with
    // `ticks: 1` (mihailinl/astra-signed-set-probe-log 511d7d0f). The
    // receiver took the post at 01:43:59Z (ops notes/state.md, recorded the
    // same day), which is the time written here.
    source: "RC-R1-7 (ROLL-15)",
    interval_seconds: 900,
    created_disarmed: true,
    armed_at: "2026-09-24T01:43:59Z",
    signals: ["success"],
  },
  {
    name: "keepalive",
    party: "registry",
    workflow: "keepalive.yml",
    // ROLL-62's monthly keepalive, which is what keeps every other schedule in
    // this repository from lapsing. 30 days.
    source: "RC-R1-9(b) (ROLL-62)",
    interval_seconds: 2592000,
    created_disarmed: false,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "alarm-drill",
    party: "registry",
    workflow: "alarm-drill.yml",
    // Not in RC-R1-0's own table, and it belongs there: §2.0 says "every
    // scheduled check posts a BOT-85 heartbeat from such a job", and the weekly
    // alarm is a scheduled check. Without it the one workflow whose whole
    // purpose is to prove the channel still works is the one workflow whose
    // silence nothing notices — GitHub disables a schedule on an idle
    // repository, and a drill that stopped running looks exactly like a week
    // with no alarm in it.
    source: "RC-R1-0 (BOT-86), .github/workflows/alarm-drill.yml",
    interval_seconds: 604800,
    created_disarmed: false,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "alarm-ack",
    party: "registry",
    workflow: "alarm-drill.yml",
    // BOT-86's escalation, and the one check here that is not a heartbeat.
    // It is measured PER ALARM: `alarm-drill.yml` sends `start` in the step
    // that posts the weekly alarm, the acknowledgement link in that message
    // sends `success`, and the receiver alerts KNICE 48 hours after a start
    // with no success. A single "ping within 7 days + 48 hours" check measured
    // from the last success would escalate up to about 95 hours after the
    // alarm that was missed, when the previous week's was acknowledged late.
    //
    // It therefore has no silence bound: silence between alarms is normal, and
    // `alarm-drill`'s own heartbeat above is what notices a drill that stopped.
    source: "RC-R1-0 (BOT-86), .github/workflows/alarm-drill.yml",
    interval_seconds: null,
    escalation_hours: 48,
    created_disarmed: false,
    armed_at: null,
    signals: ["start", "success"],
  },
  {
    name: "canary-tag",
    party: "test-repository",
    // B-T1.6 names this check by name and puts its poster in the test
    // repository, so its secret is stored there, under the same name, and
    // never in `alerts`. It is here because the owner creates the check.
    //
    // Disarmed (2026-09-23, the block above `CHECKS`): the test repository
    // and its canary-tag.yml do not exist yet, so nothing posts here.
    source: "B-T1.6 (BOT-88), the test repository's canary-tag.yml",
    interval_seconds: 604800,
    created_disarmed: true,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "release-canary",
    party: "registry",
    workflow: "release-canary.yml",
    // Disarmed. `release-canary.yml` exists and its weekly cron is commented
    // out, so only a dispatch posts here. As `deadline-watch` did: a dispatch
    // on main posts the first heartbeat, which arms the receiver's check, and
    // the commit that uncomments the cron records that post's `armed_at` here
    // (`bot/tests/workflows.test.mjs` is red on a live cron until it does).
    //
    // **Not created on the receiver at all (`created: false`).** The
    // healthchecks.io account is at its 20/20 plan limit and the plugins
    // service needs a slot; this check is a dead one, since nothing posts to it
    // while the cron is commented. So the receiver does not hold it, no URL
    // secret exists for it, and a dispatch's heartbeat is a logged no-op
    // (`bot/heartbeat.mjs`). THE COMMIT THAT UNCOMMENTS THE CRON MUST FLIP
    // `created` to true (or delete the line) in the same change, create the
    // check, and set its secret: `bot/tests/workflows.test.mjs` is red on a live
    // cron beside `created: false`.
    source: "B-T1.6 (BOT-88), .github/workflows/release-canary.yml",
    interval_seconds: 604800,
    created: false,
    created_disarmed: true,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "conformance",
    party: "registry",
    workflow: "service-conformance.yml",
    // BOT-90. B-T3.11 fixed the schedule: hourly, `29 * * * *` in
    // `service-conformance.yml`, whose `alert` job posts here. That schedule
    // lands COMMENTED OUT, because the plugins service does not answer yet
    // and an hourly probe of nothing pages every hour; a dispatch posts here
    // and nothing else does. So this row stays disarmed, and the commit that
    // uncomments the cron arms it in the same commit (the workflow's header;
    // `bot/tests/workflows.test.mjs` is red on it until then).
    source: "B-T3.11 (BOT-90), .github/workflows/service-conformance.yml",
    interval_seconds: 3600,
    created_disarmed: true,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "poll-and-sweep",
    party: "registry",
    workflow: "plugins-ingest.yml",
    // BOT-87. B-T5.0 fixed the interval: `plugins-ingest.yml`'s `poll-alert`
    // posts on every run in which `load` ran, which is BOT-51's 600 s once
    // that workflow's schedule is live; the poll inside it runs every third
    // run (BOT-41's 1800 s) and the sweep daily. The bound is a day either
    // way, because the poster is GitHub-scheduled.
    //
    // Disarmed, because nothing posts on a schedule yet: the workflow's
    // schedule is commented until R3 opens. `load` ran for the first time
    // on 2026-09-24, once environment `bot-state` existed (#319), and
    // dispatched run 35992534051 on main posted this check's first success at
    // 2026-09-24T11:22:44Z. That post is not an arming. The workflows test's
    // arming rule is red on an `armed_at` while the schedule is commented,
    // and it is right to be: nothing would post again, so an armed check
    // could only page. The same run ended red, at `claim`, because the
    // service answered 404 (W_SERVICE_UNREACHABLE). A live schedule today
    // would therefore be a red run every ten minutes. The commit that
    // uncomments the schedule records `armed_at` here, in the same change.
    // R3's open commit (2026-10-13) did: the receiver armed on that first
    // dispatched post, 2026-09-24T11:22:44Z, which is the time recorded, and
    // the schedule now posts every 600 s, so the check pages if it stops.
    source: "B-T5.0, B-T5.1 (BOT-87), .github/workflows/plugins-ingest.yml, the `poll-alert` job",
    interval_seconds: 600,
    created_disarmed: true,
    armed_at: "2026-09-24T11:22:44Z",
    signals: ["success"],
    // The service answered `claim` in shadow three runs in a row (bot/lib/
    // poll-run.mjs `SHADOW_RUNS_ALARM`): TRUST-31 is holding every bot call
    // until the owner acknowledges the tree on the site. Only he can end it.
    owner_codes: ["BOT_92_SHADOW_RUNS"],
  },
  {
    name: "deadline-watch",
    party: "registry",
    workflow: "deadline-watch.yml",
    // Created disarmed, and armed by its first heartbeat: dispatched run
    // 35963496422 on main posted it at 2026-09-24T06:15:47Z, and the commit
    // that uncommented `.github/workflows/deadline-watch.yml`'s daily cron
    // recorded that time here, in the same change (the workflow's header).
    source: "M-T5.4 (ROLL-63), .github/workflows/deadline-watch.yml",
    interval_seconds: 86400,
    created_disarmed: true,
    armed_at: "2026-09-24T06:15:47Z",
    signals: ["success"],
  },
  {
    name: "baseline-names",
    party: "registry",
    workflow: "baseline.yml",
    // **Not in RC-R1-0's table, and it is owed one.** `baseline.yml` has a
    // daily `names` job: for every baseline `repository_id` it asks GitHub
    // what that repository is called today and compares the answer with
    // `source.repo`. It is MIG-20's last sentence — "the bot MUST alarm when a
    // baseline repository's current name differs, never re-baselining from a
    // name" — and it is the registry's only defence against threat row 18, the
    // name recycler: clients key on names, so a freed `owner/name` that
    // somebody else registers is an update channel into every installation of
    // that plugin.
    //
    // §2.0 says every scheduled check posts a BOT-85 heartbeat from such a
    // job, and this is a scheduled check. The alternative the alert action
    // offers — `no-heartbeat-because:` — needs a true sentence, and the two
    // true ones it is for do not apply: nobody else watches this job (the
    // service's BOT-47 watches BOT-51's ingest schedule and nothing else), and
    // it is not unscheduled. Writing one anyway would be writing down a reason
    // that is not the reason.
    //
    // What silence here would hide is specific and quiet. The job going RED is
    // visible: it fails the run. The job not RUNNING is not — GitHub disables
    // schedules on a repository with no activity, a concurrency group can
    // swallow a run, and a daily job that stopped looks exactly like a day
    // with no rename in it. That is the same argument `alarm-drill` above is
    // here for, and it is the argument BOT-85 is.
    //
    // **Created ARMED, by the rule above `CHECKS`.** This row used to say it
    // was armed against the merits, pending ONE decision about every registry
    // check whose poster lands after R1, because `baseline.yml` was expected
    // at R3. That decision was taken on 2026-09-22 (the block above `CHECKS`),
    // and by then `baseline.yml` had been on `main` since `b248a34`
    // (2026-09-19) with a live daily cron, so its `names` job is a poster that
    // runs today and this check is armed on the merits.
    source: "B-T3.7b (MIG-20's rename watch), .github/workflows/baseline.yml, the `names` job",
    interval_seconds: 86400,
    created_disarmed: false,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "run-watchdog",
    party: "registry",
    workflow: "run-watchdog.yml",
    // Fix No. 1 (#503) added the watchdog — is any run unfinished and older
    // than 30 minutes, has a frequent workflow gone without a success — with
    // `no-heartbeat-because`, since this file is inside TRUST-31's set. Fix
    // No. 2 registers it. The watchdog is the one check whose own silence
    // nothing else would notice: a stale run in ingest pages through it, and a
    // watchdog that stopped looks exactly like an estate with nothing stale.
    //
    // 600 s is its cron, `*/10 * * * *`; its `workflow_run` wakers make it run
    // more often, never less. GitHub feeds the schedule, so the bound is the
    // day floor (`boundMinutes`). Created ARMED: the poster runs on a live
    // schedule today (the rule above `CHECKS`).
    source: "registry fix No. 2, .github/workflows/run-watchdog.yml, the `alert` job",
    interval_seconds: 600,
    created_disarmed: false,
    armed_at: null,
    signals: ["success"],
    // The alarms only the owner can act on (bot/alert.mjs `ownerCodes`): a run
    // GitHub will not end, a bot workflow that stopped succeeding, a Signer
    // the TRUST-31 gate will not release (acknowledge the root, or cancel it).
    owner_codes: ["A_RUN_STALE", "A_WORKFLOW_SILENT", "A_SIGNER_GATE_HELD"],
  },
  // ── the four the plugins service posts to ──────────────────────────────────
  //
  // Created here, with the rest, because the receiver is this plan's to create
  // (ext.4) — and created DISARMED, because none of their posters is wired
  // yet. The relay's delivery heartbeat is minice-be's production change for
  // its edge decision D-16, and §1.3 row 8.1 asks for it before R1's gate
  // walk; the evaluator's is its S9/S10. A check armed from its first minute
  // would page every ninety minutes for a heartbeat nobody sends, through the
  // whole of R1 — the step whose exit arms every shipped client's 7-day block
  // — and the repair reached for on the third night is the one repair that
  // must never be reached for: switching the estate's only path to a person
  // off. Creating them disarmed is what stops anyone needing it (attack B-1;
  // TRUST-45: "an always-firing alarm is ignored").
  //
  // Each arms at its first post, because the receiver alerts on no check that
  // has never been pinged (SERVE-104a). `armed_at` records that post, in this
  // file, and RC-R1-12's exit note says whether each was armed when R1 exited
  // or still waiting.
  //
  // **The names are minice-be's to supply** (§1.3 row 8.1), and until
  // 2026-09-23 they were two rows with `name: null` and a `name_pending` note,
  // because a check created under a guessed name is a check the service never
  // posts to and the receiver pages about for ever. **The plugins-service
  // session, minice-e4, sent them on 2026-09-23** — its statement, relayed by
  // the coordinator session — with the intervals below, and these three rows
  // are that statement and nothing added to it.
  //
  // **Three, not two.** The relay's heartbeat is posted by `astra-alarm.py
  // watch`, and that runs on two hosts — the Almaty box and the mac-mini, each
  // from `astra-alarm-watch.timer`, a pass about every two minutes. One check
  // fed by both would stay quiet while either one posted, so a live relay
  // would mask a dead one; and the one it would mask is the point of the
  // check, since the Almaty box going away is what this alarm is for. So each
  // host has its own check. The Almaty one is the relay that will carry the
  // plugins alarms (D-16).
  //
  // Bounds, by `boundMinutes`: 3 × 15 minutes and 3 × 2 minutes are both under
  // BOT-85's 90, and no GitHub schedule feeds this party, so each is 90
  // minutes.
  {
    name: "minice-plugins-evaluator",
    party: "plugins-service",
    source: "SERVE-104's evaluator on minice-be's host, for its paged conditions, posting on each pass, at least every 15 minutes (minice-be S9/S10)",
    interval_seconds: 900,
    created_disarmed: true,
    armed_at: null,
    signals: ["success"],
  },
  // **The evaluator's second check (contract 2.12.0).** minice-e4 built the
  // evaluator for two checks, paged and operator, and it refuses one URL for
  // both: healthchecks.io alerts only on a change of state, so one check held
  // down by a standing operator condition would swallow a later paged one.
  // Its posters also send `/fail` on a degraded pass, appended to the check's
  // own whole URL. That is not a second secret, so it is not a `signals` entry.
  {
    name: "minice-plugins-evaluator-operator",
    party: "plugins-service",
    source: "SERVE-104's evaluator on minice-be's host, for its operator conditions, posting on each pass, at least every 15 minutes (contract 2.12.0)",
    interval_seconds: 900,
    created_disarmed: true,
    armed_at: null,
    signals: ["success"],
  },
  {
    name: "minice-alarm-relay-almaty",
    party: "plugins-service",
    source: "the relay's delivery heartbeat (SERVE-104): `astra-alarm.py watch` on the Almaty box, " +
      "`astra-alarm-watch.timer`, each pass; the relay that will carry the plugins alarms (minice-be D-16)",
    interval_seconds: 120,
    created_disarmed: true,
    // **Armed 2026-09-23T14:17:48Z, by its first post**: the receiver's own
    // record, read that day, with the next pings at 14:19:56 and 14:21:56 (ops
    // dev/couplings.md entry 139). The relay's first pass after install, at
    // 14:17:19Z, posted nothing: per minice-e4's journal the timer fired
    // before `daemon-reload`, under the old unit. Since contract 2.12.0 this
    // heartbeat says the relay runs, not that it carries the plugins alarms:
    // it does only once the single-relay path is built (SERVE-104a).
    armed_at: "2026-09-23T14:17:48Z",
    signals: ["success"],
  },
  {
    name: "minice-alarm-relay-macmini",
    party: "plugins-service",
    source: "the relay's delivery heartbeat (SERVE-104): `astra-alarm.py watch` on the mac-mini, " +
      "`astra-alarm-watch.timer`, each pass (minice-be D-16)",
    interval_seconds: 120,
    created_disarmed: true,
    armed_at: null,
    signals: ["success"],
  },
];

/** How many of these the plugins service posts to. The reach assertion's floor. */
export const SERVICE_CHECK_COUNT = CHECKS.filter((c) => c.party === "plugins-service").length;

/**
 * The silence bound: the longest of 3 × the interval, 90 minutes (BOT-85), and
 * — when the poster runs on GitHub Actions' `schedule` (a party in
 * `GITHUB_SCHEDULED_PARTIES`) — 24 hours. Recalibrated at R3 to at least twice
 * the p99 gap between completed runs over 7 days (OPEN-OPS-13).
 *
 * **Why the 24-hour floor (decided 2026-09-23 by the coordinator session,
 * under the owner's delegation of that day; ops `dev/couplings.md` entry
 * 87).** BOT-85's rule alone trusts the cron, and GitHub does not keep it.
 * Measured that day from the Actions API, on `main`, to 10:24Z:
 *
 *   * since the four posters' workflows landed (2026-09-20), the longest gap
 *     between completed runs — which is when the alert job posts — was 312
 *     minutes for Detectors (bound 180), 230 for Signer (180), 425 for Served
 *     set (90) and 313 for Moderation coverage (90). Counting only the runs
 *     GitHub's scheduler started, which are the only posters on a day nobody
 *     pushes: 442, 376, 425 and 421. Armed with those bounds, the new alarm
 *     channel would have paged about forty times in three days about
 *     GitHub's scheduler — the failure the rule above `CHECKS` exists to
 *     prevent, a channel that is noise on its first day;
 *   * over the longest window the API gives in this repository, 43 days of the
 *     two oldest hourly schedules (Registry index and Ingest, since
 *     2026-08-12), the longest scheduled gap was 800 minutes (13 h 20 min),
 *     from 2026-08-28 05:27Z. Nothing at all ran in the repository from 05:27Z
 *     to 15:30Z, and that day's two daily jobs started 12 hours late. That is
 *     GitHub holding back every schedule here for half a day, not a dropped
 *     slot, and the next such event may be longer.
 *
 * A floor of 12 hours was the first proposal; the 800-minute gap is over it,
 * so it would have paged falsely on 2026-08-28. A day is 1.8 × the worst gap
 * measured (640 minutes of margin) and is over twice the 43-day p99 (497
 * minutes). It is not over twice the worst single week's p99 (800 of 89 gaps,
 * the same event), so if R3 measures a week like that one, OPEN-OPS-13 raises
 * this. And past a day, silence is worth a page whatever its cause: the
 * estate has not run for a day.
 *
 * What the floor gives up is a fast page for a poster that STOPPED, and only
 * that: a job that runs and fails alerts through its own verdict on that run.
 * A dead-man check is for the silence, and GitHub's own silences are hours
 * long. BOT-85's 3 × rule still decides every longer interval (`keepalive`,
 * `alarm-drill`, `baseline-names` and the rest), and the checks whose posters
 * are not on GitHub keep BOT-85's rule as it was, 90 minutes each: `probe`
 * and `minice-plugins-evaluator`, every 15 minutes, and the relay's two
 * watches, `minice-alarm-relay-almaty` and `minice-alarm-relay-macmini`, every
 * 2 minutes.
 *
 * @returns {number|null} minutes, or null when the interval is not fixed yet
 */
export function boundMinutes(check) {
  if (check.interval_seconds === null || check.interval_seconds === undefined) return null;
  const threeIntervals = (check.interval_seconds / 60) * 3;
  const floor = GITHUB_SCHEDULED_PARTIES.includes(check.party) ? GITHUB_SCHEDULE_FLOOR_MINUTES : MIN_BOUND_MINUTES;
  return Math.max(MIN_BOUND_MINUTES, floor, threeIntervals);
}

/**
 * Does the receiver hold this check? Absent means yes. `created: false` is a
 * row kept in the table, with its workflow and interval, for a check that is
 * not on the receiver yet (it would take a plan slot while nothing posts to it).
 */
export function isCreated(check) {
  return check.created !== false;
}

/** @returns {object|undefined} the check with this name */
export function findCheck(name) {
  return CHECKS.find((c) => c.name === name);
}

/**
 * Which of a verdict's codes need the OWNER, and nobody else: the codes its
 * check's row lists in `owner_codes`. This is the one place that class is
 * decided (registry fix No. 2); `bot/alert.mjs` routes by it and names no
 * check. A check with no row, or a row with no `owner_codes`, has none.
 *
 * The class: an alarm whose remedy is an act only the owner can perform — a
 * run GitHub will not end (`run-watchdog`), the trust document or an index
 * key running out (`served-set`'s ROLL-45 runway: a root ceremony), and the
 * plugins service answering in shadow run after run (`poll-and-sweep`'s
 * BOT-92 streak: an acknowledgement on the site).
 *
 * @returns {Set<string>}
 */
export function ownerCodes(checkName, checks = CHECKS) {
  const row = checks.find((c) => c.name === checkName);
  return new Set(Array.isArray(row?.owner_codes) ? row.owner_codes : []);
}

/**
 * The secret in `alerts` that carries this check's WHOLE ping URL for this
 * signal. A name, never a URL, and never a base plus a name: `_START` is a
 * second secret rather than a path appended to the first. The receiver is
 * healthchecks.io (contract SERVE-104a, 2.11.0), whose start signal is the
 * check's URL with `/start` appended, and the tool that builds the receiver
 * stores that URL whole (ops tools/deadman-setup.mjs). SERVE-104a has every
 * poster post only to whole URLs it was issued and compose none, so this
 * repository appends nothing to a secret it holds.
 */
export function secretName(name, signal = "success") {
  const stem = `ASTRA_DEADMAN_URL_${name.toUpperCase().replaceAll("-", "_")}`;
  return signal === "success" ? stem : `${stem}_${signal.toUpperCase()}`;
}

/**
 * Every secret the owner's act has to place in environment `alerts`, in the
 * order a person would create them. The service's checks contribute none:
 * this repository posts to neither, so it holds no value that addresses them,
 * which is the half of attack M-5's rule that this side owns.
 *
 * **Required secrets only.** The channel's two are `bot/alert.mjs`'s
 * `REQUIRED_SECRETS`, spelled here again because this file imports nothing
 * (`bot/alert.mjs` imports IT, and astra-plugins-ops'
 * `tools/check-alerts-runbook.mjs` evaluates it alone, from a `data:` URL),
 * and held to that export by `bot/tests/alert.test.mjs`. The copy chat,
 * optional since the owner chose one alarm group on 2026-09-23, is
 * `optionalAlertsSecrets()` and never this list, because this list is what
 * the owner's runbook compares the live environment with (its step 8, a
 * `diff`): a name here that he rightly did not create would be a difference
 * on every correct environment, and a check that differs when nothing is
 * wrong is a check that teaches its reader to stop reading it.
 */
export function alertsEnvironmentSecrets() {
  const out = ["ASTRA_ALERT_TELEGRAM_TOKEN", "ASTRA_ALERT_CHAT_ID"];
  for (const check of CHECKS) {
    if (check.party !== "registry" || !isCreated(check)) continue;
    for (const signal of check.signals) out.push(secretName(check.name, signal));
  }
  return out;
}

/**
 * Secrets environment `alerts` MAY hold and every alert job reads when it
 * does — the copy chat, and since registry fix No. 2 the owner's quiet chat:
 * `bot/alert.mjs`'s `OPTIONAL_SECRETS`, held to that export by
 * `bot/tests/alert.test.mjs`. Absent is a correct environment; present is one
 * too. A name here is never in `alertsEnvironmentSecrets()`.
 */
export function optionalAlertsSecrets() {
  return ["ASTRA_ALERT_COPY_CHAT_ID", "ASTRA_ALERT_OWNER_CHAT_ID"];
}

/**
 * The secret environment `alerts` MAY hold for R4's once-per-state memory
 * (review of #480): the HMAC key the alert state is signed with. Mapped ONLY
 * into the alert jobs that take a state (bot/tests/workflows.test.mjs), never
 * into an event's alert job and never into the secret-less jobs that carry
 * the signed state. Absent is a correct environment that pages on every red.
 */
export function stateAlertsSecrets() {
  return ["ASTRA_ALERT_STATE_HMAC_KEY"];
}

/** Problems with the table itself, as a list of sentences. Empty means sound. */
export function tableProblems(checks = CHECKS) {
  const problems = [];
  const seen = new Set();
  for (const check of checks) {
    const where = check.name ?? check.name_pending ?? "(an entry with neither a name nor a pending note)";
    if (check.name === null) {
      if (!check.name_pending) problems.push(`${where}: no name and no note saying whose it is`);
      if (check.party === "registry") problems.push(`${where}: a registry check with no name cannot be posted to`);
    } else {
      if (!CHECK_NAME_RE.test(check.name)) problems.push(`${check.name}: not a check name (${CHECK_NAME_PATTERN})`);
      if (seen.has(check.name)) problems.push(`${check.name}: listed twice, so one of the two is never created`);
      seen.add(check.name);
    }
    if (!PARTIES.includes(check.party)) problems.push(`${where}: party ${JSON.stringify(check.party)} is not one of ${PARTIES.join(", ")}`);
    if (!Array.isArray(check.signals) || check.signals.length === 0) {
      problems.push(`${where}: no signals, so nothing would ever post to it`);
    }
    for (const signal of check.signals ?? []) {
      if (signal !== "success" && signal !== "start") problems.push(`${where}: signal ${JSON.stringify(signal)} is not one this estate sends`);
    }
    if (!check.source) problems.push(`${where}: no source, so nobody can tell whether a poster exists`);
    // The arming record. A check created disarmed that shows `armed: true`
    // with no date is the state RC-R1-12's exit note cannot report, and
    // "switch it off" is the repair the night it fires. Arming is recorded or
    // it did not happen.
    if (check.armed_at !== null && !isArmedAt(check.armed_at)) {
      problems.push(`${where}: armed_at is not an RFC 3339 UTC time in whole seconds`);
    }
    if (check.armed_at !== null && !check.created_disarmed) {
      problems.push(`${where}: armed_at is recorded for a check that was never disarmed`);
    }
    if (check.receiver_pending !== undefined) {
      if (typeof check.receiver_pending !== "string" || check.receiver_pending.trim() === "") {
        problems.push(`${where}: receiver_pending is not a sentence naming the owner's act`);
      }
      if (check.party !== "registry") problems.push(`${where}: receiver_pending on a check this repository does not post to`);
    }
    if (check.owner_codes !== undefined) {
      if (!Array.isArray(check.owner_codes) || check.owner_codes.length === 0 ||
        !check.owner_codes.every((c) => typeof c === "string" && OWNER_CODE_RE.test(c))) {
        problems.push(`${where}: owner_codes is not a non-empty list of alarm codes (${OWNER_CODE_PATTERN})`);
      } else if (new Set(check.owner_codes).size !== check.owner_codes.length) {
        problems.push(`${where}: owner_codes lists a code twice`);
      }
      if (check.party !== "registry") problems.push(`${where}: owner_codes on a check whose alarms this repository does not send`);
    }
    if (check.created !== undefined && typeof check.created !== "boolean") {
      problems.push(`${where}: created is true or false when it is there at all`);
    }
    if (check.created === false && (check.created_disarmed !== true || check.armed_at !== null)) {
      problems.push(
        `${where}: a check that is not created on the receiver must be created_disarmed: true with armed_at: null — ` +
        `nothing can have armed a check the receiver does not hold`,
      );
    }
  }
  return problems;
}
