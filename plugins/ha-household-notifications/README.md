# Home Assistant Household Notifications for Astra

Version 0.3.5. Windows x64; Astra >= 0.2.8; Python 3.11–3.15; pinned SDK 0.6.6 and websockets 16.0. MIT source. No personal Home Assistant configuration or credentials are included. The private producer is a separate, local installation task.

This plugin runs a separate process, with normal user privileges (not sandboxed by Astra). Install the release from the official signed catalogue once its digest and provenance have been verified.

## What it does

Receives validated facts from a single, user-configured template sensor over a loopback Home Assistant WebSocket. Normal household events are washer completion/fault and vacuum return. Version 0.3.2 also accepts six maintenance condition signals for brush, filter, drum cleaning, detergent and softener. The maintenance path checks a dedicated local activation helper immediately before sending; it does not read tasks, talk to Remindo, infer damage, reset consumables, change appliance settings, or call HA services.

Select one output route: native Astra voice or a user-bound notification command, never both. The phrases are Russian, fixed by event type: only bounded numeric facts may augment ordinary appliance alerts. A maintenance signal means its sensor reading merits attention, not that an appliance is damaged or a reminder was created. Choose local TTS and local-only commands for privacy; Astra's selected providers may otherwise process the audio/text remotely, even though this plugin communicates only with loopback Home Assistant.

## Configuration

- `enabled`: defaults to false. Enable manually after testing the producer and ordinary-account access.
- `port`: defaults to 8123; only 127.0.0.1 is used. Configure any secure host-side loopback route separately. Never expose unauthenticated ports.
- `entity_id`: one dedicated sensor entity ID, empty until configured.
- `token`: owner-supplied HA access token via local password field. Ordinary HA account, not administrator. Do not copy it into configuration examples, logs, public issues, or source.
- `allow_test`: true by default, test-only; false accepts production events only.
- `route`: command (default; requires an active user trigger) or voice.
- `enable_dp28`: defaults to false (including upgrades from 0.3.4). The optional verified local robot fault channel is effective only when `enabled=true`, `allow_test=false`, and `route=voice`. Test-only, command and disabled modes do not subscribe to real robot incidents. Existing event settings and permissions are unchanged.

All output observes host-local 08:00–22:00 quiet hours, including test events. Quiet events are not replayed. The existing HA native notifications remain authoritative fallback.

### Generic maintenance gate (opt in)

For maintenance only, the plugin reads one exact endpoint, `GET /api/states/input_boolean.astra_maintenance_voice_enabled`, from the same authorized local port, no redirects, proxy, extra credential, broad query, retries, or writes. A user-created generic HA helper with that entity ID should start OFF; explicitly enable only after checking the private producer and local route. The producer and helper should also gate publication. Existing appliance alerts do not consult this helper.

The plugin accepts a correctly framed bounded HTTP 200 JSON response with this exact entity ID and state on or off. An invalid, missing, unreachable or off helper suppresses new or pending maintenance dispatch. The gate is not an atomic guarantee against a change immediately after its check, and cannot recall an already accepted speech or command. Gate/read availability, actual HA response framing and the authorized user's access must be verified before enabling maintenance on each installation.

## Sensor contract

A trigger-based template sensor changes state (unique event ID) and its complete snapshot atomically. The snapshot is an object with `kind`, `event_id` exactly matching sensor state, `occurred_at` as a fresh timezone-aware ISO timestamp and `details`. Timestamp age is at most 90 seconds, with at most 2 seconds future tolerance.

| Kind | Details |
| --- | --- |
| test | empty |
| washer_finish | empty |
| washer_fault | optional progress_percent (0–100) |
| vacuum_return | optional battery (0–100), cleaning_time (0–10080 minutes) |
| maintenance_side_brush | empty |
| maintenance_rolling_brush | empty |
| maintenance_filter | empty |
| maintenance_drum | empty |
| maintenance_detergent | empty |
| maintenance_softener | empty |

IDs are unique ASCII 16–80 characters using letters, digits, underscore and hyphen. Test IDs begin test-. Maintenance IDs are exactly alert-maint- followed by 64 lowercase hex characters; ordinary production IDs must not use either special namespace. No arbitrary text, personal names, household IDs, commands or credentials.

The generic test-only YAML example does not modify existing notifications. Production requires a locally defined and independently checked producer with provenance checks, fresh corroborated sensor readings and stable threshold crossings; do not republish private configuration. The configured sensor is a trusted producer; restrict who may modify it. Initial/recovery state is baseline only. Only a changed state with a complete new snapshot can dispatch; after invalidation the first valid recovery is silent. Disconnections can lose events; no replay is attempted.

## Delivery and rate controls

Separate bounded pending queues keep real faults first, ordinary events next and maintenance last; work already accepted by the SDK is not preempted by a new event. A later/fresher pending same-kind maintenance condition replaces an older one. Both wall-clock freshness and monotonic expiry are checked. The local activation helper is rechecked before maintenance dispatch, and a newly queued appliance alert gets priority. Ordinary events wait in the original bounded queue for the shared minimum 15-second interval (the durable whole-second clock adds a conservative margin); the worker rechecks freshness, quiet hours, connection and permissions. Maintenance retains its separate 23-hour budget per kind, not a guaranteed repeat. Fresh sensor re-evaluation belongs to HA, not to a replay queue.

The local SQLite journal commits a claim before dispatch; stores only event ID SHA256, receipt time, kind and disposition (including suppression/queued/attempt reservation); bounded 4096 legacy claims plus 256 separate-quota incident claims/24 hours. It fails closed when durable storage is unavailable. A nonblocking per-user OS lock prevents two updated instances from clearing each other's queue. Stop any previous version before updating. A backward clock jump or overload may expire pending events; inspect terminal statuses rather than replaying them. Never retry an uncertain attempt, and do not delete the journal to force a resend. An attempted or accepted RPC is not proof of audibility or command execution. Pending work is discarded across disconnect/restart. Keep native HA notification/fallback rules independently enabled.

## Test and installation scope

The offline regression suite uses synthetic HA frames, local test listeners, temporary journals and a mocked SDK host. It must not be confused with actual Astra speech, permissions, real appliance state, or device action.

Use a locked isolated Python environment:
`python -B -m unittest discover -s tests -p "test_*.py"`.
The official Astra CLI supports local strict checks, reproducible build and conformance against a mock daemon. Neither the offline bundle nor successful mock-host conformance is a signed registry release or proof of TTS output.

For a real smoke test after official signed installation, use a separate generic test sensor with test-only mode and one authorized daytime voice event; do not replace or disrupt existing household notification rules. To verify maintenance, use safe synthetic-condition fixture isolated from genuine hardware, check actual ordinary-user helper framing first, gate OFF on initial installation and enable only with owner consent. Never emit private task titles, replay events or silently change consent, signature protections or production routes.

## Источники и ограничения

Производственный канал установки — официальный подписанный каталог Astra. Локальный пакет для проверки не равен подписанному релизу. Публикация через репозиторий с привязкой владельца, GitHub Actions с проверяемой аттестацией и официальный портал каталога; перед установкой проверяются точные хеши релиза и подписанный индекс. Не отключайте защиту ради теста. Исходники не содержат приватный producer.

- https://github.com/mihailinl/AstraPlugins
- https://github.com/mihailinl/astra-registry
- https://www.home-assistant.io/integrations/template/
- https://github.com/home-assistant/core/tree/2026.12.3/homeassistant/components/websocket_api

## Optional robot incident voice (0.3.5, default OFF)

The existing trusted v1 sensor remains the only source for washer completion/fault, vacuum return, and maintenance. One static DP28 bridge is supported for a separately installed and independently verified Home Assistant provider. No source-host, arbitrary action, free-text or dynamic factory configuration exists. The new route uses the existing authenticated loopback WebSocket and the existing ordinary non-admin account, not a second connection or additional grants. The provider must independently enforce identity/profile/source authority, complete fresh packet and durable journal evidence, and read permission for the relevant original entities and diagnostic state. If the provider is unavailable, denies access, or revokes permission, the optional channel stays silent; v1 continues. Do not change permission scope to make this work.

Use a current, independently verified passive observer and its matching authenticated incident bridge; enable the new checkbox only after an authorized natural telemetry test confirms the passive source. Default off is mandatory at installation, update and test. In the verified production voice mode, one subscription to `household_incident_bridge/subscribe_v2` shares the current authenticated socket with the original sensor. A fresh complete snapshot baseline is silent, including reconnects. A stable, verified new episode needs a fresh correlated preflight on that same session immediately before reserving dispatch. Missing, stale, malformed, unknown-schema, too-many-active, revoked or ambiguous episodes never justify fault voice. Nothing retries uncertain delivery. Bits are reported bitmap positions only: the spoken mask is not a manufacturer fault number or a verified mechanical diagnosis. Do not deliberately create a hardware fault.

All voices share the existing single owner, priority queue and 15-second minimum appliance interval. Quiet hours 22:00–08:00 remain unchanged and suppression is never replayed. Incident claims use a separate 256-row quota inside the same durable journal, not separate physical storage; v1 keeps its own 4096-row quota. An incident can be missed after disconnect, overload, expiry or restart. Already accepted RPCs cannot be recalled after a permission change. A positive preflight is not proof of actual robot behavior or audibility. Source history remains separate and bounded. No HA command or appliance action is added.

Disabling the checkbox or switching to command/test/disabled mode stops and drains the connection-local incident lane before the next connection. An uncertain attempt remains reserved. Before downgrading to 0.3.4, disable incident admission, retain the dual-quota client with v1 until normal stable-clock 24h pruning leaves the old global-count reader safe headroom; quiesce writers and verify actual total <4096 with no queued attempts. Do not assume elapsed time alone deletes rows. If unsafe, hold downgrade; never delete journal/claims or edit timestamps to force rollback. Keep the separately verified previous signed package/config and preserve the private journal.

Installation is only from the officially signed registry after review and exact bundle verification; never sideload this unsigned source candidate or disable signature protection. The public source contains no local HA binding, account/token, device identity, raw packet, journal or private test data. The separate HA bridge and passive observer are deliberately not packaged in this Astra client.
