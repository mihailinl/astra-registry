# Mita AI MC Companion — Astra dialogue bridge

**An unofficial optional Astra integration for Mita Companion on Minecraft Java 1.20.1 (Forge).**

- Talk to Mita in Minecraft through the model configured in Astra.
- The Forge mod and its offline gameplay intelligence are installed separately; this plugin contains no game bot or model.
- Only dialogue intentionally routed through the owner-enabled integration is forwarded. Gameplay commands remain local.
- The bridge exchanges bounded local files and uses the official Astra SDK to receive text replies. The `relay_status` tool reports connection readiness.

## Installation

1. Install Mita Companion for Minecraft Forge 1.20.1 separately.
2. Install and enable this Astra plugin.
3. Enable Astra synchronization in Mita’s in-game settings.

The mod can play locally without this optional plugin. This project is not affiliated with the developers of MiSide or Minecraft.

## Developer Mode

Requires Node.js 20+. In Astra's Developer Mode, import this directory (the one containing plugin.toml). The compiled dist/index.js is included; src/index.ts is the equivalent bundled entry for Astra's developer builder. Source is relay.mjs, app.mjs and entry.mjs. To rebuild with Bun: bun install --frozen-lockfile, bun run build.mjs. Run bun run test for local mocked SDK checks. Enable the plugin normally; Astra's ordinary permission system applies.

## Local bridge

Default: %USERPROFILE%/.astra/mita-forge-relay on Windows; override with an absolute local path in MITA_MESSAGE_BRIDGE. Parent directory must already exist. Only the local trusted Forge mod and this plugin should have write access. Put the bridge in your own private profile, not a shared or network directory. POSIX ownership and non-writable directory checks are explicit; Windows file ownership permissions are the inherited Windows user-profile ACL, not cryptographic authentication. Request/response files are not encrypted.

* relay-status.json: {schema:1,ready:true,updatedAt:milliseconds}; stale heartbeat indicates no current service. ready=false on clean shutdown. No claim that host permission or reply is guaranteed.
* requests/.json: JSON object with exactly schema:1,id,createdAt (milliseconds Unix),text. Write to a temporary file then rename atomically. UUID must match the filename. Prompt max 4096 characters / 16000 UTF-8 bytes; TTL 2 minutes, future skew at most 5 seconds.
* responses/.json: {schema:1,id,ok:true,text,completedAt} or {schema:1,id,ok:false,reason,completedAt}. Responses are atomically published and never overwritten. Errors are fixed codes, no host details.
* claims/ holds permanent per-ID claims created before attempting any host call. Never remove these for reuse. Forge should delete processed requests after it has consumed the response; use new UUID per new request. Only one request/SDK transport is processed at a time. If timeout or host uncertainty occurs, the ID is never resent (OUTCOME_UNKNOWN); a stuck transport blocks further sends until it settles. A relay.lock.json prevents simultaneous instances and survives an unclean shutdown; if stale, first verify all relay processes have stopped, then remove only this lock. Leave claims intact. The plugin does not automatically clear files from another process or the user.

Do not put personal/private information into game dialogue unless you intend to send it to Astra. This relay trusts the same-user local writer and has no separate user authentication; the Forge mod must enforce owner access before publishing prompts. The bridge does not accept or return game commands. Live Astra daemon availability/consent is verified only when the user runs the plugin.
