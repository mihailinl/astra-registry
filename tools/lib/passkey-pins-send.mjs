#!/usr/bin/env node
// The fingerprint channel's own sender (contract 6.48.0; a trust-root file).
//
//     node tools/lib/passkey-pins-send.mjs --verdict verdict.json
//
// `.github/workflows/passkey-pins.yml` tells the owner, on the registry's
// Telegram, the fingerprint of each passkey a pull request adds to TRUST-48's
// pin, so that he compares it with his own device before he acknowledges the
// tree. The pin is root, and the message he is shown is the other half of the
// same decision. Until 6.48.0 the message travelled the shared alert path
// (`.github/actions/alert/` and `bot/alert.mjs`), which most workflows use
// and which is not root, so a change there could change what the message
// said, or whether it arrived, with an automatic acknowledgement. This file
// sends it instead, and imports only the verdict grammar
// (`bot/lib/alert-verdict.mjs`, root since 6.43.0).
//
// What it does is what the shared path does for this check, and no more: a
// green verdict is checked and not sent; a red one is rendered as plain text
// (`renderVerdict`, no markup) and sent to the alarm chat and, when it is set
// and distinct, its copy chat. No state, no repeat, no heartbeat: the
// workflow runs only when a pull request changes the pin, and every red run
// pages. A failure names what failed and never the token.

import fs from "node:fs";
import { pathToFileURL } from "node:url";

import { renderVerdict, verdictProblems } from "../../bot/lib/alert-verdict.mjs";

export const TELEGRAM_API = "https://api.telegram.org";
const SEND_TIMEOUT_MS = 20_000;
/** The check this sender carries, and no other. */
export const PINS_CHECK = "passkey-pins";

const present = (v) => typeof v === "string" && v.trim() !== "";

/** The chats a red verdict goes to: the alarm chat, and its copy when set and distinct. */
export function chatsOf(env = process.env) {
  const chats = [env.ASTRA_ALERT_CHAT_ID];
  const copy = env.ASTRA_ALERT_COPY_CHAT_ID;
  if (present(copy) && copy.trim() !== String(env.ASTRA_ALERT_CHAT_ID).trim()) chats.push(copy);
  return chats;
}

/** One `sendMessage`; a throw carries no URL, because the URL carries the token. */
async function sendMessage({ token, chatId, text, apiBase, fetchImpl }) {
  let res;
  try {
    res = await fetchImpl(`${apiBase}/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "astra-registry-passkey-pins" },
      body: JSON.stringify({ chat_id: chatId, text, disable_web_page_preview: true }),
      signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
    });
  } catch (e) {
    throw new Error(`the Bot API could not be reached: ${String(e?.message ?? e).split("\n")[0]}`);
  }
  if (!res.ok) throw new Error(`the Bot API answered HTTP ${res.status}`);
  let body;
  try { body = await res.json(); } catch { throw new Error("the Bot API answered 2xx with something that is not JSON"); }
  if (body?.ok !== true) throw new Error(`the Bot API answered ok: false (${String(body?.description ?? "no description")})`);
}

/**
 * Send one fingerprint verdict. Returns 0 when it was sent, or green and so
 * not sent; 1 when it could not be judged or did not reach every chat.
 */
export async function sendPins({ verdict, env = process.env, fetchImpl = fetch, apiBase = TELEGRAM_API, log = console }) {
  const fail = (why) => { log.error(`::error::${why}`); return 1; };
  const bad = verdictProblems(verdict);
  if (bad.length) return fail(`the verdict is not one the alarm channel will carry, so nothing was sent: ${bad.join("; ")}`);
  if (verdict.check !== PINS_CHECK) return fail(`this sender carries the ${PINS_CHECK} check, not ${verdict.check}`);
  if (verdict.status !== "red") {
    log.log("ok    green: no key added or moved, nothing to send");
    return 0;
  }
  if (!present(env.ASTRA_ALERT_TELEGRAM_TOKEN) || !present(env.ASTRA_ALERT_CHAT_ID)) {
    return fail("ASTRA_ALERT_TELEGRAM_TOKEN and ASTRA_ALERT_CHAT_ID are environment alerts' secrets, and this job lacks one, so the owner was not told");
  }
  const text = renderVerdict(verdict);
  const failed = [];
  for (const chatId of chatsOf(env)) {
    try {
      await sendMessage({ token: env.ASTRA_ALERT_TELEGRAM_TOKEN, chatId, text, apiBase, fetchImpl });
    } catch (e) {
      failed.push(e.message);
    }
  }
  if (failed.length) return fail(`the fingerprint message did not reach ${failed.length} chat(s): ${failed.join("; ")}`);
  log.log(`ok    sent to ${chatsOf(env).length} chat(s): ${(verdict.codes ?? []).join(" ")}`);
  return 0;
}

async function main(argv) {
  if (argv.length !== 2 || argv[0] !== "--verdict") {
    console.error("usage: node tools/lib/passkey-pins-send.mjs --verdict <verdict.json>");
    return 2;
  }
  let verdict;
  try { verdict = JSON.parse(fs.readFileSync(argv[1], "utf8")); } catch (e) {
    console.error(`::error::the verdict ${argv[1]} cannot be read: ${e.message}`);
    return 1;
  }
  return sendPins({ verdict });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exit(await main(process.argv.slice(2)));
}
