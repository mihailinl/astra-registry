// BOT-113 (contract 6.47.0): the one normaliser every writer of a version
// record uses, and the legacy derive path's use of it.
import assert from "node:assert/strict";
import { test } from "node:test";

import { NOTES_MAX_BYTES, RECORD_NOTES, normaliseNotes, notesToRecord } from "../lib/release-notes.mjs";

const bytes = (s) => Buffer.byteLength(s, "utf8");

test("BOT-113: CRLF and then any lone CR become LF, and the text is trimmed", () => {
  assert.equal(normaliseNotes("  \r\n## 1.2\r\n- a\r- b\n\r\n"), "## 1.2\n- a\n- b");
});

test("BOT-113: an empty body, a whitespace-only one and a non-string record no member", () => {
  for (const body of ["", "  \r\n\t \n", null, undefined, 7]) assert.equal(normaliseNotes(body), undefined, JSON.stringify(body));
});

test("BOT-113: a body at exactly 8,192 bytes is kept whole", () => {
  const body = "a".repeat(NOTES_MAX_BYTES);
  assert.equal(normaliseNotes(body), body);
});

test("BOT-113: over 8,192 bytes it is cut at the last line feed within the first 8,192 bytes, then trimmed", () => {
  const line = "x".repeat(99); // 100 bytes with its LF
  const body = `${line}\n`.repeat(100); // 10,000 bytes
  const out = normaliseNotes(body);
  assert.equal(out, Array(81).fill(line).join("\n"), "81 whole lines fit in 8,192 bytes, and the cut line break is trimmed");
  assert.ok(bytes(out) <= NOTES_MAX_BYTES);
  // The LF at byte index 8,191 is inside the limit and is the cut.
  const edge = `${"y".repeat(8191)}\nrest`;
  assert.equal(normaliseNotes(edge), "y".repeat(8191));
  // A line feed at byte index 8,192 is outside the first 8,192 bytes: the cut falls back to the one before.
  assert.equal(normaliseNotes(`ab\n${"z".repeat(8189)}\nrest`), "ab");
});

test("BOT-113: with no line feed in the first 8,192 bytes it is cut at the last character boundary, never inside a character", () => {
  // 2-byte characters: 4,096 fit exactly, a 3-byte one straddling the limit is dropped whole.
  const two = "é".repeat(5000);
  assert.equal(normaliseNotes(two), "é".repeat(4096));
  const three = "a" + "€".repeat(4000); // 1 + 3 * 2730 = 8191 bytes fit, the next € would end at 8,194
  const out = normaliseNotes(three);
  assert.equal(out, "a" + "€".repeat(2730));
  assert.equal(bytes(out), 8191);
  assert.ok(!out.includes("�"), "no replacement character: a byte sequence was cut in half");
  // Four-byte characters too (an emoji straddling the limit).
  const four = "😀".repeat(3000);
  assert.equal(normaliseNotes(four), "😀".repeat(2048));
});

test("BOT-113: trailing whitespace left by the cut is trimmed, and a cut that leaves nothing records no member", () => {
  assert.equal(normaliseNotes(`${"k".repeat(8000)}  \n  \n${"m".repeat(500)}`), "k".repeat(8000));
  assert.equal(normaliseNotes(`\n${"n".repeat(9000)}`), "n".repeat(NOTES_MAX_BYTES));
});

test("BOT-113: normalising is idempotent, so a writer may normalise what another already did", () => {
  const once = normaliseNotes(`${"é\r\n".repeat(6000)}`);
  assert.equal(normaliseNotes(once), once);
});

test("BOT-113 / 6.47.1: C0 (but LF and TAB), DEL and C1 are removed, and lone surrogates and noncharacters become U+FFFD", () => {
  assert.equal(normaliseNotes("a\u0000b\u0007\tc\u007fd\u0085e\u009ff"), "ab\tcdef");
  assert.equal(normaliseNotes("x\ufdd0y\ufdefz\ufffe\uffff\ud800q\udc00r"), "x\ufffdy\ufffdz\ufffd\ufffd\ufffdq\ufffdr");
  assert.equal(normaliseNotes("p\u{1fffe}\u{10ffff}q"), "p\ufffd\ufffdq", "noncharacters in the other planes");
  assert.equal(normaliseNotes("😀 é"), "😀 é", "valid pairs and ordinary characters stay");
});

test("BOT-113: the shipped switch records nothing, and only the switch decides", () => {
  assert.equal(RECORD_NOTES, false, "the writer ships off until the plugins service has re-pinned (see release-notes.mjs)");
  assert.equal(notesToRecord("## notes"), undefined);
  assert.equal(notesToRecord("## notes", true), "## notes");
});
