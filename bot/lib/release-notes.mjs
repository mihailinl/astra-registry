// A release's notes: the body of the GitHub Release a version file names,
// recorded in the version record at ingest like `published_at` (contract
// 6.47.0, BOT-113). One pure function, used by every writer of a record
// (bot/ingest.mjs's check, bot/lib/service-decide.mjs's composeDerived); the
// catalogue generator only reads what was recorded and never normalises, so a
// later edit of the Release is not followed.

/** BOT-113: the longest notes text, in UTF-8 bytes. Equal to the notes file's cap (tools/lib/catalogue-assets.mjs). */
export const NOTES_MAX_BYTES = 8192;

const trim = (s) => s.replace(/^\s+|\s+$/g, "");

/**
 * The text BOT-113 records for a Release body, or `undefined` for "record no
 * member": CRLF and then any lone CR become LF; trim; when over 8,192 UTF-8
 * bytes cut at the last LF within the first 8,192 bytes, or with no LF there at
 * the last character boundary; trim again; empty is no member.
 *
 * @param {unknown} body  the Release's `body` (null for an empty one)
 * @returns {string | undefined}
 */
export function normaliseNotes(body) {
  if (typeof body !== "string") return undefined;
  let text = trim(body.replace(/\r\n/g, "\n").replace(/\r/g, "\n"));
  const bytes = Buffer.from(text, "utf8");
  if (bytes.length > NOTES_MAX_BYTES) {
    const head = bytes.subarray(0, NOTES_MAX_BYTES);
    const lf = head.lastIndexOf(0x0a);
    let end = lf >= 0 ? lf : NOTES_MAX_BYTES;
    // Last character boundary: step back off a UTF-8 continuation byte, so a
    // multibyte character is dropped whole and never cut in half.
    if (lf < 0) {
      while (end > 0 && (bytes[end] & 0xc0) === 0x80) end -= 1;
    }
    text = trim(bytes.subarray(0, end).toString("utf8"));
  }
  return text === "" ? undefined : text;
}
