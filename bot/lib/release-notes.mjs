// A release's notes: the body of the GitHub Release a version file names,
// recorded in the version record at ingest like `published_at` (contract
// 6.47.0, BOT-113). One pure function, used by every writer of a record
// (bot/ingest.mjs's check, bot/lib/service-decide.mjs's composeDerived); the
// catalogue generator only reads what was recorded and never normalises, so a
// later edit of the Release is not followed.

/** BOT-113: the longest notes text, in UTF-8 bytes. Equal to the notes file's cap (tools/lib/catalogue-assets.mjs). */
export const NOTES_MAX_BYTES = 8192;

/**
 * THE SWITCH. While `false`, no writer records `notes` in a version record
 * (`notesToRecord` answers `undefined`), though the schema, the generator, the
 * signer, the regeneration and the validator all know the member.
 *
 * Why: the plugins service judges every version record under plugins/ against its
 * PINNED copy of schema/version-v1.json (minice plugins-git `pinned/`,
 * additionalProperties false) and quarantines a record that fails it with a
 * CRITICAL RECORD_SHAPE alarm, and the pin can only move to a registry main
 * commit that already holds the schema with `notes`. So the writer flips to
 * `true` in its own one-line PR, after minice re-pins (contract 6.47.0 BOT-113;
 * DEC-9: the readers first, the writer last).
 */
export const RECORD_NOTES = false;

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
  // Contract 6.47.1: after the line breaks and before trim and cut, drop every
  // C0 control but LF and TAB, DEL and the C1 controls, and replace each lone
  // surrogate and noncharacter with U+FFFD, so `unholdableStrings` can never
  // refuse a release over its notes.
  let text = body.replace(/\r\n/g, "\n").replace(/\r/g, "\n")
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "")
    .replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]|[\ufdd0-\ufdef]|(?:\ud83f|\ud87f|\ud8bf|\ud8ff|\ud93f|\ud97f|\ud9bf|\ud9ff|\uda3f|\uda7f|\udabf|\udaff|\udb3f|\udb7f|\udbbf|\udbff)[\udffe\udfff]|[\ufffe\uffff]/g, "\ufffd");
  text = trim(text);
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

/**
 * What a writer records for a Release body: `normaliseNotes` when the switch is
 * on, nothing while it is off. `record` is the test seam; production passes none.
 */
export function notesToRecord(body, record = RECORD_NOTES) {
  return record ? normaliseNotes(body) : undefined;
}
