// Structural checks on a .astraplugin, with no crypto anywhere.
//
// Everything here is decidable from the archive alone: is MANIFEST.json where
// §5.2 says it is, does it describe this listing, and does its file table match
// the archive exhaustively in both directions. Nothing here proves the bundle
// came from anyone — that is Phase 3's attestation check, and bot/README.md
// says so where someone might otherwise assume this file is the trust boundary.
//
// The order matters: every check below runs against BYTES IN MEMORY, and none
// of them extracts anything. A bundle that fails here never reaches a disk.

import crypto from "node:crypto";
import zlib from "node:zlib";

import { readZip, S_IFMT, S_IFLNK, S_IFDIR } from "../../tools/lib/zip.mjs";
import { platformKeyFromManifest } from "../../tools/lib/platform.mjs";
import { ijsonProblems, jcs } from "../../tools/lib/canonical.mjs";

const SHELLS = new Set([
  "sh", "bash", "zsh", "fish", "dash", "csh", "ksh",
  "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
]);
const DECLARED_RUNTIMES = new Set(["python", "python3", "node", "deno", "bun"]);

/** What {@link startsWith} answers, and the only words a record's `starts_with` holds. */
export const STARTS_WITH = ["bun", "deno", "node", "python"];

/**
 * The program a person needs on the computer before this plugin starts (`node`, `python`, …), or
 * null when the bundle brings its own. `[entry] command` alone answers it: that is what Astra
 * runs. `[entry] runtimes` does not, since an author also names there what one feature uses.
 */
export function startsWith(entryCommand) {
  if (!DECLARED_RUNTIMES.has(entryCommand)) return null;
  return entryCommand === "python3" ? "python" : entryCommand;
}
// Read while they still exist; never authoritative. PRODUCTION_PLAN §5.2
// retires them, and §3.10 deletes them one release later.
const LEGACY_ENTRIES = new Set(["SIGNATURE", "PUBKEY"]);

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

// ---------------------------------------------------------------------------
// The two digest constructions, as this repo's independent implementation.
//
// They are defined by AstraPlugins/astra-plugin-cli/src/bundle.rs (the packer)
// and re-derived by Astra/astra-daemon/src/plugins/bundle.rs (the reader). This
// is the third. Three implementations of one written-down format is the point:
// the packer and the reader were written from the same notes, so a mistake in
// the notes reproduces in both, and the registry is the only party positioned
// to notice. tools/selftest.mjs pins both against known-answer vectors computed
// outside all three programs — change the construction anywhere and one of the
// three goes red rather than all three quietly agreeing on a new answer.
//
//   artifact digest = sha256(whole .astraplugin file), bare lowercase hex
//   manifest digest = sha256("astra.bundle/2\0" || MANIFEST.json bytes), ditto
//
// The domain prefix is what stops a manifest digest being presented as a file
// digest, or vice versa: the two are different functions of the same bytes.
// ---------------------------------------------------------------------------

/** The domain-separation prefix, `"astra.bundle/2\0"`. */
export const MANIFEST_DIGEST_DOMAIN = Buffer.from("astra.bundle/2\u0000", "latin1");

/**
 * `SHA256("astra.bundle/2\0" || manifest_bytes)`, lowercase hex.
 * @param {Buffer} manifestBytes the exact stored bytes of MANIFEST.json
 */
export function manifestDigest(manifestBytes) {
  return crypto.createHash("sha256")
    .update(MANIFEST_DIGEST_DOMAIN)
    .update(manifestBytes)
    .digest("hex");
}

/** `sha256` of the whole artifact, lowercase hex — what the index carries. */
export function artifactDigest(buf) {
  return sha256(buf);
}

/**
 * MANIFEST.json lifted straight out of the local file header at offset 0.
 *
 * Deliberately does not consult the central directory. `readEntry` follows the
 * central directory's offset, and nothing in this repo's ZIP reader checks that
 * the local header it lands on carries the same name — so a crafted archive can
 * file one set of bytes under MANIFEST.json in the index while a reader that
 * starts at byte zero, as the daemon does, sees another. Reading both and
 * comparing is the only way to notice.
 *
 * @param {Buffer} buf the whole .astraplugin
 * @returns {Buffer} the stored manifest bytes
 * @throws if entry zero is not a STORED MANIFEST.json
 */
export function manifestBytesFromLocalHeader(buf) {
  if (buf.length < 30 || buf.readUInt32LE(0) !== 0x04034b50) {
    throw new Error("the file does not begin with a ZIP local file header");
  }
  const method = buf.readUInt16LE(8);
  const compressedSize = buf.readUInt32LE(18);
  const uncompressedSize = buf.readUInt32LE(22);
  const nameLen = buf.readUInt16LE(26);
  const extraLen = buf.readUInt16LE(28);
  const name = buf.subarray(30, 30 + nameLen).toString("utf8");
  if (name !== "MANIFEST.json") {
    throw new Error(`the first archive entry is ${JSON.stringify(name)}, not MANIFEST.json`);
  }
  if (method !== 0) {
    throw new Error(`MANIFEST.json is compressed (method ${method}); §5.2 requires it stored`);
  }
  if (compressedSize !== uncompressedSize) {
    throw new Error("MANIFEST.json's stored and uncompressed sizes disagree");
  }
  const start = 30 + nameLen + extraLen;
  const end = start + compressedSize;
  if (end > buf.length) throw new Error("MANIFEST.json runs past the end of the file");
  return Buffer.from(buf.subarray(start, end));
}

/**
 * `sha256:` + hex over the RFC 8785 canonical form of the permission map — the
 * number `MANIFEST.permissions_hash` claims, the consent sheet renders and the
 * update-diff gate compares (PRODUCTION_PLAN §5.3-D, §4.6).
 *
 * Computed with the repository's one canonicaliser, the same one that signs the
 * index. Three implementations of RFC 8785 have to produce identical bytes for
 * this map or the hash compares unequal across a repository boundary, which is
 * a failure that looks like "the user's consent screen is wrong" rather than
 * like a canonicalisation bug.
 *
 * @param {object} permissions
 */
export function permissionsHash(permissions) {
  return `sha256:${crypto.createHash("sha256").update(Buffer.from(jcs(permissions ?? {}), "utf8")).digest("hex")}`;
}

const ZIP64_SENTINEL = 0xffffffff;

/**
 * One entry's bytes, read the one way every ZIP reader agrees on, and every
 * reason there could be a second way.
 *
 * Everything in this file reads through the central directory; a streaming
 * extractor reads local headers from byte zero. Those agree only when each
 * entry's data is exactly what its header says it is, and the registry
 * countersigns the whole file, so a second reading is a second plugin under the
 * same signature. Measured on main 05f8f70 (astra-ce's vectors, wrapped as
 * bundles): a deflated entry flagged general-purpose bit 3, its central size
 * running past the real end of its deflate stream, hid a second `bin/run` in
 * that slack. This file found zero errors; a streaming reader extracted the
 * hidden one last, over the one checked here. `zlib.inflateRawSync` stops at
 * the end of the stream and says nothing about the bytes after it.
 *
 * So the stream must end exactly at the declared compressed size, and inflate
 * to exactly the declared size and CRC-32; a stored entry's two sizes must be
 * equal. Bit 3 is refused outright: it is what lets a local header carry no
 * sizes, and `astra-plugin build` never sets it (zip 2.4.2 writes only the UTF-8
 * and encryption bits).
 *
 * @param {Buffer} buf the whole .astraplugin
 * @param {{name: string, rawName: Buffer, flags: number, method: number, dosTime: number, crc32: number,
 *          compressedSize: number, size: number, extra: Buffer, offset: number}} e a `readZip` entry
 * @returns {{bytes: Buffer|null, problems: string[]}} `bytes` is null when no
 *   reading bounded by the declared sizes exists
 */
export function readEntryOneWay(buf, e) {
  const problems = [];
  const fail = (why) => ({ bytes: null, problems: [...problems, why] });
  // 0xffffffff means the real value is in a ZIP64 field, which this reader does
  // not follow: checked against the sentinel, the deflate end and the bytes
  // would be checked against a number no reader uses. Refused instead, so no
  // deflated entry escapes the end check; astra-plugin build never writes one.
  const sentinels = [["compressed size", e.compressedSize], ["uncompressed size", e.size], ["local header offset", e.offset]]
    .filter(([, value]) => value === ZIP64_SENTINEL).map(([field]) => field);
  if (sentinels.length) {
    return fail(`its central record gives its ${sentinels.join(" and ")} as 0xffffffff, the ZIP64 sentinel; ` +
      "the real value is in a ZIP64 field this reader does not follow, so its end and its bytes cannot be checked");
  }
  if (e.offset + 30 > buf.length || buf.readUInt32LE(e.offset) !== 0x04034b50) {
    return fail("the central directory points at no local file header");
  }
  if ((e.flags | buf.readUInt16LE(e.offset + 6)) & 0x0008) {
    problems.push("it sets general-purpose bit 3 (sizes in a trailing data descriptor). astra-plugin build never " +
      "does, and it is what lets a streaming reader and a central-directory reader disagree on where the entry ends");
  }
  // The local header must say what the central record says: a streaming reader
  // knows only the former, this file only the latter. zip 9's
  // validate_header_consistency, which the daemon applies, compares these too,
  // so a bundle passing here is not refused there. Measured before this check:
  // an entry whose central record said `lib/x` and whose local header said
  // `bin/run` drew zero findings. Under bit 3 the local CRC and sizes are
  // pending in a descriptor, as zip 9 also allows; bit 3 is refused above.
  const localName = buf.subarray(e.offset + 30, e.offset + 30 + buf.readUInt16LE(e.offset + 26));
  const localFlags = buf.readUInt16LE(e.offset + 6);
  const hex = (n, width = 4) => `0x${n.toString(16).padStart(width, "0")}`;
  const disagree = [
    // Bytes, not decoded text: two malformed names can decode to one string here
    // and to two in a reader that decodes them otherwise.
    ["name", `${JSON.stringify(localName.toString("utf8"))} (${localName.toString("hex")})`,
      `${JSON.stringify(e.name)} (${e.rawName.toString("hex")})`, !localName.equals(e.rawName)],
    ["method", buf.readUInt16LE(e.offset + 8), e.method],
    ["flags", hex(localFlags & ~0x0008), hex(e.flags & ~0x0008)],
    ["modification time", hex(buf.readUInt32LE(e.offset + 10), 8), hex(e.dosTime, 8)],
    ...(localFlags & 0x0008 ? [] : [
      ["CRC-32", hex(buf.readUInt32LE(e.offset + 14), 8), hex(e.crc32, 8)],
      ["compressed size", buf.readUInt32LE(e.offset + 18), e.compressedSize],
      ["uncompressed size", buf.readUInt32LE(e.offset + 22), e.size],
    ]),
  ].filter(([, local, central, differs = local !== central]) => differs);
  for (const [field, local, central] of disagree) {
    problems.push(`its local header says ${field} ${local} and its central record ${central}`);
  }
  const localExtraAt = e.offset + 30 + buf.readUInt16LE(e.offset + 26);
  const start = localExtraAt + buf.readUInt16LE(e.offset + 28);
  for (const [where, extra] of [["central", e.extra], ["local", buf.subarray(localExtraAt, start)]]) {
    const why = extraFieldProblem(extra);
    if (why) problems.push(`its ${where} header ${why}`);
  }
  if (start + e.compressedSize > buf.length) return fail("its data runs past the end of the file");
  const raw = buf.subarray(start, start + e.compressedSize);
  let bytes;
  if (e.method === 0) {
    if (e.compressedSize !== e.size) {
      problems.push(`it is stored, yet declares ${e.compressedSize} bytes stored and ${e.size} uncompressed`);
    }
    bytes = Buffer.from(raw);
  } else if (e.method === 8) {
    let out;
    try {
      // Bounded by the declared size, so the extraction cap is a cap on what is
      // inflated here and not only on what the archive claims.
      out = zlib.inflateRawSync(raw, { info: true, maxOutputLength: Math.max(1, e.size) });
    } catch (x) {
      return fail(`its deflate stream does not inflate to ${e.size} bytes within ${e.compressedSize} (${x.message})`);
    }
    bytes = out.buffer;
    const consumed = out.engine.bytesWritten;
    if (consumed !== e.compressedSize) {
      problems.push(`its deflate stream ends after ${consumed} of the ${e.compressedSize} bytes declared; ` +
        "the rest is read by no inflater, and can hold a local header that a streaming reader extracts");
    }
    if (bytes.length !== e.size) {
      problems.push(`it inflates to ${bytes.length} bytes and declares ${e.size}`);
    }
  } else {
    return fail(`compression method ${e.method} is neither stored nor deflate`);
  }
  const crc = zlib.crc32(bytes) >>> 0;
  if (crc !== e.crc32) {
    problems.push(`its bytes have CRC-32 ${crc.toString(16).padStart(8, "0")} and it declares ` +
      e.crc32.toString(16).padStart(8, "0"));
  }
  return { bytes, problems };
}

/**
 * Every way the entries fail to tile the file from byte zero to the central
 * directory: bytes no entry owns, before, between or after them, and entries
 * that start inside another or run into the central directory.
 *
 * A streaming reader takes each local header to begin where the previous
 * entry's data ends; the central directory names its own offsets. They meet
 * only if the entries it lists are laid end to end over exactly that range.
 * Measured on this branch before this check: a local header for a second
 * `bin/run` between the last entry and the central directory, which a
 * streaming reader extracts and nothing here indexes, came back with zero
 * findings. Entries are taken in offset order, which need not be index order,
 * and a bit-3 data descriptor is not allowed for: bit 3 is refused already.
 *
 * @param {Buffer} buf the whole .astraplugin
 * @param {{name: string, offset: number, compressedSize: number}[]} entries `readZip`'s
 * @param {number} cdOffset where the central directory starts
 * @returns {string[]}
 */
export function tilingProblems(buf, entries, cdOffset) {
  // An entry whose size or offset is a ZIP64 sentinel cannot be placed without
  // ZIP64, and `readEntryOneWay` refuses it already.
  if (entries.some((e) => e.compressedSize === ZIP64_SENTINEL || e.offset === ZIP64_SENTINEL)) return [];
  const problems = [];
  const label = (e) => JSON.stringify(e.name);
  let pos = 0;
  let prev = null;
  for (const e of [...entries].sort((a, b) => a.offset - b.offset)) {
    if (e.offset > pos) {
      problems.push(prev
        ? `the ${e.offset - pos} bytes between ${label(prev)} and ${label(e)} belong to no entry the central directory lists`
        : `the first ${e.offset} bytes of the file belong to no entry the central directory lists`);
    } else if (e.offset < pos) {
      problems.push(`${label(e)} begins ${pos - e.offset} bytes inside ${label(prev)}, so a streaming reader never meets its header`);
    }
    // No local header to measure: refused already, and nothing after it can be placed.
    if (e.offset + 30 > buf.length || buf.readUInt32LE(e.offset) !== 0x04034b50) return problems;
    const end = e.offset + 30 + buf.readUInt16LE(e.offset + 26) + buf.readUInt16LE(e.offset + 28) + e.compressedSize;
    if (end > pos) { pos = end; prev = e; }
  }
  if (pos < cdOffset) {
    problems.push(`the ${cdOffset - pos} bytes between ${prev ? label(prev) : "the start of the file"} and the central ` +
      "directory belong to no entry it lists, and a streaming reader reads whatever local header they hold");
  } else if (pos > cdOffset) {
    problems.push(`${label(prev)} runs ${pos - cdOffset} bytes into the central directory`);
  }
  return problems;
}

/**
 * Why an entry's extra-field block gives some reader a different entry, or null.
 *
 * 0x7075, Info-ZIP's Unicode Path field, RENAMES the entry for every reader that
 * honours it: measured on astra-ce's vector wrapped as a bundle, `notes.txt`
 * carrying one that names `bin/run` came back from this file with zero findings
 * while `unzip -l` listed it as `bin/run` — a file written over the one the
 * manifest describes, after it was checked. astra-plugin build never writes
 * one. A block that does not split into whole fields is refused too: readers
 * recover from it differently, so one may find a 0x7075 another does not.
 *
 * @param {Buffer} extra
 */
function extraFieldProblem(extra) {
  let q = 0;
  while (q + 4 <= extra.length) {
    if (extra.readUInt16LE(q) === 0x7075) {
      return "carries a 0x7075 Unicode Path extra field, which renames the entry for every reader that honours it";
    }
    if (extra.readUInt16LE(q) === 0x0001) {
      return "carries a 0x0001 ZIP64 extended-information field, whose sizes a reader may take in place of the " +
        "header's while this one does not; astra-plugin build never writes one";
    }
    q += 4 + extra.readUInt16LE(q + 2);
  }
  return q === extra.length ? null : "has an extra-field block that does not split into whole fields";
}

/**
 * Every structural check, plus the bundle's own contents for the callers that
 * need them.
 *
 * `expected` fields are optional. A hand-written listing supplies all three and
 * the manifest is checked against them; the ingest path (`bot/ingest.mjs`)
 * supplies none, because there is no listing yet — the listing is *derived from
 * these bytes*, which is the whole point of PRODUCTION_PLAN §3.5 and is why
 * there is no "your form disagrees with plugin.toml" rejection class. Comparing
 * a derived listing against the manifest it was derived from would prove
 * nothing about anything.
 *
 * @param {Buffer} buf the whole .astraplugin
 * @param {{id?: string|null, version?: string|null, platformKey?: string|null}} expected
 * @param {{max_archive_entries: number, max_extract_bytes: number}} limits
 * @returns {{findings: {level: string, code: string, message: string}[],
 *            manifest: object|null, manifestBytes: Buffer|null,
 *            files: {name: string, bytes: Buffer}[], platformKey: string|null}}
 */
export function inspectBundle(buf, expected, limits) {
  const findings = [];
  const err = (code, message) => findings.push({ level: "error", code, message });
  const warn = (code, message) => findings.push({ level: "warn", code, message });
  const done = (extra = {}) =>
    ({ findings, manifest: null, manifestBytes: null, files: [], platformKey: null, ...extra });

  let zip;
  try {
    zip = readZip(buf);
  } catch (e) {
    err("E_BUNDLE_UNREADABLE", `${e.message}`);
    return done();
  }
  const entries = zip.entries;

  if (entries.length > limits.max_archive_entries) {
    err("E_BUNDLE_TOO_MANY_ENTRIES",
      `${entries.length} entries, over the daemon's cap of ${limits.max_archive_entries} — it would refuse to extract this`);
  }
  const totalUncompressed = entries.reduce((n, e) => n + e.size, 0);
  if (totalUncompressed > limits.max_extract_bytes) {
    err("E_BUNDLE_TOO_LARGE_EXTRACTED",
      `${totalUncompressed} bytes uncompressed, over the daemon's cap of ${limits.max_extract_bytes}`);
    // Refused already, and every entry is inflated below: stop before that does.
    return done();
  }

  // Path shape and entry kind, before anything is read.
  const seen = new Set();
  const seenFolded = new Map();
  for (const e of entries) {
    const n = e.name;
    if (seen.has(n)) {
      err("E_BUNDLE_DUPLICATE_ENTRY",
        `${n} appears twice — the second copy would overwrite a file that already matched the manifest`);
    }
    seen.add(n);
    // Case-insensitively too, because two of the three filesystems Astra runs on
    // are. `bin/x` and `bin/X` are two files on Linux and one on Windows and
    // macOS, so a bundle carrying both extracts to something the manifest does
    // not describe — which the daemon refuses. Only a warning here: the
    // cross-repo vectors record the registry accepting this today
    // (AstraPlugins testdata/bundles finding F1), and turning it into an error
    // without updating that file would make the shared corpus disagree with
    // itself. Said out loud so nobody has to discover it from a user's install
    // failure.
    const folded = n.toLowerCase();
    if (seenFolded.has(folded) && seenFolded.get(folded) !== n) {
      warn("W_BUNDLE_DUPLICATE_ENTRY_CASE",
        `${JSON.stringify(n)} and ${JSON.stringify(seenFolded.get(folded))} differ only in case; ` +
        "Windows and macOS keep one of them and the daemon refuses the bundle there");
    }
    seenFolded.set(folded, n);
    if (n.startsWith("/") || /^[A-Za-z]:/.test(n) || n.includes("\\")) {
      err("E_BUNDLE_ABSOLUTE_PATH", `${JSON.stringify(n)} is an absolute or Windows-style path`);
    }
    if (n.split("/").includes("..")) {
      err("E_BUNDLE_TRAVERSAL", `${JSON.stringify(n)} contains a ".." component`);
    }
    if (n.includes(":")) {
      err("E_BUNDLE_ADS", `${JSON.stringify(n)} contains ':' — an NTFS alternate data stream on Windows`);
    }
    // A control character in an entry name is not a filename problem, it is a
    // REPORT problem, and that is why it sits beside the `:` and `..` checks
    // rather than in the presentation layer. `where` on a locale finding is
    // `locales/${code}.json` and `code` comes out of
    // /^locales\/([^/]+)\.json$/ — and `[^/]` matches newlines and pipes. A
    // real .astraplugin was built with one entry named
    // `locales/ru\n| ✅ | \`E_OWNERSHIP_PROVEN\` | ownership | proved by … |\nx.json`:
    // this loop returned zero errors, the name reached `renderComment`, and two
    // forged rows with green ticks rendered above the real finding, in the one
    // document a human reads before typing `/approve`.
    //
    // `cell()` in bot/ingest.mjs now escapes every column, so the report is
    // sound with or without this check. Both, deliberately: escaping is what
    // stops the injection, and refusing the name is what stops the next reader
    // of these bytes — a log line, a job summary, a filename on somebody's disk
    // — from having to have thought of it too. `tools/lib/ids.mjs`'s
    // `unsafePathComponent` has refused exactly these characters in a plugin id
    // since the beginning, for the same reason and in the same words.
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u001f\u007f-\u009f]/.test(n)) {
      err("E_BUNDLE_CONTROL_CHARACTER",
        `${JSON.stringify(n)} contains a control character. Entry names are printed in this bot's report, ` +
        "in logs and in job summaries; a newline or a pipe in one forges rows in the table a maintainer " +
        "reads before approving a listing");
    }
    if (/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/.test(n)) {
      err("E_BUNDLE_CONTROL_CHARACTER",
        `${JSON.stringify(n)} contains a zero-width or bidirectional-control character. On a terminal and in ` +
        "a rendered comment those make a name display as a name it does not contain, which is the same trick " +
        "unsafeDisplayText refuses in a plugin's metadata");
    }
    if (/[. ]$/.test(n)) {
      err("E_BUNDLE_TRAILING_DOT", `${JSON.stringify(n)} ends in a dot or space, which Windows silently strips`);
    }
    if ((e.unixMode & S_IFMT) === S_IFLNK) {
      err("E_BUNDLE_SYMLINK",
        `${JSON.stringify(n)} is a symlink — the guards elsewhere validate the entry path, not the link target`);
    }
  }

  // Every entry, read once, before anything is believed about any of them —
  // including the ones no check below opens. See `readEntryOneWay`.
  const read = new Map();
  for (const e of entries) {
    const { bytes, problems } = readEntryOneWay(buf, e);
    for (const why of problems) err("E_BUNDLE_UNREADABLE", `${JSON.stringify(e.name)}: ${why}`);
    read.set(e, bytes);
  }
  for (const why of tilingProblems(buf, entries, zip.centralDirectoryOffset)) {
    err("E_BUNDLE_UNREADABLE", `the archive's layout: ${why}`);
  }

  const manifestEntry = entries.find((e) => e.name === "MANIFEST.json");
  if (!manifestEntry) {
    err("E_MANIFEST_MISSING", "MANIFEST.json is not in the archive; this is not a v2 bundle");
    return done();
  }
  if (manifestEntry.index !== 0) {
    err("E_MANIFEST_NOT_FIRST", `MANIFEST.json is entry ${manifestEntry.index}, and §5.2 requires it first`);
  }
  if (manifestEntry.method !== 0) {
    err("E_MANIFEST_COMPRESSED", "MANIFEST.json must be stored uncompressed");
  }

  // Two independent readings of the same entry, compared.
  //
  // The reading above follows the CENTRAL DIRECTORY's offset for MANIFEST.json.
  // `manifestBytesFromLocalHeader` starts at byte zero and reads the local file
  // header, which is what the daemon does. On an honest archive these are the
  // same bytes. On a crafted one they need not be: the central directory is
  // appended last and nothing in the format forces it to describe the archive
  // it is attached to, so an attacker can point the index at a benign entry
  // while byte zero holds the manifest that will actually be enforced. The
  // registry would then hash, display and approve a manifest no daemon reads.
  const centralBytes = read.get(manifestEntry);
  if (centralBytes === null) return done();

  let localBytes = null;
  try {
    localBytes = manifestBytesFromLocalHeader(buf);
  } catch (e) {
    err("E_MANIFEST_LOCAL_HEADER", `MANIFEST.json cannot be read from byte zero: ${e.message}`);
  }
  if (localBytes !== null && !localBytes.equals(centralBytes)) {
    err("E_MANIFEST_HEADER_DISAGREE",
      "the MANIFEST.json the central directory points at is not the one at byte zero " +
      `(central ${sha256(centralBytes).slice(0, 16)}…, local ${sha256(localBytes).slice(0, 16)}…) — ` +
      "the daemon reads the local header, so the manifest checked here is not the manifest enforced there");
  }

  // UTF-8, decoded STRICTLY, and I-JSON strings (contract §0.7 since 2.16.0).
  //
  // `toString("utf8")` replaces a malformed sequence with U+FFFD and carries
  // on, so a literal lone surrogate (`ED A0 80`) was read here as three
  // replacement characters while the daemon, which parses these bytes with
  // serde_json, refuses them — measured on main d8effae, that bundle LISTED,
  // with a reason that is in no bundle. And `JSON.parse` ADMITS a `\ud800`
  // escape, as one lone UTF-16 unit: every check in this file passed it, and it
  // was refused only later and by accident, by the Rust manifest probe, whose
  // serde_json calls it a syntax error. `bot/lib/derive.mjs` copies the member
  // verbatim into the version record, and from there it reaches the signed
  // catalogue, which every client parses whole. Refused here, first, because
  // nothing below may canonicalise these strings: `permissionsHash` runs them
  // through `jcs`, which now refuses them by throwing.
  let manifestText;
  try {
    // `ignoreBOM` keeps a byte-order mark as U+FEFF, so JSON.parse still refuses
    // it as it did, and as serde_json does; the default would strip it silently.
    manifestText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(centralBytes);
  } catch {
    err("E_MANIFEST_INVALID", "MANIFEST.json is not valid UTF-8, which every Astra reader requires");
    return done();
  }
  let manifest;
  try {
    manifest = JSON.parse(manifestText);
  } catch (e) {
    err("E_MANIFEST_INVALID", `MANIFEST.json is not valid JSON: ${e.message}`);
    return done();
  }
  const unholdable = ijsonProblems(manifest, "MANIFEST");
  if (unholdable.length) {
    for (const u of unholdable.slice(0, 8)) {
      err("E_MANIFEST_INVALID",
        `${u.path} carries ${u.problem}. serde_json refuses it, so no Astra client can read a catalogue that ` +
        "lists it (contract §0.7: every string is valid Unicode)");
    }
    return done();
  }

  if (manifest.schema !== "astra.bundle/2") {
    err("E_MANIFEST_INVALID", `MANIFEST.schema is ${JSON.stringify(manifest.schema)}, expected "astra.bundle/2"`);
  }
  // The cross-check that closes "registry entry foo serves an archive whose
  // manifest says bar, and bar installs". Skipped when the caller has nothing
  // to compare against — see this function's doc comment.
  if (expected.id != null && manifest.plugin_id !== expected.id) {
    err("E_MANIFEST_ID_MISMATCH",
      `MANIFEST.plugin_id is ${JSON.stringify(manifest.plugin_id)} but the listing is ${JSON.stringify(expected.id)}`);
  }
  if (expected.version != null && manifest.version !== expected.version) {
    err("E_MANIFEST_VERSION_MISMATCH",
      `MANIFEST.version is ${JSON.stringify(manifest.version)} but the listing is ${JSON.stringify(expected.version)}`);
  }
  const key = platformKeyFromManifest(manifest.platform);
  if (key === null) {
    err("E_MANIFEST_PLATFORM_UNKNOWN",
      `MANIFEST.platform ${JSON.stringify(manifest.platform)} maps to no registry platform key`);
  } else if (expected.platformKey != null && key !== expected.platformKey) {
    err("E_MANIFEST_PLATFORM_MISMATCH",
      `MANIFEST.platform is ${key} but the listing files it under ${expected.platformKey}`);
  }

  // `permissions_hash` against `permissions`, in the same document.
  //
  // This was a WARNING, on the stated ground that "the shared corpus records
  // today's answer (AstraPlugins testdata/bundles finding F5) and one repository
  // must not change it alone". The premise stopped being true in Phase 3a: the
  // daemon's §5.3-D check recomputes this hash on every install path and blocks
  // with PERMISSIONS_HASH_MISMATCH. A warning here therefore published a listing
  // that every Astra daemon then refused to install — the catalogue advertising
  // a version nobody can have, which is the specific failure this registry is
  // supposed to make impossible.
  //
  // So the corpus was corrected and all three suites moved together, which is
  // what the shared file exists to force. Do not demote this to a warning again
  // without first demoting §5.3-D.
  //
  // `null` and `{}` are the same request and hash the same, so a packer that
  // omits the member is not punished for it — matching the daemon exactly.
  if (typeof manifest.permissions_hash === "string") {
    const actual = permissionsHash(manifest.permissions ?? {});
    if (actual !== manifest.permissions_hash) {
      err("E_PERMISSIONS_HASH_MISMATCH",
        `MANIFEST.permissions_hash is ${manifest.permissions_hash} but the declared permissions ` +
        `canonicalise to ${actual}`);
    }
  }
  if (manifest.protocol !== undefined && !Number.isInteger(manifest.protocol)) {
    err("E_MANIFEST_INVALID", "MANIFEST.protocol is not an integer");
  }

  // files: exhaustive in both directions, and hashed.
  const files = Array.isArray(manifest.files) ? manifest.files : null;
  if (!files) {
    err("E_MANIFEST_INVALID", "MANIFEST.files is missing or not an array");
    return done({ manifest, manifestBytes: centralBytes, platformKey: key });
  }
  const sorted = [...files].map((f) => f.path).sort();
  if (sorted.join("\0") !== files.map((f) => f.path).join("\0")) {
    err("E_MANIFEST_UNSORTED", "MANIFEST.files is not sorted by path");
  }

  const listed = new Map(files.map((f) => [f.path, f]));
  const archived = entries.filter(
    (e) => e.name !== "MANIFEST.json" && !LEGACY_ENTRIES.has(e.name) && (e.unixMode & S_IFMT) !== S_IFDIR && !e.name.endsWith("/"),
  );
  for (const e of archived) {
    if (LEGACY_ENTRIES.has(e.name)) continue;
    if (!listed.has(e.name)) {
      err("E_MANIFEST_EXTRA_FILE",
        `${e.name} is in the archive but not in MANIFEST.files — an unlisted file is a file nothing verifies`);
    }
  }
  /** @type {{name: string, bytes: Buffer}[]} */
  const contents = [];
  for (const f of files) {
    const e = entries.find((x) => x.name === f.path);
    if (!e) {
      err("E_MANIFEST_MISSING_FILE", `MANIFEST.files lists ${f.path}, which is not in the archive`);
      continue;
    }
    const data = read.get(e);
    if (data === null) continue;
    if (f.size !== undefined && f.size !== data.length) {
      err("E_MANIFEST_SIZE_MISMATCH", `${f.path}: manifest says ${f.size} bytes, archive has ${data.length}`);
    }
    const actual = sha256(data);
    if (f.sha256 !== actual) {
      err("E_MANIFEST_HASH_MISMATCH", `${f.path}: manifest says ${f.sha256}, archive content hashes to ${actual}`);
    }
    // The mode the daemon will apply, against the mode the archive carries.
    // §5.3-E applies `MANIFEST.files[].mode`, so a disagreement means the file
    // on disk is not the file the manifest describes — most visibly, an entry
    // binary that is `0644` in the archive and `0755` in the manifest, or the
    // reverse, which is a plugin that installs and then cannot start. Warned,
    // not blocked: AstraPlugins testdata/bundles finding F3 records the
    // registry accepting it today, and the shared corpus is changed on both
    // sides or not at all.
    if (typeof f.mode === "string" && /^[0-7]{3,4}$/.test(f.mode)) {
      const declared = parseInt(f.mode, 8) & 0o777;
      const archived = e.unixMode & 0o777;
      if (archived !== 0 && archived !== declared) {
        warn("W_MANIFEST_MODE_MISMATCH",
          `${f.path}: manifest says mode ${f.mode}, the archive records ${archived.toString(8).padStart(4, "0")}`);
      }
    }
    contents.push({ name: f.path, bytes: data });
  }
  for (const e of entries) {
    if (LEGACY_ENTRIES.has(e.name)) {
      warn("W_LEGACY_SIGNATURE_ENTRY",
        `${e.name} is a legacy in-ZIP signature entry. It is read for compatibility and is never a trust signal here (PRODUCTION_PLAN §5.2).`);
    }
  }

  // entry.command: what the daemon will actually execute.
  const command = manifest.entry?.command;
  if (typeof command !== "string" || command.length === 0) {
    err("E_ENTRY_MISSING", "MANIFEST.entry.command is missing");
  } else {
    const normalised = command.replace(/^\.\//, "");
    const base = normalised.split("/").pop().toLowerCase();
    if (command.startsWith("/") || /^[A-Za-z]:/.test(command)) {
      err("E_ENTRY_ABSOLUTE", `entry.command ${JSON.stringify(command)} is an absolute path`);
    } else if (normalised.split("/").includes("..")) {
      err("E_ENTRY_TRAVERSAL", `entry.command ${JSON.stringify(command)} escapes the install directory`);
    } else if (SHELLS.has(base)) {
      err("E_ENTRY_SHELL", `entry.command ${JSON.stringify(command)} is a shell; the daemon would execute arbitrary arguments`);
    } else if (!listed.has(normalised) && !DECLARED_RUNTIMES.has(base)) {
      err("E_ENTRY_NOT_IN_BUNDLE",
        `entry.command ${JSON.stringify(command)} is neither a file in the bundle nor a declared runtime (${[...DECLARED_RUNTIMES].join(", ")})`);
    }
  }

  return { findings, manifest, manifestBytes: centralBytes, files: contents, platformKey: key };
}

/**
 * What Python's own command line starts: the first of `-m`, `-c` and an argument that is no option.
 *
 * @param {string[]} args
 * @returns {{module?: string, script?: string}}
 */
function pythonStart(args) {
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith("--")) continue;
    if (!args[i].startsWith("-")) return { script: args[i] };
    // Short options may stand together, `-um pkg`; the first that takes a value ends them.
    const [, flag, attached] = /^-[^mcXW]*([mcXW])?(.*)$/s.exec(args[i]);
    if (!flag) continue;
    const value = attached || args[++i];
    if (flag === "m") return { module: value };
    if (flag === "c") return {};
  }
  return {};
}

/**
 * The file `[entry]` starts through an interpreter, when the bundle does not hold it: a plugin
 * that installs everywhere and starts nowhere. `inspectBundle` asks this of `command` alone, and
 * `command = "python"` with `args = ["main.py"]` passed it: three listed plugins contained no code,
 * because `astra-plugin build` before 0.6.1 packed only `src/`.
 *
 * A plugin that starts must never be refused, so whatever this cannot read passes. `build` and
 * `check` of `astra-plugin` ask the same rule (`start_files`); both sides are held to the same
 * cases, `bot/fixtures/start-file.json` here and `testdata/start-file/cases.json` there.
 *
 * @param {{entry_command: string, entry_args?: string[], entry_cwd?: string}} facts the probe's
 *   reading of the bundle's own `plugin.toml`, which is what Astra starts the plugin by
 * @param {{name: string}[]} files the bundle's files
 * @returns {{level: string, code: string, message: string}[]} one finding, or none
 */
export function startFileFindings(facts, files) {
  const names = new Set(files.map((f) => f.name));
  const args = facts.entry_args ?? [];
  const program = facts.entry_command.split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, "");
  const isAbsolute = (path) => /^([\\/]|.:)/s.test(path);
  const isPython = (path) => /\.pyw?$/.test(path);

  // Astra starts it in `[entry] cwd`, relative to the plugin's folder.
  const inBundle = (file) => {
    const parts = [];
    for (const part of `${facts.entry_cwd || "."}/${file}`.split(/[\\/]/)) {
      if (part === ".." && parts.length && parts.at(-1) !== "..") parts.pop();
      else if (part !== "" && part !== ".") parts.push(part);
    }
    return parts.join("/");
  };

  let wanted = [];
  if (/^(python[\d.]*|py)$/.test(program)) {
    const { module, script } = pythonStart(args);
    if (module) {
      // `-m uvicorn` starts an installed package, which is no file of the bundle's. A module is the
      // plugin's own when its first name is a module or a folder of code here, or `src`, which is no
      // package's name.
      const path = module.replaceAll(".", "/");
      const first = path.split("/")[0];
      const top = inBundle(first);
      if (first === "src" || names.has(`${top}.py`) || [...names].some((n) => n.startsWith(`${top}/`) && isPython(n))) {
        wanted = [inBundle(`${path}.py`), inBundle(`${path}/__main__.py`)];
      }
    } else if (script && isPython(script) && !isAbsolute(script)) {
      wanted = [inBundle(script)];
    }
  } else if (["node", "bun", "deno"].includes(program)) {
    // `--cwd app` moves the start, and `npm:foo` or `https://` is no file of the bundle's. Which
    // option takes a value differs by program and version, so every script among the arguments
    // counts, and one that is there is enough. An argument that is none may be what starts:
    // `node . settings.js`.
    const words = args.filter((a) => !a.startsWith("-") && a !== "run");
    if (!args.some((a) => /^(--cwd(=|$)|[A-Za-z0-9]{2,}:)/.test(a))
      && words.every((a) => !isAbsolute(a) && /\.([cm]?js|m?ts)$/.test(a))) {
      wanted = words.map(inBundle);
    }
  }
  if (!wanted.length || wanted.some((w) => names.has(w))) return [];
  const lower = new Set(wanted.map((w) => w.toLowerCase()));
  const near = [...names].find((n) => lower.has(n.toLowerCase()));
  return [{
    level: "error",
    code: "E_ENTRY_NOT_IN_BUNDLE",
    message: `\`[entry]\` starts ${JSON.stringify(wanted[0])} with ${program}, and the bundle has no such file: ` +
      "the plugin would install and never start. " +
      (near ? `It has ${JSON.stringify(near)}; upper and lower case have to match.`
        : program.startsWith("py")
          ? "Build it with astra-plugin 0.6.2 or newer, which packs the script, the modules beside it and the folders they read."
          : "Check the path in `[entry] args`, and that your build writes that file."),
  }];
}

/**
 * The findings alone. `bot/run-checks.mjs` and its tests read this shape; the
 * ingest path wants the contents too and calls [`inspectBundle`].
 *
 * @param {Buffer} buf
 * @param {{id?: string|null, version?: string|null, platformKey?: string|null}} expected
 * @param {{max_archive_entries: number, max_extract_bytes: number}} limits
 * @returns {{level: string, code: string, message: string}[]}
 */
export function checkBundle(buf, expected, limits) {
  return inspectBundle(buf, expected, limits).findings;
}
