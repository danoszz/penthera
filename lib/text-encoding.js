/**
 * Files saved as UTF-16 (PowerShell's `>`, older Windows editors). Read as
 * UTF-8, every other byte is a NUL and no rule matches: a live key in such a
 * file passed as clean. The secret checks read these files every way they can
 * be read (secretReadings); no other check converts them, so readRepoFile
 * (fs-safe.js) refuses such a file: it is named and the run is incomplete.
 */

const LE_BOM = (b) => b.length >= 2 && b[0] === 0xff && b[1] === 0xfe;
const BE_BOM = (b) => b.length >= 2 && b[0] === 0xfe && b[1] === 0xff;

/** Is this buffer UTF-16 text: a byte-order mark, or a NUL beside each of the first two characters? */
export function isUtf16(buf) {
  if (LE_BOM(buf) || BE_BOM(buf)) return true;
  if (buf.length < 4) return false;
  const [a, b, c, d] = buf;
  return (a !== 0 && b === 0 && c !== 0 && d === 0) || (a === 0 && b !== 0 && c === 0 && d !== 0);
}

export const UTF16_REASON = "it is saved as UTF-16, which this check does not read. Save it as UTF-8";
/** UTF-8 at first and UTF-16 further on (PowerShell's `>>`): read as UTF-8, only the later lines are lost. */
export const NUL_REASON = "it holds UTF-16 text or NUL bytes, which this check does not read. Save it as UTF-8";

/**
 * A refusal's reason, split into why the file was not read and what to do. The
 * encoding reasons above carry their own advice, a file past a limit has none
 * that always holds, and every other refusal is about what kind of file it is.
 */
export function whyAndFix(text) {
  const m = /^([\s\S]*)\. (Save it as UTF-8)$/.exec(text);
  if (m) return { why: m[1], fix: `${m[2]}.` };
  return { why: text, fix: /\blimit\b/.test(text) ? "" : "Make it a regular file inside the project." };
}

/** Above this, the extra readings of a file cost too much memory: the caller says it was not fully read. */
export const MAX_UTF16_BYTES = 16 * 1024 * 1024;
export const UTF16_TOO_LARGE = `it holds UTF-16 text or NUL bytes and is over the ${MAX_UTF16_BYTES / 1024 / 1024} MiB limit for that, so it was read as UTF-8 only`;

/** @param {Buffer} buf @returns {boolean} true when secretReadings() gives the UTF-8 reading only */
export function tooLargeForReadings(buf) {
  return buf.length > MAX_UTF16_BYTES && (LE_BOM(buf) || BE_BOM(buf) || buf.includes(0));
}

/**
 * Every reading of a file the secret rules should see. The UTF-8 reading is
 * always one of them, so a byte-order mark or a NUL put in a normal file can
 * only add matches, never hide one. Line numbers agree across the readings.
 * One at a time: a large file's readings are never all in memory together.
 * @param {Buffer} buf
 * @yields {string} one text for a normal file, up to three otherwise
 */
export function* secretReadings(buf) {
  yield buf.toString("utf-8");
  if (tooLargeForReadings(buf)) return;
  // TextDecoder, not Buffer: the site's in-browser check runs this file too.
  if (LE_BOM(buf)) yield new TextDecoder("utf-16le").decode(buf);
  else if (BE_BOM(buf)) yield new TextDecoder("utf-16be").decode(buf);
  // Without the NULs, UTF-16 text in either byte order, with or without a mark
  // and also halfway a file, is plain ASCII again. Keys are ASCII.
  if (buf.includes(0)) yield buf.filter((b) => b !== 0).toString("utf-8");
}
