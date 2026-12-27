/**
 * An address inside a command that somebody will paste into a terminal. A URL
 * may hold ; $ ( ) & and ', in its host as well as its path, and each means
 * something to a shell. Plain addresses stay as they are, so they're easy to read.
 */
export function sh(value) {
  const s = String(value).replace(/`/g, "%60").replace(/[\r\n]/g, "");
  return /^[A-Za-z0-9_:/.=@%+,~-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`;
}
