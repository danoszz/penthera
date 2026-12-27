/**
 * One number from 0 to 255 for everything that looks like a key or a value in the text we didn't fully
 * search for keys: file types the scan skips, documents where it only knows keys by their shape, very
 * large files, and folders with build output. A key that is gone from the code may have moved there. So
 * when this number changed, we ask instead of saying "Closed". It never says which files, and plain
 * words, pictures and node_modules don't change it.
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

const SKIP = new Set([".git", "node_modules"]);
const ONE = 5_000_000, ALL = 200_000_000; // above this we go by the size
/** Long pieces, pieces with a digit in them, and whatever stands after a quote, "=" or ":". */
const PIECES = /["'=:]\s?[^\s"'<>]{8,}|[\w-]{16,}|(?<![\w-])(?=[\w-]*\d)[\w-]{8,}/g;

const sha = (x) => createHash("sha256").update(x);

function* filesIn(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) { if (!SKIP.has(e.name)) yield* filesIn(join(dir, e.name)); }
    else if (e.isFile()) yield join(dir, e.name);
  }
}

/** @param engine fileCoverage and secretRulesFor, from the engine that did the scan */
export function unreadText(root, { fileCoverage, secretRulesFor }) {
  const { files } = fileCoverage(root, {});
  const searched = (rel) => files.get(rel)?.secrets === "examined" && secretRulesFor(rel) === "all";
  const lines = [];
  let left = ALL;
  for (const path of filesIn(root)) {
    const rel = relative(root, path).split(sep).join("/");
    if (searched(rel)) continue;
    try {
      const { size } = statSync(path);
      if (size > ONE || size > left) { lines.push(`${rel} ${size}`); continue; }
      left -= size;
      const text = readFileSync(path);
      if (text.subarray(0, 8000).includes(0)) continue;
      const pieces = [...new Set(text.toString("utf8").match(PIECES))].sort();
      if (pieces.length) lines.push(sha(pieces.join("\n")).digest("hex"));
    } catch { lines.push(`${rel} ?`); } // a file we can't open
  }
  return sha(lines.sort().join("\n")).digest()[0];
}
