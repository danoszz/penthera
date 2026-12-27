/**
 * One number from 0 to 255 for all the text we didn't search for keys: file types the scan skips,
 * very large files, and folders with build output. A key that is gone from the code may have moved
 * there. So when this number changed, we ask instead of saying "Closed". It never says which files.
 * Pictures and other binary files don't count, and neither does node_modules.
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

const SKIP = new Set([".git", "node_modules"]);
const ONE = 5_000_000, ALL = 200_000_000; // above this we go by the size

function* filesIn(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) { if (!SKIP.has(e.name)) yield* filesIn(join(dir, e.name)); }
    else if (e.isFile()) yield join(dir, e.name);
  }
}

/** @param {(rel: string) => boolean} searched did the scan look for keys in this file? */
export function unreadText(root, searched) {
  const lines = [];
  let left = ALL;
  for (const path of filesIn(root)) {
    const rel = relative(root, path).split(sep).join("/");
    if (searched(rel)) continue;
    const { size } = statSync(path);
    if (size > ONE || size > left) { lines.push(`${rel} ${size}`); continue; }
    left -= size;
    const text = readFileSync(path);
    if (!text.subarray(0, 8000).includes(0)) lines.push(`${rel} ${createHash("sha256").update(text).digest("hex")}`);
  }
  return createHash("sha256").update(lines.sort().join("\n")).digest()[0];
}
