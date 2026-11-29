/**
 * A small Python lexer for the sink scan (py-sinks.js). Same length out as in,
 * line breaks kept, so offsets and line numbers carry over:
 *
 *   plain  comments blanked, strings kept
 *   code   comments blanked, string contents blanked (quotes and prefixes kept)
 *   expr   like code, but the `{…}` expressions inside f-strings are kept, so
 *          request data interpolated into an f-string is still seen
 *
 * One forward pass. An unterminated string runs to the end of its line (one
 * quote) or of the file (three quotes), as Python would refuse it there.
 */

const isIdentCh = (c) => c !== undefined && /[\w]/.test(c);
const PREFIX = /^(?:[rRbBuUfF]|[rR][bBfF]|[bBfF][rR])$/;

/** Lex Python source. */
export function lexPy(src) {
  const n = src.length;
  const plain = src.split("");
  const code = src.split("");
  const expr = src.split("");
  const blank = (arr, i) => { if (arr[i] !== "\n" && arr[i] !== "\r") arr[i] = " "; };
  let i = 0;
  while (i < n) {
    const c = src[i];
    if (c === "#") {
      while (i < n && src[i] !== "\n" && src[i] !== "\r") { blank(plain, i); blank(code, i); blank(expr, i); i++; }
      continue;
    }
    if (c === "'" || c === '"') {
      // The prefix: up to two letters right before the quote, not part of a longer name.
      let p = i;
      while (p > 0 && i - p < 2 && /[rRbBuUfF]/.test(src[p - 1])) p--;
      let prefix = src.slice(p, i);
      if (prefix && isIdentCh(src[p - 1])) prefix = "";
      if (prefix && !PREFIX.test(prefix)) prefix = "";
      const isF = /[fF]/.test(prefix);
      const triple = src.startsWith(c.repeat(3), i);
      const q = triple ? c.repeat(3) : c;
      let j = i + q.length;
      // Scan the body.
      let depth = 0; // inside an f-string expression
      while (j < n) {
        const d = src[j];
        if (depth === 0) {
          if (d === "\\") { blank(code, j); blank(expr, j); if (j + 1 < n) { blank(code, j + 1); blank(expr, j + 1); } j += 2; continue; }
          if (src.startsWith(q, j)) break;
          if (!triple && (d === "\n" || d === "\r")) break;
          if (isF && d === "{") {
            if (src[j + 1] === "{") { blank(code, j); blank(expr, j); blank(code, j + 1); blank(expr, j + 1); j += 2; continue; }
            depth = 1; blank(code, j); j++; continue; // expr keeps the brace
          }
          blank(code, j); blank(expr, j); j++;
          continue;
        }
        // Inside `{ … }` of an f-string: kept in expr, blanked in code.
        if (d === "{" || d === "[" || d === "(") depth++;
        else if (d === "}" || d === "]" || d === ")") { depth--; if (depth === 0) { blank(code, j); j++; continue; } }
        else if (!triple && (d === "\n" || d === "\r")) break;
        blank(code, j);
        j++;
      }
      const end = Math.min(n, j + (src.startsWith(q, j) ? q.length : 0));
      i = end;
      continue;
    }
    i++;
  }
  return { plain: plain.join(""), code: code.join(""), expr: expr.join("") };
}

/**
 * Logical lines: [start, end) ranges ending at a newline outside brackets that
 * is not continued by a backslash, or at a top-level ";". Read on `code`.
 */
export function logicalLines(code) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < code.length; i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if ((c === ")" || c === "]" || c === "}") && depth > 0) depth--;
    else if (c === "\n" && depth === 0) {
      let k = i - 1;
      if (code[k] === "\r") k--;
      if (code[k] === "\\") continue;
      out.push([start, i]);
      start = i + 1;
    } else if (c === ";" && depth === 0) { out.push([start, i]); start = i + 1; }
  }
  if (start < code.length) out.push([start, code.length]);
  return out;
}
