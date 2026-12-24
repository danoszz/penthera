/**
 * A small Python lexer for the sink scan (py-sinks.js). Same length out as in,
 * line breaks kept, so offsets and line numbers carry over:
 *
 *   plain  comments blanked, strings kept
 *   code   comments blanked, string contents blanked (quotes and prefixes kept)
 *   expr   like code, but the `{…}` expressions inside f-strings are kept, so
 *          request data interpolated into an f-string is still seen
 *
 * One forward pass. f- and t-string fields are read to their matching "}",
 * with the strings nested in them scanned the same way.
 */

const isIdentCh = (c) => c !== undefined && /[\w]/.test(c);
const PREFIX = /^(?:[rRbBuUfFtT]|[rR][bBfFtT]|[bBfFtT][rR])$/;

/**
 * The same text, same length, with "\n" as its only line break ("\r\n" stays).
 * Python ends a line at a bare "\r" too, so code after a comment that ends in
 * one runs. U+2028 and U+2029 end a line for a JavaScript pattern but not for
 * Python: they become spaces, or every `^` pattern would read to the real line
 * end from each of them (quadratic).
 */
export function oneLineBreak(text) {
  return /\r(?!\n)|[\u2028\u2029]/.test(text) ? text.replace(/\r(?!\n)/g, "\n").replace(/[\u2028\u2029]/g, " ") : text;
}

/**
 * Lex Python source. `unterminated` counts strings that never closed: valid
 * Python has none, so a caller treats any as "not read" (fail closed, the
 * blind review of round 2 found one f-string could hide the rest of a file).
 */
export function lexPy(src) {
  const n = src.length;
  const plain = src.split("");
  const code = src.split("");
  const expr = src.split("");
  const blank = (arr, i) => { if (arr[i] !== "\n" && arr[i] !== "\r") arr[i] = " "; };
  let unterminated = 0;
  const prefixAt = (i) => {
    let p = i;
    while (p > 0 && i - p < 2 && /[rRbBuUfFtT]/.test(src[p - 1])) p--;
    let prefix = src.slice(p, i);
    if (prefix && isIdentCh(src[p - 1])) prefix = "";
    if (prefix && !PREFIX.test(prefix)) prefix = "";
    return prefix;
  };
  /**
   * Scan the string whose quote is at i; returns the index after it. Inside an
   * f- or t-string field, code is kept in expr and nested strings are scanned
   * the same way (Python 3.12 allows the same quote there).
   */
  /** Read a field body from j (after its "{") to past its "}"; -1 if it never closes. */
  const field = (j, nest, triple = true) => {
    if (nest > 64) return -1; // nested past 64: unread (no deep recursion, N6)
    let depth = 1;
    let spec = false;
    while (j < n) {
      const e = src[j];
      if (spec) {
        if (e === "{") { blank(code, j); j = field(j + 1, nest + 1, triple); if (j < 0) return -1; continue; }
        // The field's "}" stays in expr, as its "{" did: brackets there must pair (final review).
        if (e === "}") { blank(code, j); return j + 1; }
        // A format spec in a one-quote string ends at the line (re-review s03).
        if (!triple && (e === "\n" || e === "\r")) return -1;
        blank(code, j); blank(expr, j); j++;
        continue;
      }
      if (e === "'" || e === '"') { const k = scan(j, nest + 1); for (let x = j; x < k; x++) blank(code, x); j = k; continue; }
      if (e === "#") { while (j < n && src[j] !== "\n") { blank(code, j); blank(expr, j); j++; } continue; }
      // At the field's top level ":" always starts the spec, ":=" too (a walrus needs parentheses
      // there: `{x:='}` is x with the spec `='`, blind review of the round-3 fixes, N4).
      if (e === ":" && depth === 1) { spec = true; blank(code, j); blank(expr, j); j++; continue; }
      if (e === "{" || e === "[" || e === "(") depth++;
      else if (e === "}" || e === "]" || e === ")") depth--;
      blank(code, j);
      j++;
      if (depth === 0) return j;
    }
    return -1;
  };
  const scan = (i, nest) => {
    // Nested past 64 levels: the rest of the file is counted as unread (no throw: what was read stays).
    if (nest > 64) { unterminated++; return n; }
    const c = src[i];
    const prefix = prefixAt(i);
    const isF = /[fFtT]/.test(prefix);
    const triple = src.startsWith(c.repeat(3), i);
    const q = triple ? c.repeat(3) : c;
    let j = i + q.length;
    while (j < n) {
      const d = src[j];
      if (d === "\\") {
        // In an f-string, `\{` still opens a field (the backslash is literal).
        if (isF && src[j + 1] === "{" ) { blank(code, j); blank(expr, j); j++; continue; }
        blank(code, j); blank(expr, j);
        if (j + 1 < n) { blank(code, j + 1); blank(expr, j + 1); }
        j += 2;
        continue;
      }
      if (src.startsWith(q, j)) return j + q.length;
      if (!triple && (d === "\n" || d === "\r")) { unterminated++; return j; }
      if (isF && d === "{") {
        if (src[j + 1] === "{") { blank(code, j); blank(expr, j); blank(code, j + 1); blank(expr, j + 1); j += 2; continue; }
        // A field: to its matching "}", brackets counted, nested strings scanned. After a top-level
        // ":" (not ":=") comes the format spec: text, where only "{…}" opens a nested field
        // (`{x:'^10}` has a quote as its fill character, blind review round 3, M5). A comment runs
        // to the line end; a line break is allowed (Python 3.12).
        blank(code, j);
        j = field(j + 1, nest, triple);
        if (j < 0) { unterminated++; return n; }
        continue;
      }
      blank(code, j); blank(expr, j);
      j++;
    }
    unterminated++;
    return n;
  };
  let i = 0;
  while (i < n) {
    const c = src[i];
    if (c === "#") {
      while (i < n && src[i] !== "\n" && src[i] !== "\r") { blank(plain, i); blank(code, i); blank(expr, i); i++; }
      continue;
    }
    if (c === "'" || c === '"') { i = scan(i, 0); continue; }
    i++;
  }
  return { plain: plain.join(""), code: code.join(""), expr: expr.join(""), unterminated };
}

/**
 * Logical lines: [start, end) ranges ending at a newline outside brackets that
 * is not continued by a backslash, or at a top-level ";". Read on `code`.
 */
export function logicalLines(code) {
  return [...eachLogicalLine(code)];
}

/** The same ranges one at a time, for a reader that keeps none (a file can be four million blank lines). */
export function* eachLogicalLine(code) {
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
      yield [start, i];
      start = i + 1;
    } else if (c === ";" && depth === 0) { yield [start, i]; start = i + 1; }
  }
  if (start < code.length) yield [start, code.length];
}
