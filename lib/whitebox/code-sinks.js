/**
 * Code-execution sinks in server code, with a taint-lite check for request
 * data reaching them.
 *
 * The route-scoped risky-pattern check (lib/attack-surface.js) only reads
 * files it recognizes as route handlers, so a sink in a helper module (DVNA's
 * core/appHandler.js) or behind an Express `routes/` folder that is not a
 * Next.js API root (Juice Shop) is never read. This pass reads every server
 * code file instead.
 *
 * Sinks:
 *   eval              eval(x), (0, eval)(x), globalThis.eval(x), and
 *                     new Function(...) with any non-literal argument (the
 *                     body is the last one); vm.runIn*Context /
 *                     vm.compileFunction / new vm.Script (node:vm is not a
 *                     security boundary)
 *   command-injection a shell command whose text contains request data:
 *                     child_process exec / execSync under any binding
 *                     (`cp.exec`, `child_process_1.exec`, `{ exec: run }`,
 *                     `promisify(exec)`, `(0, _child_process.exec)`),
 *                     shelljs exec, and spawn / execFile / execa with a
 *                     `shell` option or a `sh -c` command
 *
 * Taint-lite: request data (`req.body`, `req.query`, `req.params`,
 * `req.headers`, `req.cookies`, `req.file(s)`, also `request.` and
 * `ctx.request.`, and those fields destructured from `req` or from a
 * parameter typed `Request`) and every variable assigned from an expression
 * that uses it, function calls included, within one file. No call graph, no
 * scopes, no sanitizers: "likely" means "derived from the request", not
 * "exploitable".
 *
 * Library mode (lib/whitebox/library.js): the parameters of exported
 * functions are sources too, followed inside the function that receives them
 * and one helper call further (a named function in the same file).
 *
 * Confidence:
 *   likely     request data appears in the sink's arguments
 *   potential  eval or new Function with a non-literal argument of unknown
 *              origin (stored data, a helper's parameter); worth a look,
 *              often safe. In library mode: a shell command built from an
 *              exported function's parameter
 * Not reported: a vm call whose arguments are untainted (running a fixed
 * script in a context is how vm is meant to be used) and an exec whose
 * command is untainted (CLIs and build tools build shell commands from their
 * own constants all the time; eval of a non-constant is rare and worth a look).
 */
import { readdirSync, lstatSync, statSync, realpathSync, existsSync } from "node:fs";
import { readRepoFile } from "../fs-safe.js";
import { isUtf16, UTF16_REASON } from "../text-encoding.js";
import { join, relative, resolve, sep } from "node:path";
import { lexJs, stripComments, maskStrings, matchBracket, splitTopLevel, bracketPairs } from "./js-lex.js";
import { librarySources, LIBRARY_SKIP } from "./library.js";
import { REQUEST_SOURCE, VM_MODULE, VM_METHODS } from "./sink-names.js";
import { urlSinks } from "./url-sinks.js";
import { lineIndex, mentions } from "../linear-text.js";
import { narrower, lineVetoer } from "./narrowing.js";
import { findPySinks, PY_SEVERITY } from "./py-sinks.js";
import { nextAt, positionsOf } from "./spans.js";

// Python since E23 (2.6): py-sinks.js reads it.
const CODE_EXT = /\.(?:js|ts|mjs|cjs|jsx|tsx|py)$/;
// Not server code an attacker can reach: dependencies, build output, tests,
// browser assets, build tooling.
const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", ".next", "coverage", "vendor",
  "test", "tests", "__tests__", "spec", "e2e", "cypress", "fixtures", "__mocks__",
  "public", "static", "assets", "scripts",
  // Python environments and caches: installed packages, not the project's code.
  "venv", ".venv", "site-packages", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
]);
// Next.js App Router route files are read by the route-scoped check already.
const SKIP_FILES = /\.(?:spec|test)\.[cm]?[jt]sx?$|\.min\.js$|^(?:gruntfile|gulpfile)\.[cm]?js$|\.config\.[cm]?[jt]s$|^test_\w*\.py$|_test\.py$|^conftest\.py$/i;
// A server file is read and analysed whole, up to READ_MAX_BYTES; a larger one
// is not read, and the run is incomplete (exit 2). Whole reads leave no piece
// edges for context to fall through (Vercel Security Review K, 2.3.2).
// Measured, worst content (a file of eval(x) lines, of a = req.body lines, one
// whitespace line), hits kept compact: 12 MiB peaks at 455 MB, 14 MiB at 508 MB,
// 16 MiB at 589 MB; the budget is 512 MB. Time sets the cap lower: a crafted
// file costs about 0.11 s per MiB per kind of content on Node 22 (linear:
// 1.5, 3, 6 and 12 MiB measured), and 12 MiB of three kinds overran a 20 s CI
// test on the slower Node 22 runner. At 4 MiB the worst case takes a few
// seconds there. Before 2.3.2, files over 512 KB were skipped.
const READ_MAX_BYTES = 4 * 1024 * 1024;
// The lines a finding names (describeHit, slice(0, 5)).
const FIRST_HITS = 5;
// Lines this long that hold most of a file mean minified or bundled code, not
// a source file. One long line (a generated parser table, an inlined data
// blob) in an otherwise ordinary file does not.
const MAX_LINE = 5000;
/**
 * Minified or bundled? Measured on the lexed text with comments blanked
 * (lexJs `plain`), so one long comment line can't make a file with an eval in
 * it read as minified and skip the whole file (Fact-checker, 2.3.2).
 */
// JavaScript's whitespace (what \s matches), by code point.
const isWhite = (c) => c === 32 || (c >= 9 && c <= 13) || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a)
  || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;

/** How many characters of `l` are not whitespace. A loop: l.match(/\s/g) built one string per space (892 MB peak on a 16 MiB line). */
function solidLength(l) {
  let n = 0;
  for (let k = 0; k < l.length; k++) if (!isWhite(l.charCodeAt(k))) n++;
  return n;
}

const minified = (plain) => {
  let long = 0;
  let total = 0;
  // CR, CRLF, U+2028 and U+2029 end a line too: a file with only those was one
  // long "line" and read as minified.
  for (const l of plain.split(/\r\n|[\n\r\u2028\u2029]/)) {
    // A line is long by the characters in it that are not whitespace, and its
    // weight in `long` is that count; `total` keeps every character of the
    // trimmed line. So spaces padded inside a line can only make a file look
    // less minified, never more (a padded line with an eval read as minified,
    // Fact-checker 2.3.2).
    const solid = solidLength(l);
    total += l.trim().length;
    if (solid > MAX_LINE) long += solid;
  }
  return total > 0 && long > total / 2;
};
// Own code and generated output (isSinkLateDir) are each read up to this many files.
const MAX_FILES = 5000;
export const SINK_MAX_FILES = MAX_FILES;

// Request data: the shared table (sink-names.js), so the route records and this scan agree.
const SOURCE = new RegExp(REQUEST_SOURCE);
const REQUEST_FIELDS = new Set(["body", "query", "params", "headers", "cookies", "file", "files"]);

// eval: `args` says which arguments make the call dynamic.
const EVAL_SINKS = [
  // `eval?.(x)` too (Mythos A6); `eval.call(null, x)` and `eval.apply` read every argument.
  { call: "eval", re: /(?<![\w.$])eval\s*(?:\?\.\s*)?\(|\(\s*0\s*,\s*eval\s*\)\s*\(|\b(?:globalThis|global|window|self)\.eval\s*(?:\?\.\s*)?\(/g, args: "first" },
  { call: "eval", re: /(?<![\w.$])eval\s*\.\s*(?:call|apply)\s*\(/g, args: "all" },
  { call: "new Function", re: /\bnew\s+Function\s*\(/g, args: "all" },
  // `Function(x)()` builds a function without `new` (Mythos A6).
  { call: "Function", re: /(?<![\w.$])(?<!\bnew\s{1,8})Function\s*\(/g, args: "all" },
  { call: "vm", re: /\bvm\.(?:runInContext|runInNewContext|runInThisContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(/g, args: null },
  { call: "vm", re: /\brequire\s*\(\s*["'](?:node:)?vm["']\s*\)\s*\.\s*(?:runInContext|runInNewContext|runInThisContext|compileFunction)\s*\(/g, args: null },
];

const SEVERITY = { eval: "high", "command-injection": "critical", "sql-injection": "high", "path-traversal": "high", ssrf: "high", "open-redirect": "medium" };
// Library findings need a caller to pass untrusted input: one step below an app finding.
const LIBRARY_SEVERITY = { parameter: "high", "runs-argument": "medium" };

// Next.js build output under another name (`.next-dev`, `.next-3002`, set by distDir).
const NEXT_BUILD = /^\.next(?:$|[-_.])/;

/** Is this folder one the sink walk does not enter? `ignoredDirs` holds the absolute paths git ignores. */
export function isSinkSkipDir(name, full, ignoredDirs) {
  return SKIP_DIRS.has(name) || NEXT_BUILD.test(name) || Boolean(ignoredDirs?.has(full));
}

/** Does the sink walk read a file of this name and size? "examined", "too-large" or null. */
export function sinkFileStatus(name, size) {
  if (!CODE_EXT.test(name) || SKIP_FILES.test(name)) return null;
  return size > READ_MAX_BYTES ? "too-large" : "examined";
}

// A static export or a built Storybook next to a project's package.json (as in lib/fix/util.js).
const ROOT_OUTPUT = new Set(["out", "storybook-static"]);

/** Generated output: it has its own file limit, so it never pushes a project's own code past the limit. */
export function isSinkLateDir(name, parent) {
  return ROOT_OUTPUT.has(name) && existsSync(join(parent, "package.json"));
}

// Every code file, sorted as the Coverage walk is. Files in generated output go to `late`:
// scanCodeSinks reads up to MAX_FILES of each list, and names what is past it.
function walk(dir, files, root, allow, ignoredDirs, late = [], unread = [], seen = new Set()) {
  if (!existsSync(dir) || (dir !== root && existsSync(join(dir, ".git")))) return files;
  let realRoot = root;
  try { realRoot = realpathSync(root); } catch { /* keep as given */ }
  try { seen.add(realpathSync(dir)); } catch { /* keep going */ }
  let entries;
  try { entries = readdirSync(dir).sort(); } catch (e) { unread.push({ path: dir, reason: `the folder could not be listed (${e.code || e.message})` }); return files; }
  for (const entry of entries) {
    const full = join(dir, entry);
    if (isSinkSkipDir(entry, full, ignoredDirs) && !(dir === root && allow.includes(entry))) continue;
    let st;
    try { st = lstatSync(full); } catch { continue; } // gone since the listing
    if (st.isSymbolicLink()) {
      // A link that stays in the project is read (a file) or walked once (a
      // folder); one that leaves it or leads nowhere is named, never silent.
      let target = null;
      try { target = realpathSync(full); } catch { /* broken */ }
      const inside = target && (target === realRoot || target.startsWith(realRoot + sep));
      let tst = null;
      if (target) { try { tst = statSync(full); } catch { /* raced */ } }
      if (tst?.isDirectory()) {
        if (!inside) unread.push({ path: full, reason: "it is a linked folder outside the project" });
        else if (!seen.has(target)) walk(full, files, root, allow, ignoredDirs, late, unread, seen);
      } else if (sinkFileStatus(entry, 0)) {
        if (!target) unread.push({ path: full, reason: "it is a link to nothing" });
        else if (!inside) unread.push({ path: full, reason: "it resolves outside the project folder" });
        else files.push(full);
      }
      continue;
    }
    if (st.isDirectory()) walk(full, isSinkLateDir(entry, dir) ? late : files, root, allow, ignoredDirs, late, unread, seen);
    else if (!st.isFile()) {
      // A FIFO or a device with a code file's name: never read, never silent.
      if (sinkFileStatus(entry, 0)) unread.push({ path: full, reason: "it is not a regular file (a FIFO, a socket or a device)" });
    } else {
      const status = sinkFileStatus(entry, st.size);
      if (status === "too-large") unread.push({ path: full, reason: `it is over the ${READ_MAX_BYTES / 1024 / 1024} MiB limit` });
      else if (status === "examined") files.push(full);
    }
  }
  return files;
}

export { stripComments, maskStrings };

// One string literal without interpolation, or a number: nothing dynamic.
const LITERAL_ARG = /^\s*(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`[^`$]*`|\d+(?:\.\d+)?)\s*$/;

const PLAIN_NAME = /^[A-Za-z_$][\w$]*$/;

const SOURCE_G = new RegExp(SOURCE.source, "g");
const IDENT_G = /(?<![\w$.])[A-Za-z_$][\w$]*/g; // as linear-text's mentions() reads names
// A declaration (`a = …`, `const a = …`) up to its value. The name starts at an
// identifier boundary: without the lookbehind every position inside a long run
// of letters rescanned the run (quadratic: about 160 s on one 600 KB line).
const DECL = /(?:\b(?:const|let|var)\s+)?(?<![\w$])([A-Za-z_$][\w$]*)\s*=(?![=>])\s*/g;
const isStatementEnd = (c) => c === ";" || c === "\n";
// A TypeScript annotation between the name and "=": bounded, and the type may not hold "=".
const DECL_TYPED = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*:[^=;\n]{1,200}?=(?![=>])\s*/g;
/** Does `before` end inside a TypeScript annotation, `const name: …`, with no "=", ";" or line end since? Linear. */
function typeBefore(before) {
  const cut = Math.max(before.lastIndexOf("="), before.lastIndexOf(";"), before.lastIndexOf("\n"));
  const tail = before.slice(cut + 1);
  // `let a: number, b = req.query.cmd`: the name after the comma is a variable, not a type (blind review F1).
  // Any comma keeps the match: tainting a type name is harmless, losing a variable is not.
  if (tail.includes(",")) return false;
  return /(?<![\w$.])(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*:/.test(tail);
}
const FOR_OF = /\bfor\s*\(\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s+(?:of|in)\s+/g;
const MUTATOR = /(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*(?:push|unshift|splice)\s*\(/g;
const NEST_PARAM = /@(?:Body|Query|Param|Headers|Req|Request|Cookies|Cookie|UploadedFiles?|Ip|HostParam|Session|RawBody)\s*\([^()\n]{0,200}\)\s*([A-Za-z_$][\w$]*)/g;

// A "use server" directive: the file's first statement (comments allowed before it), or
// a function body's first statement. Text elsewhere (`["use client", "use server"]`) is not one.
/**
 * Does the text start with a "use server" directive, after whitespace and comments?
 * A loop, not a regex: `(?:\s|\/\*[\s\S]*?\*\/)*` backtracked exponentially on
 * `/*` and many `*//*` (CodeQL on PR 338).
 */
function fileDirective(text) {
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    // Every ECMAScript whitespace and line terminator, as the old `\s` read them
    // (Vercel 01M81EXARANE7RZ654FWBJK5AY: a vertical tab or a no-break space hid the directive).
    if (isWhite(c.charCodeAt(0)) || c === "\uFEFF" || c === "\u2028" || c === "\u2029") { i++; continue; }
    if (text.startsWith("//", i)) { const e = text.indexOf("\n", i); if (e === -1) return false; i = e + 1; continue; }
    if (text.startsWith("/*", i)) { const e = text.indexOf("*/", i + 2); if (e === -1) return false; i = e + 2; continue; }
    break;
  }
  return /^["']use server["']/.test(text.slice(i, i + 12));
}
const BODY_DIRECTIVE = /^\s*\{\s*["']use server["']/;
const ASYNC_HEAD = /\basync\s+function\b(?:\s*\*)?(?:\s*[\w$]+)?\s*\(|\basync\s*(?:<[^<>()]{0,100}>\s*)?\(|\basync\s+([A-Za-z_$][\w$]*)\s*=>/g;
// What comes right before an async head that makes it exported, read back at most 160 characters.
const EXPORTED_BEFORE = /\bexport\s+(?:default\s+)?$|\bexport\s+(?:const|let|var)\s+[\w$]+\s*=\s*$/;
const IDENT_IN = /[A-Za-z_$][\w$]*/g;
/** Every name a parameter binds: `cmd`, `{ cmd = 'ls' }`, `{ a: { cmd } }`, `[cmd]`, `...rest`. */
function boundNames(param, out) {
  // Default values are not bindings: drop each `= …` up to the next `,`, `}` or `]` at this depth.
  let text = "", depth = 0, skipping = false;
  for (const c of param) {
    if (skipping) {
      if (c === "(" || c === "[" || c === "{") depth++;
      else if ((c === ")" || c === "]" || c === "}") && depth > 0) depth--;
      else if ((c === "," || c === "}" || c === "]") && depth === 0) { skipping = false; text += c; }
      continue;
    }
    if (c === "=") { skipping = true; depth = 0; continue; }
    text += c;
  }
  // A key before `:` renames; the name after it is the binding. Type annotations of a
  // plain parameter (`cmd: string`) come after the name, so take the first name there.
  if (!/^[{[]/.test(text.trim())) { const m = /[A-Za-z_$][\w$]*/.exec(text.replace(/^\s*\.\.\./, "")); if (m) out.push(m[0]); return; }
  for (const m of text.matchAll(IDENT_IN)) {
    const after = text.slice(m.index + m[0].length).trimStart();
    if (!after.startsWith(":")) out.push(m[0]);
  }
}
const isIdent = (c) => c !== undefined && /[\w$]/.test(c);
/**
 * The name of the async function whose head runs from `start` to `open` (its "("): the name
 * after `function` in the head, else the `const|let|var NAME =` right before it. Read with
 * plain scans, not an unanchored regex, which retried a long `a$b$c…` name at every `$`
 * (Vercel 01M81PPS3Q3GW2HR57T14PPTQT).
 */
function actionName(code, start, open) {
  const head = code.slice(start, open);
  const ws = (c) => c !== undefined && isWhite(c.charCodeAt(0));
  // `function` only as the keyword right after `async` (not inside `functionInput`: Vercel
  // 01M81RZZQFCM68A8X7NV94YPG9), with every ECMAScript whitespace between tokens, CR included
  // (Vercel 01M81RZQ16Z9XGZVZ2PQESBMAJ).
  let i = 5; // after "async"
  while (i < head.length && ws(head[i])) i++;
  if (head.startsWith("function", i) && !isIdent(head[i + 8])) {
    i += 8;
    while (i < head.length && (ws(head[i]) || head[i] === "*")) i++;
    const s0 = i;
    while (i < head.length && isIdent(head[i])) i++;
    if (i > s0) return head.slice(s0, i);
    // An anonymous `async function (…)`: fall through to the `const NAME =` before it
    // (Vercel 01M81SNXHRNE138QYR6NS8ZYG1).
  }
  // `const NAME = async …`: back over spaces, `=`, spaces, the name, spaces, the keyword.
  let k = start;
  // No cap: each head reads back only its own name and the blanks around it, which no other
  // head shares, so the work over a file stays linear.
  const back = (pred) => { while (k > 0 && pred(code[k - 1])) k--; };
  const blank = (c) => c !== undefined && isWhite(c.charCodeAt(0));
  back(blank);
  if (code[k - 1] !== "=") return "";
  k--;
  back(blank);
  const end = k;
  back(isIdent);
  const name = code.slice(k, end);
  back(blank);
  const kw = /(?:^|[^\w$])(const|let|var)$/.exec(code.slice(Math.max(0, k - 6), k));
  if (!kw) return "";
  // Exported when `export` comes right before the keyword (the name may be any length).
  k -= kw[1].length;
  back(blank);
  actionName.exportedConst = code.slice(Math.max(0, k - 6), k) === "export" || code.slice(Math.max(0, k - 7), k) === " export";
  return name;
}

/**
 * The parameter names of Server Actions (Mythos A4): exported async functions in a file
 * whose first statement is "use server" (also `export { run }` and `export default`), and
 * async functions whose own body starts with an inline "use server". Other async helpers in
 * the file are not actions, so their parameters are not request data (blind review, batch 4).
 */
function serverActionParams(src, code) {
  const out = [];
  const fileLevel = fileDirective(src.slice(0, 4096));
  if (!fileLevel && !src.includes("use server")) return out;
  const listed = new Set();
  if (fileLevel) for (const m of code.matchAll(/\bexport\s*\{([^}]{0,4000})\}/g)) for (const part of m[1].split(",")) { const n = part.trim().split(/\s+/)[0]; if (n) listed.add(n); }
  let pairs = null;
  // One cumulative budget for every parameter list read: async functions nested in parameter
  // defaults made each level read the lists inside it again (Vercel 01M81ESZCYAEMCJSCSNMECYFWW).
  // Past it the rest is not read and the file is marked incomplete.
  let left = 4 * code.length + (1 << 20);
  for (const m of code.matchAll(ASYNC_HEAD)) {
    const before = code.slice(Math.max(0, m.index - 160), m.index);
    actionName.exportedConst = false;
    const name = actionName(code, m.index, m.index + m[0].length - 1);
    const exported = EXPORTED_BEFORE.test(before) || actionName.exportedConst || (name && listed.has(name));
    if (m[1]) {
      // `async cmd =>`: no body brace to hold an inline directive before the arrow; exported only.
      if (fileLevel && exported) out.push(m[1]);
      continue;
    }
    const open = m.index + m[0].length - 1;
    const close = (pairs ||= bracketPairs(code))(open);
    if (close === -1) continue;
    let inline = false;
    if (!(fileLevel && exported)) {
      // The body's first statement: after `)`, an optional return type and `=>`, the `{`.
      const after = src.slice(close + 1, close + 1 + 400).replace(/^\s*:[^{=]{0,200}/, "").replace(/^\s*=>/, "");
      inline = BODY_DIRECTIVE.test(after);
      if (!inline) continue;
    }
    left -= close - open;
    if (left < 0) { out.cut = true; break; }
    for (const part of splitTopLevel(code.slice(open + 1, close), src.slice(open + 1, close))) boundNames(part, out);
  }
  return out;
}

/**
 * Variables that hold request data, followed through assignments in this file.
 *
 * One linear pass, no caps (Vercel, checklist row 1): a value was read only
 * 300 characters deep, a destructured list only 300, and taint followed only
 * 6 rounds, so padding a value or a list, or a chain of 7 assignments written
 * bottom-up, dropped the taint without a word. Now each value is the rest of
 * its statement (to ";" or a line end), read as a region: the text up to the
 * next value in the same statement, plus that value (so `a = b = req.body`
 * costs each character once). A region is tainted when it holds request data
 * or a tainted name; it taints the names assigned from it, and the region
 * before it in the statement. Taint spreads by a breadth-first walk, as far
 * as it goes.
 * @param {string} src  the text (comments blanked, strings kept)
 * @param {string} [code]  the same text with strings masked, for brace matching
 */
export function taintedNames(src, code = lexJs(src).code) {
  const names = new Set();
  const lists = braceLists(src, code);
  const fieldsOf = (list) => {
    for (const part of list.split(",")) {
      const field = part.split(/[:=]/)[0].trim();
      const name = part.split("=")[0].split(":").pop().trim();
      if (REQUEST_FIELDS.has(field) && PLAIN_NAME.test(name)) names.add(name);
    }
  };
  // `({ body, query }: Request, res) =>` and `const { body } = req`
  for (const m of src.matchAll(/\(\s*\{/g)) {
    const l = lists.get(m.index + m[0].length - 1);
    if (l && matchAt(String.raw`\s*:\s*(?:express\.)?Request\b`, src, l.after)) fieldsOf(lists.list(l));
  }
  // Values: where each starts, and the names assigned from it.
  const values = [];
  for (const m of src.matchAll(/\b(?:const|let|var)\s*\{/g)) {
    const l = lists.get(m.index + m[0].length - 1);
    if (!l) continue;
    if (matchAt(String.raw`\s*=\s*(?:req|request|ctx\.request)\s*[;\n]`, src, l.after)) fieldsOf(lists.list(l));
    const eq = matchAt(String.raw`\s*=\s*`, src, l.after);
    if (!eq) continue;
    const targets = [];
    for (const part of lists.top(l).split(",")) {
      const name = part.split("=")[0].split(":").pop().trim().replace(/^\.\.\./, "");
      if (PLAIN_NAME.test(name)) targets.push(name);
    }
    values.push({ v: l.after + eq[0].length, targets });
  }
  for (const m of src.matchAll(DECL)) {
    // `const data: string = …` read as an assignment to `string`: a type, not a variable
    // (DECL_TYPED below takes `data`). A type name as a target tainted every `x: string`.
    if (typeBefore(src.slice(Math.max(0, m.index - 200), m.index))) continue;
    values.push({ v: m.index + m[0].length, targets: [m[1]] });
  }
  // E23 (2.6): `const x: string = …`, `const [a, b] = …`, `for (const t of …)` and `list.push(…)`.
  for (const m of src.matchAll(DECL_TYPED)) values.push({ v: m.index + m[0].length, targets: [m[1]] });
  let sq = null;
  for (const m of src.matchAll(/\b(?:const|let|var)\s*\[/g)) {
    const open = m.index + m[0].length - 1;
    const close = (sq ||= bracketPairs(code))(open);
    if (close === -1 || code[close] !== "]") continue;
    const eq = matchAt(String.raw`\s*=(?![=>])\s*`, src, close + 1);
    if (!eq) continue;
    const targets = [];
    // A pattern inside another one's brackets is read again with it, so the text is charged to the
    // file's budget; past it the run is incomplete.
    if (!lists.spend(close - open)) break;
    for (const part of src.slice(open + 1, close).split(",")) {
      const name = part.split("=")[0].trim().replace(/^\.\.\./, "");
      if (PLAIN_NAME.test(name)) targets.push(name);
    }
    values.push({ v: close + 1 + eq[0].length, targets });
  }
  for (const m of src.matchAll(FOR_OF)) values.push({ v: m.index + m[0].length, targets: [m[1]] });
  for (const m of src.matchAll(MUTATOR)) values.push({ v: m.index + m[0].length, targets: [m[1]] });
  // NestJS: a parameter with a request decorator (`@Body() dto`, `@Headers("x") ua`) holds request data.
  for (const m of src.matchAll(NEST_PARAM)) names.add(m[1]);
  // A value is at least one character before its statement ends.
  const live = values.filter((x) => x.v < src.length && !isStatementEnd(src[x.v])).sort((x, y) => x.v - y.v);
  // Merge values that start at the same place, then find each one's statement end, in one forward sweep.
  const regions = [];
  for (const x of live) {
    const last = regions[regions.length - 1];
    if (last && last.v === x.v) last.targets.push(...x.targets);
    else regions.push({ v: x.v, targets: [...x.targets], end: 0, tainted: false, prev: -1 });
  }
  // A line break inside a template literal does not end the statement: a multi-line SQL
  // template's `${req.query.id}` taints its name (E23, blind review round 3). Only adds taint.
  let tpl = null;
  const inTemplate = (i) => {
    if (!tpl) {
      tpl = new Uint8Array(code.length + 1);
      let open = false;
      for (let k = 0; k < code.length; k++) { if (code[k] === "`") open = !open; else if (open) tpl[k] = 1; }
    }
    return tpl[i] === 1;
  };
  let e = 0;
  for (const r of regions) {
    if (e < r.v) { e = r.v; while (e < src.length && !(isStatementEnd(src[e]) && !(src[e] === "\n" && inTemplate(e)))) e++; }
    r.end = e;
  }
  // A region runs to the next value in its statement, or the statement's end.
  for (let i = 0; i < regions.length; i++) {
    const n = regions[i + 1];
    if (n && n.v < regions[i].end) { n.prev = i; regions[i].stop = n.v; } else regions[i].stop = regions[i].end;
  }
  // Which region a position falls in, for positions in increasing order (a sweep).
  const sweep = () => {
    let k = 0;
    return (p) => {
      while (k < regions.length && regions[k].stop <= p) k++;
      return k < regions.length && regions[k].v <= p ? k : -1;
    };
  };
  const byName = new Map();
  const queue = [];
  const taint = (i) => { if (i !== -1 && !regions[i].tainted) { regions[i].tainted = true; queue.push(i); } };
  const regionOfIdent = sweep();
  for (const m of src.matchAll(IDENT_G)) {
    const i = regionOfIdent(m.index);
    if (i === -1) continue;
    let list = byName.get(m[0]);
    if (!list) byName.set(m[0], (list = []));
    if (list[list.length - 1] !== i) list.push(i);
  }
  const regionOfSource = sweep();
  for (const m of src.matchAll(SOURCE_G)) taint(regionOfSource(m.index));
  const doneNames = new Set();
  const taintName = (name) => {
    names.add(name);
    if (doneNames.has(name)) return;
    doneNames.add(name);
    for (const i of byName.get(name) || []) taint(i);
  };
  // A Server Action's arguments come from whoever calls it (Mythos A4): in a
  // "use server" file, the parameters of exported async functions are request data.
  const actionParams = serverActionParams(src, code);
  if (actionParams.cut) names.cut = true;
  for (const name of actionParams) names.add(name);
  for (const name of [...names]) taintName(name);
  for (let k = 0; k < queue.length; k++) {
    const r = regions[queue[k]];
    for (const t of r.targets) taintName(t);
    taint(r.prev);
  }
  return names;
}

const SHELL_FNS = new Set(["exec", "execSync"]);
const SPAWN_FNS = new Set(["spawn", "spawnSync", "execFile", "execFileSync"]);
const CP_MOD = String.raw`['"\x60](?:node:)?child_process['"\x60]|['"\x60]mz/child_process['"\x60]`;
const SHELLJS_MOD = String.raw`['"\x60]shelljs['"\x60]`;
const EXECA_MOD = String.raw`['"\x60]execa['"\x60]`;
const XSPAWN_MOD = String.raw`['"\x60]cross-spawn['"\x60]`;
// require('m'), possibly wrapped by a module-interop helper: __importStar(require('m')).
// The helper's name starts at a name boundary: without the lookbehind, every
// position inside a long run of name characters (a long string literal or
// name) restarted it and rescanned the run, quadratic (hours at 4 MiB,
// Reviewer and Red Team, 2.3.2).
// The wrapper's ")" is `(?:\s*\))?`, not `\s*\)?`: two runs of \s* next to each
// other (here and in a pattern that follows with \s*) traded a long run of
// blank space between them, quadratic.
const req = (mod) => String.raw`(?:(?<![\w$.])[\w$.]+\(\s*)?require\s*\(\s*(?:${mod})\s*\)(?:\s*\))?`;
// The member step after require(...): `.exec`, `?.exec`, `["exec"]` or `?.["exec"]`.
const MEMBER = (names) => String.raw`(?:\s*\??\.\s*(?:${names})\b|\s*(?:\?\.\s*)?\[\s*['"\x60](?:${names})['"\x60]\s*\])`;
// require("child_process").exec as a whole value.
const REQUIRED_EXEC = new RegExp(String.raw`^${req(CP_MOD)}${MEMBER("exec|execSync")}$`);
/**
 * `name` is `obj.method` or `obj.default.method` with obj in `objs` and method
 * in `methods`. whole: the name is exactly that; otherwise it may also end in
 * it (`x.cp.exec`, as \bcp\.exec matched). Split on dots, no pattern.
 */
function memberOf(name, objs, methods, whole = false) {
  if (!objs.size) return false;
  const parts = name.split(".");
  if (parts.length < 2 || !methods.has(parts.pop())) return false;
  if (parts.length >= 2 && parts.at(-1) === "default" && objs.has(parts.at(-2)) && (!whole || parts.length === 2)) return true;
  return objs.has(parts.at(-1)) && (!whole || parts.length === 1);
}
// Compiled patterns, shared across files (matchAll copies a regex, so reuse is safe).
const RX = new Map();
const rx = (pattern, flags = "g") => {
  const key = flags + "/" + pattern;
  let re = RX.get(key);
  if (!re) {
    if (RX.size > 500) RX.clear();
    re = new RegExp(pattern, flags);
    RX.set(key, re);
  }
  return re;
};
/** Does `pattern` match `src` exactly at `at`? (sticky; the match, or null) */
const matchAt = (pattern, src, at) => { const re = rx(pattern, "y"); re.lastIndex = at; return re.exec(src); };

/**
 * The brace lists of a file, `{ … }`, read whole with their matching "}"
 * (bracketPairs over the lexed code, so a brace in a string or comment is
 * not one). No length cap: a `{0,N}` bound dropped a padded
 * `import { …, exec as runTask } from "child_process"` without a word, and a
 * cap must never drop silently (Vercel U, checklist row 1). Linear: one pass
 * for the pairs, and each list is sliced once.
 */
// One map per file, shared by every caller, so the budget below is the file's.
let braceCache = null;
function braceLists(src, code) {
  if (braceCache && braceCache.src === src && braceCache.code === code) return braceCache.at;
  const closeOf = bracketPairs(code);
  const at = new Map();
  // Offsets only: a list's text and its top-level text are built on first use
  // and charged to the file's work budget; past it they are empty and
  // `at.over` makes the run incomplete (Vercel, PR 281).
  for (let i = code.indexOf("{"); i !== -1; i = code.indexOf("{", i + 1)) {
    const close = closeOf(i);
    if (close !== -1 && code[close] === "}") at.set(i, { open: i, close, after: close + 1 });
  }
  const limit = 8 * code.length + (1 << 20);
  let work = 0;
  at.over = false;
  const spend = at.spend = (n) => { work += n; if (work > limit) at.over = true; return !at.over; };
  let opens = null;
  // The list's text, whole.
  at.list = (l) => (l.text ??= spend(l.close - l.open) ? src.slice(l.open + 1, l.close) : "");
  // The list with each nested `{...}` collapsed to `{}`: every character is in one
  // list's top text, so splitting nested object literals is linear.
  at.top = (l) => {
    if (l.top !== undefined) return l.top;
    let out = "", seg = l.open + 1;
    // The next "{" by binary search: a search from every list ran on to the file's last one.
    opens ||= positionsOf(code, "{");
    for (let i = nextAt(opens, l.open + 1); i !== -1 && i < l.close; i = nextAt(opens, i + 1)) {
      const j = closeOf(i);
      if (j === -1 || j > l.close) break;
      out += src.slice(seg, i) + "{}";
      seg = j + 1;
      i = j;
    }
    out += src.slice(seg, l.close);
    return (l.top = spend(out.length + 1) ? out : "");
  };
  braceCache = { src, code, at };
  return at;
}

/**
 * How this file binds the functions that run shell commands: module objects
 * (`const cp = require('child_process')`), functions (`const { exec: run } =
 * ...`, `const run = promisify(cp.exec)`), shelljs and execa.
 */
export function commandBindings(src, code) {
  const live = (i) => code[i] === src[i];
  const b = { cpObj: new Set(), shellFn: new Set(), spawnFn: new Set(), shellObj: new Set() };
  const each = (re, fn) => { for (const m of src.matchAll(re)) if (live(m.index)) fn(m); };
  const bindDestructured = (list, mod) => {
    for (const part of list.split(",")) {
      const [orig, local = orig] = part.split(/:|\bas\b/).map((x) => x.trim());
      if (!/^[\w$]+$/.test(local || "")) continue;
      if (mod === "cp" && SHELL_FNS.has(orig)) b.shellFn.add(local);
      if (mod === "cp" && SPAWN_FNS.has(orig)) b.spawnFn.add(local);
      if (mod === "shelljs" && orig === "exec") b.shellFn.add(local);
      if (mod === "execa" && /^execa(?:Sync)?$/.test(orig)) b.spawnFn.add(local);
    }
  };
  const lists = braceLists(src, code);
  // The brace list whose "{" ends the match m, or null.
  const listEnding = (m) => lists.get(m.index + m[0].length - 1) || null;
  for (const [mod, re] of [["cp", CP_MOD], ["shelljs", SHELLJS_MOD], ["execa", EXECA_MOD], ["xspawn", XSPAWN_MOD]]) {
    const objects = mod === "cp" ? b.cpObj : mod === "shelljs" ? b.shellObj : b.spawnFn;
    each(rx(String.raw`(?<![\w$.])([\w$]+)\s*=\s*${req(re)}\s*(?=[;,\n)]|$)`), (m) => objects.add(m[1]));
    each(rx(String.raw`\bimport\s+\*\s+as\s+([\w$]+)\s+from\s+(?:${re})`), (m) => objects.add(m[1]));
    each(rx(String.raw`\bimport\s+([\w$]+)\s+from\s*(?:${re})`), (m) => objects.add(m[1]));
    // import cp, { exec as run } from "child_process": the list read whole.
    each(rx(String.raw`\bimport\s+([\w$]+)\s*,\s*\{`), (m) => {
      const l = listEnding(m);
      if (l && matchAt(String.raw`\s*from\s*(?:${re})`, src, l.after)) { objects.add(m[1]); bindDestructured(lists.list(l), mod); }
    });
    each(rx(String.raw`\bimport\s+([\w$]+)\s*=\s*require\s*\(\s*(?:${re})\s*\)`), (m) => objects.add(m[1]));
    each(rx(String.raw`\bimport\s*\{`), (m) => {
      const l = listEnding(m);
      if (l && matchAt(String.raw`\s*from\s*(?:${re})`, src, l.after)) bindDestructured(lists.list(l), mod);
    });
    // const { exec: run } = require("child_process")
    for (const l of lists.values()) if (live(l.open) && matchAt(String.raw`\s*=\s*${req(re)}`, src, l.after)) bindDestructured(lists.list(l), mod);
  }
  // execa and cross-spawn export a spawn-like default; shelljs and child_process do not.
  // Destructuring from a bound module object, and members taken off it.
  const size = () => b.cpObj.size + b.shellFn.size + b.spawnFn.size + b.shellObj.size;
  for (let round = 0, before = -1; round < 3 && size() !== before; round++) {
    before = size();
    // Names bound so far are looked up in a Set after one fixed pattern: a
    // pattern with the names spelled out as an alternation tried every name at
    // every position (Vercel Security Review, 2.3.2).
    const objs = new Set(b.cpObj);
    const shells = new Set(b.shellObj);
    if (objs.size) {
      for (const l of lists.values()) {
        const m = live(l.open) && matchAt(String.raw`\s*=\s*([\w$]+)\s*[;\n]`, src, l.after);
        if (m && objs.has(m[1])) bindDestructured(lists.list(l), "cp");
      }
      each(rx(String.raw`(?<![\w$.])([\w$]+)\s*=\s*([\w$]+)(?:\.default)?\.([\w$]+)\b`), (m) => {
        if (!objs.has(m[2])) return;
        if (SHELL_FNS.has(m[3])) b.shellFn.add(m[1]); else if (SPAWN_FNS.has(m[3])) b.spawnFn.add(m[1]);
      });
    }
    each(rx(String.raw`(?<![\w$.])([\w$]+)\s*=\s*${req(CP_MOD)}(?:\s*\??\.\s*([\w$]+)\b|\s*(?:\?\.\s*)?\[\s*['"\x60]([\w$]+)['"\x60]\s*\])`), (m) => {
      const fn = m[2] ?? m[3];
      if (SHELL_FNS.has(fn)) b.shellFn.add(m[1]); else if (SPAWN_FNS.has(fn)) b.spawnFn.add(m[1]);
    });
    if (shells.size) each(rx(String.raw`(?<![\w$.])([\w$]+)\s*=\s*([\w$]+)\.exec\b`), (m) => { if (shells.has(m[2])) b.shellFn.add(m[1]); });
    // const run = promisify(exec) / util.promisify(cp.exec) / promisify(require('child_process').exec)
    // A reference to a shell function: a bound name, `cp.exec` /
    // `cp.default.exec` on a bound module object, or require("child_process").exec.
    const fnRef = (v) => b.shellFn.has(v) || REQUIRED_EXEC.test(v) || memberOf(v, objs, SHELL_FNS, true);
    // const run = promisify(exec) / util.promisify(cp.exec) / promisify(require('child_process').exec)
    // The wrapper may be a name (promisify, util.promisify) or a required module's
    // member: require("util").promisify(require("child_process").exec).
    each(rx(String.raw`(?<![\w$.])([\w$]+)\s*=\s*(?:[\w$.]+|require\s*\(\s*['"][\w./:@-]+['"]\s*\)(?:\.[\w$]+)+)\(\s*(${req(CP_MOD)}${MEMBER("exec|execSync")}|[\w$.]+)\s*[,)]`), (m) => { if (fnRef(m[2])) b.shellFn.add(m[1]); });
    // An object holding a shell function: const tools = { run: require("child_process").exec }
    // binds `tools.run` (and { exec } shorthand binds `tools.exec`). One check
    // per property, no pattern built for it.
    each(rx(String.raw`(?<![\w$.])([\w$]+)\s*=\s*\{`), (m) => {
      const l = listEnding(m);
      if (!l) return;
      for (const part of lists.top(l).split(",")) {
        const colon = part.indexOf(":");
        const key = (colon === -1 ? part : part.slice(0, colon)).trim();
        const value = colon === -1 ? key : part.slice(colon + 1).trim();
        if (!/^[\w$]+$/.test(key)) continue;
        if (fnRef(value)) b.shellFn.add(`${m[1]}.${key}`);
      }
    });
  }
  return b;
}

// A `shell` option that turns the shell on: anything but false, null, undefined, 0 or "".
const SHELL_ON = /\bshell\s*:(?!\s*(?:false|null|undefined|0)\b|\s*''|\s*""|\s*[,}])/;

/** A spawn-style call runs a shell:a `shell` option that is not false, or `sh -c <command>`. */
function spawnRunsShell(args, optionObjects) {
  const opt = args.find((a, i) => i > 0 && (/^\s*\{/.test(a) || optionObjects.has(a.trim())));
  if (opt && (SHELL_ON.test(opt) || optionObjects.get(opt.trim()) === true)) return "option";
  if (/^\s*['"`](?:\/(?:usr\/)?bin\/)?(?:ba|da|z|k)?sh['"`]\s*$|^\s*['"`]cmd(?:\.exe)?['"`]\s*$/i.test(args[0] || "") && /^\s*\[\s*['"`][-/]c['"`]/i.test(args[1] || "")) return "sh-c";
  return null;
}

/**
 * Command sinks in this file: { re, call, kind: "shell" | "spawn", accept }.
 * Each pattern is fixed: a call by a name (`run(`, `tools.run(`, `cp.exec(`)
 * is matched as any dotted name before "(" (the "(" itself is not taken, so a
 * `(0, cp.exec)(` right after it is still seen), and `accept` looks the name
 * up in this file's bindings. The names spelled out as an alternation tried
 * every name at every position (Vercel Security Review, 2.3.2).
 */
const SHELL_METHODS = new Set(["exec", "execSync"]);
const SPAWN_METHODS = new Set(["spawn", "spawnSync", "execFile", "execFileSync"]);
const SHELLJS_METHODS = new Set(["exec"]);
const CALLED = String.raw`(?<![\w.$])([\w$][\w$.]*)\s*(?=\()`;
function commandSinks(src, code) {
  if (!/child_process|shelljs|execa|cross-spawn/.test(src)) return [];
  const b = commandBindings(src, code);
  const cpObjs = new Set(["child_process", "childProcess", "cp", ...b.cpObj]);
  const shellNames = new Set([...SHELL_FNS, ...b.shellFn]);
  const spawnNames = new Set([...SPAWN_FNS, ...b.spawnFn]);
  // m[1]: the object in `(0, obj.method)(`; m[2]: a called name. Neither: a
  // fixed form (require(...).exec(, a wrapped require), always a sink.
  const accept = (names, methods) => (m) =>
    m[1] !== undefined ? cpObjs.has(m[1]) : m[2] !== undefined ? names.has(m[2]) || memberOf(m[2], cpObjs, methods) : true;
  const out = [
    { call: "exec", kind: "shell", accept: accept(shellNames, SHELL_METHODS), re: rx(String.raw`(?<![\w.$])[\w$.]+\(\s*${req(CP_MOD)}${MEMBER("exec|execSync")}\s*\)\s*\(|${req(CP_MOD)}${MEMBER("exec|execSync")}\s*(?:\?\.\s*)?\(|\(\s*0\s*,\s*([\w$]+)(?:\.default)?\.(?:exec|execSync)\s*\)\s*\(|${CALLED}`) },
  ];
  if (b.shellObj.size) {
    const shellObjs = new Set(b.shellObj);
    out.push({ call: "shelljs exec", kind: "shell", accept: (m) => m[1] === undefined || memberOf(m[1], shellObjs, SHELLJS_METHODS), re: rx(String.raw`${req(SHELLJS_MOD)}${MEMBER("exec")}\s*(?:\?\.\s*)?\(|${CALLED}`) });
  }
  out.push({ call: "spawn with a shell", kind: "spawn", accept: accept(spawnNames, SPAWN_METHODS), re: rx(String.raw`\(\s*0\s*,\s*([\w$]+)(?:\.default)?\.(?:spawn|spawnSync|execFile|execFileSync)\s*\)\s*\(|${CALLED}`) });
  return out;
}

/** `const opts = { shell: true }`: option objects declared in this file, by name. */
function shellOptionObjects(src, code) {
  const out = new Map();
  const lists = braceLists(src, code);
  for (const m of src.matchAll(/\b(?:const|let|var)\s+([\w$]+)\s*=\s*\{/g)) {
    const l = lists.get(m.index + m[0].length - 1);
    // Top-level properties only (linear); a spread object literal `...{ shell: true }` is read whole.
    if (l) { const t = lists.top(l); out.set(m[1], SHELL_ON.test(t) || (t.includes("...{}") && SHELL_ON.test(lists.list(l)))); }
  }
  return out;
}

// vm by another name and eval or Function by alias (Mythos A6): `import { runInNewContext }
// from "node:vm"`, `const vm2 = require("vm")`, `const { runInThisContext } = vm2`,
// `const e = eval`, `const e = (0, eval)`. The names go in Sets and one fixed call pattern
// is checked against them, so there is no limit on how many a file binds (row 19).
const VM_DEFAULT = new RegExp(String.raw`\bimport\s+(?:\*\s+as\s+)?([\w$]+)\s+from\s*["']${VM_MODULE}["']|\b(?:const|let|var)\s+([\w$]+)\s*=\s*require\s*\(\s*["']${VM_MODULE}["']\s*\)`, "g");
const VM_NAMED = new RegExp(String.raw`\bimport\s*\{([^}]{0,4000})\}\s*from\s*["']${VM_MODULE}["']|\b(?:const|let|var)\s*\{([^}]{0,4000})\}\s*=\s*require\s*\(\s*["']${VM_MODULE}["']\s*\)`, "g");
const DESTRUCTURE_FROM = /\b(?:const|let|var)\s*\{([^}]{0,4000})\}\s*=\s*([\w$]+)\s*[;\n]/g;
const EVAL_ALIAS = /\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:\(\s*0\s*,\s*)?(?:(?:globalThis|global|window|self)\s*\.\s*)?(eval|Function)\s*(?:\)\s*)?[;,\n]/g;
const VM_METHOD_SET = new Set(VM_METHODS.split("|"));
const CALL_NAME = /(?<![\w.$])([\w$]+)\s*\(/g;
const MEMBER_CALL = new RegExp(String.raw`(?<![\w.$])([\w$]+)\s*\.\s*(?:${VM_METHODS})\s*\(|\bnew\s+([\w$]+)\s*\.\s*Script\s*\(`, "g");
const NEW_CALL = /\bnew\s+([\w$]+)\s*\(/g;
/** Extra eval sinks from this file's bindings; `text` keeps strings (module names), comments blanked. */
function boundEvalSinks(text) {
  if (!/\bvm\b|\beval\b|\bFunction\b/.test(text)) return [];
  const spaces = new Set(), fns = new Set(), ctors = new Set();
  const addNamed = (list) => {
    for (const part of list.split(",")) {
      const [orig, alias] = part.replace(/:/g, " as ").split(" as ").map((x) => x.trim());
      const local = alias || orig;
      if (!/^[\w$]+$/.test(local || "")) continue;
      if (VM_METHOD_SET.has(orig)) fns.add(local);
      if (orig === "Script") ctors.add(local);
    }
  };
  for (const m of text.matchAll(VM_DEFAULT)) { const n = m[1] || m[2]; if (n !== "vm") spaces.add(n); }
  for (const m of text.matchAll(VM_NAMED)) addNamed(m[1] || m[2]);
  for (const m of text.matchAll(DESTRUCTURE_FROM)) if (m[2] === "vm" || spaces.has(m[2])) addNamed(m[1]);
  for (const m of text.matchAll(EVAL_ALIAS)) fns.add(m[1]);
  const out = [];
  if (spaces.size) out.push({ call: "vm", re: MEMBER_CALL, accept: (m) => spaces.has(m[1] || m[2]), args: null });
  if (fns.size) out.push({ call: "eval", re: CALL_NAME, accept: (m) => fns.has(m[1]), args: "all" });
  if (ctors.size) out.push({ call: "vm", re: NEW_CALL, accept: (m) => ctors.has(m[1]), args: null });
  return out;
}

/**
 * The arguments of the call whose "(" is at `open`, split at top-level commas
 * (bounded). `pairOf` is bracketPairs(code): looking for the ")" anew for each
 * call read up to 2,000 characters per call (a file of unclosed `eval(x`
 * lines read 2,000 characters a line).
 */
function callArgs(code, src, open, pairOf = (o, limit) => matchBracket(code, o, limit), endOf = null) {
  let end;
  if (endOf) end = endOf(open);
  else {
    const close = pairOf(open, 2000);
    end = close === -1 ? Math.min(src.length, open + 300) : close;
  }
  return splitTopLevel(code.slice(open + 1, end), src.slice(open + 1, end));
}

// A call's arguments are read to its real ")" (Mythos A1, 12 Nov: a 2,100-character
// comment inside exec(...) hid req.body when the read stopped at 300). A long
// argument list is charged to a per-file budget; once it is spent the read stops
// at ARG_SHORT characters and the run is marked incomplete, never silently short.
const ARG_LONG = 2000;
const ARG_SHORT = 300;
const ARG_BUDGET = (len) => 8 * len + 1024 * 1024;

/** endOf(open) for one file: the end of the call's argument text, read once per "(". */
function argReader(code, pairOf, onCut) {
  let left = ARG_BUDGET(code.length);
  const ends = new Map();
  return (open) => {
    if (ends.has(open)) return ends.get(open);
    const close = pairOf(open, Infinity);
    let end;
    if (close === -1) end = Math.min(code.length, open + ARG_SHORT);
    else if (close - open <= ARG_LONG) end = close;
    else if (left >= close - open) { left -= close - open; end = close; }
    else { end = Math.min(close, open + ARG_SHORT); onCut(); }
    ends.set(open, end);
    return end;
  };
}



/** Where each line starts. */
function lineStartsOf(src) {
  const out = [0];
  for (let i = src.indexOf("\n"); i !== -1; i = src.indexOf("\n", i + 1)) out.push(i + 1);
  return out;
}

// ── SQL and path sinks (E23, 2.6) ─────────────────────────────────────────
const FS_MOD = /^(?:node:)?fs(?:\/promises)?$|^fs-extra$|^graceful-fs$/;
const FS_METHODS = new Set(("readFile readFileSync writeFile writeFileSync appendFile appendFileSync unlink unlinkSync rm rmSync rmdir rmdirSync "
  + "createReadStream createWriteStream readdir readdirSync open openSync copyFile copyFileSync rename renameSync mkdir mkdirSync "
  + "stat statSync lstat lstatSync access accessSync truncate truncateSync chmod chmodSync chown chownSync symlink symlinkSync "
  + "link linkSync readlink readlinkSync realpath realpathSync exists existsSync outputFile outputFileSync remove removeSync "
  + "readJson readJsonSync writeJson writeJsonSync copy copySync move moveSync ensureFile ensureFileSync").split(" "));
// Calls that take two paths: either may be the one an attacker picks.
const PATH_TWO = new Set(["rename", "renameSync", "copyFile", "copyFileSync", "copy", "copySync", "move", "moveSync", "symlink", "symlinkSync", "link", "linkSync"]);
const SEND_FILE = new Set(["sendFile", "download"]);
// Calls that remove or overwrite a whole path: a check that lets the base folder through doesn't narrow these.
const PATH_RM = new Set(["rm", "rmSync", "rmdir", "rmdirSync", "unlink", "unlinkSync", "remove", "removeSync", "truncate", "truncateSync", "emptyDir", "emptyDirSync", "writeFile", "writeFileSync", "outputFile", "outputFileSync", "createWriteStream", "rename", "renameSync", "move", "moveSync", "copyFile", "copyFileSync", "copy", "copySync", "symlink", "symlinkSync", "link", "linkSync", "chmod", "chmodSync", "chown", "chownSync"]);
// SQL by its API: these always take SQL text.
const SQL_UNSAFE = new Set(["$queryRawUnsafe", "$executeRawUnsafe", "whereRaw", "orWhereRaw", "havingRaw", "orHavingRaw", "orderByRaw", "groupByRaw", "joinRaw", "selectRaw", "fromRaw"]);
// A Map, not an object: a method named `constructor` or `toString` must not read Object's own
// (`x.constructor(…)` threw and left the file unread, found in the E23 held-out scan).
const SQL_BY_RECEIVER = new Map([["literal", /sequelize/i], ["raw", /knex|sql|drizzle|sequelize|prisma|\bdb\b|database|\btrx\b|\btx\b|transaction|conn|client|pool/i], ["unsafe", /sql|postgres/i]]);
// Generic names: SQL only when the text is SQL.
const SQL_GENERIC = new Set(["query", "prepare", "execute", "run", "all", "get", "each", "exec"]);
// Never SQL receivers: a shell runner's `exec` is the command check's (code-sinks commandSinks).
const NOT_SQL_RECEIVER = /^(?:cp|child_process|childProcess|child|proc|shell|shelljs|execa|process)$/;
// SQL text: a literal that starts (after blanks, a "(" or a comment) with a statement keyword, any
// case; or one that holds a clause keyword in capitals (`" WHERE id = "`), blind review round 3, M4.
const SQL_TEXT_JS = /["'`][ \t\r\n(]{0,40}(?:\/\*[^*]{0,200}\*\/[ \t\r\n]{0,10}|--[^\n]{0,200}\n[ \t\r\n]{0,10})?(?:SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE|MERGE|CREATE|DROP|ALTER|PRAGMA|TRUNCATE|CALL|EXEC)\b/i;
const SQL_CLAUSE_JS = /["'`][^"'`\n]{0,200}\b(?:WHERE|VALUES|ORDER BY|GROUP BY|LIMIT|OFFSET|HAVING|INNER JOIN|LEFT JOIN|SELECT|FROM|SET)\b[^"'`]{0,200}["'`]/;
const MODULE_OF = /(?<![\w$.])([\w$]+)\s*=\s*require\s*\(\s*["'`]([^"'`\n]{1,80})["'`]\s*\)|\bimport\s+(?:\*\s+as\s+)?([\w$]+)\s+from\s*["']([^"'\n]{1,80})["']/g;
const FS_LITERAL = /["'`]((?:node:)?fs(?:\/promises)?|fs-extra|graceful-fs)["'`]/g;

/**
 * SQL and path sinks in one file: request data in the SQL text of a query, or in a
 * path handed to fs or res.sendFile. A narrowed value (narrowing.js) gives a note.
 */
function dataSinks(src, code, endOf, taintsExpr, taints, narrow, vetoOf, lineText, lineOf) {
  const out = [];
  const fsObjs = new Set(["fs", "fsp", "fsPromises"]);
  const fsFns = new Map();
  for (const m of src.matchAll(MODULE_OF)) {
    if (code[m.index] !== src[m.index]) continue;
    if (FS_MOD.test(m[2] ?? m[4])) fsObjs.add(m[1] ?? m[3]);
  }
  // `const { readFile: rf } = require("fs")` and `import { readFile as rf } from "fs"`: from each
  // module name back to the "}" before it, and that list read whole (one pass, no rescans).
  const braces = braceLists(src, code);
  let byClose = null;
  const lists = [];
  for (const m of src.matchAll(FS_LITERAL)) {
    let k = m.index - 1;
    const back = (re) => { while (k >= 0 && re.test(src[k])) k--; };
    back(/\s/);
    if (src[k] === "(") { k--; back(/\s/); if (src.slice(Math.max(0, k - 6), k + 1) !== "require") continue; k -= 7; back(/\s/); if (src[k] !== "=") continue; k--; back(/\s/); }
    else if (src.slice(Math.max(0, k - 3), k + 1) === "from") { k -= 4; back(/\s/); }
    else continue;
    if (code[k] !== "}") continue;
    // Read through the file's shared budget: lists inside lists are one text each.
    if (!byClose) { byClose = new Map(); for (const l of braces.values()) byClose.set(l.close, l); }
    const l = byClose.get(k);
    if (l) lists.push(braces.list(l));
  }
  for (const list of lists) {
    for (const part of list.split(",")) {
      const [orig, local = orig] = part.split(/:|\bas\b/).map((x) => x.trim());
      if (FS_METHODS.has(orig) && /^[\w$]+$/.test(local || "")) fsFns.set(local, orig);
      if (orig === "promises" && /^[\w$]+$/.test(local || "")) fsObjs.add(local);
    }
  }
  // `const fsp = fs.promises`
  for (const m of src.matchAll(/(?<![\w$.])([\w$]+)\s*=\s*([\w$]+)\s*\.\s*promises\b/g)) if (fsObjs.has(m[2])) fsObjs.add(m[1]);
  // Values assigned to each name, for "is this SQL text?" when the query is a variable.
  let assigned = null;
  const isSql = (t) => SQL_TEXT_JS.test(t) || SQL_CLAUSE_JS.test(t);
  const sqlish = (text) => {
    if (isSql(text)) return true;
    // A name that holds SQL text (`sql`, `base + " WHERE …"`): any of its values, not the first N.
    const name = /^\s*([A-Za-z_$][\w$]*)\b/.exec(text)?.[1];
    if (!name) return false;
    if (!assigned) {
      assigned = new Set();
      // The next ";" after each value, found by one forward pointer (an indexOf per match crossed
      // the rest of the file each time: quadratic, blind review of the round-3 fixes, N1).
      let semi = -2;
      for (const m of src.matchAll(DECL)) {
        if (assigned.has(m[1])) continue;
        // The value to its ";" (a template may span lines), at most 2,000 characters.
        const at = m.index + m[0].length;
        if (semi !== -1 && semi < at) semi = src.indexOf(";", at);
        const stop = semi;
        const v = src.slice(at, stop === -1 || stop - at > 2000 ? at + 2000 : stop);
        if (isSql(v)) assigned.add(m[1]);
      }
    }
    return assigned.has(name);
  };
  // Calls by name, and SQL-only methods chained after a call (`knex("t").whereRaw(`).
  const heads = [...src.matchAll(new RegExp(CALLED, "g"))];
  for (const m of src.matchAll(/\)\s*\.\s*([\w$]+)\s*(?=\()/g)) if (SQL_UNSAFE.has(m[1]) || SQL_GENERIC.has(m[1])) heads.push(Object.assign([m[0], `chained.${m[1]}`], { index: m.index, chained: m.index + m[0].length }));
  for (const m of heads) {
    if (code[m.index] !== src[m.index]) continue;
    const name = m[1];
    const parts = name.split(".");
    const meth = parts[parts.length - 1];
    const obj = parts.slice(0, -1).join(".");
    let kind = null;
    let pathArgs = 1;
    if (parts.length >= 2 && FS_METHODS.has(meth) && (fsObjs.has(obj) || (parts.length === 3 && fsObjs.has(parts[0]) && parts[1] === "promises"))) { kind = "path"; if (PATH_TWO.has(meth)) pathArgs = 2; }
    else if (parts.length === 1 && fsFns.has(name)) { kind = "path"; if (PATH_TWO.has(fsFns.get(name))) pathArgs = 2; }
    else if (parts.length >= 2 && SEND_FILE.has(meth)) kind = "path";
    else if (parts.length >= 2 && (SQL_UNSAFE.has(meth) || SQL_BY_RECEIVER.get(meth)?.test(obj))) kind = "sql-api";
    else if (parts.length >= 2 && SQL_GENERIC.has(meth) && !fsObjs.has(obj) && !(meth === "exec" && NOT_SQL_RECEIVER.test(obj))) kind = "sql-generic";
    if (!kind) continue;
    const open = m.chained ?? m.index + m[0].length;
    if (code[open] !== "(") continue;
    const spans = argSpans(code, src, open, endOf);
    let target = kind === "path" ? spans.slice(0, pathArgs) : spans.slice(0, 1);
    // `db.query({ text: "… $1", values: [x] })`: only the text is SQL; values are parameters.
    if (kind !== "path" && target.length) target = [sqlTextOf(code, src, target[0])];
    // No tagged-template exemption: a tag's name says nothing about what it does
    // (`const sql = String.raw`, final review). A sql`…` argument is reported like any other.
    if (!target.length || !target.some(taintsExpr)) continue;
    if (kind === "sql-generic" && !sqlish(target[0].text)) continue;
    const pattern = kind === "path" ? "path-traversal" : "sql-injection";
    const sinkKind = kind === "path" ? (PATH_RM.has(meth) || PATH_RM.has(fsFns.get(name)) ? "path-rm" : "path") : "sql";
    // Only the path or the SQL text counts: file contents and query parameters may carry request data.
    const via = narrowedSink(narrow, vetoOf, target, "all", sinkKind, taints, m.index, () => lineText(m.index));
    const line = lineOf(m.index);
    if (via) { out.push({ pattern: `${pattern}-narrowed`, call: name, line, tainted: false, confidence: "potential", via }); continue; }
    out.push({ pattern, call: name, line, tainted: true, confidence: "likely" });
  }
  return out;
}

/**
 * A query config object's SQL text: the `text`, `sql` or `query` property of an object
 * literal argument. Anything else (a name, a call, a spread) is the whole argument.
 */
function sqlTextOf(code, src, a) {
  const lead = a.text.length - a.text.trimStart().length;
  const o = a.start + lead;
  if (code[o] !== "{") return a;
  const close = bracketPairs(code.slice(o, a.start + a.text.length))(0);
  if (close === -1 || code.slice(o + close + 1, a.start + a.text.length).trim()) return a;
  const parts = argSpans(code, src, o, () => o + close).map((p) => ({ ...p }));
  if (parts.some((p) => /^\s*\.\.\./.test(p.text) || !/^\s*(?:[\w$]+|["'][\w$]+["'])\s*:/.test(p.text))) return a;
  const sql = parts.filter((p) => /^\s*["']?(?:text|sql|query)["']?\s*:/.test(p.text));
  if (sql.length !== 1) return a;
  const colon = sql[0].text.indexOf(":");
  return { text: sql[0].text.slice(colon + 1), start: sql[0].start + colon + 1 };
}

/** The call's arguments as { text, start } (start: the offset in the file), to the end endOf gives. */
function argSpans(code, src, open, endOf) {
  const end = endOf(open);
  const out = [];
  let depth = 0, from = open + 1;
  for (let i = open + 1; i < end; i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0) { out.push({ text: src.slice(from, i), start: from }); from = i + 1; }
  }
  if (src.slice(from, end).trim() || out.length) out.push({ text: src.slice(from, end), start: from });
  return out;
}

/**
 * A sink whose code argument is narrowed (narrowing.js): the proof reads every
 * non-literal part as a value that can't carry code, the other arguments carry
 * no request data, and the line-based veto finds nothing. Returns the veto's
 * input names, or null to keep the finding as it is.
 */
function narrowedSink(nar, veto, spans, codeIdx, sinkKind, taints, sinkAt, lineText) {
  // Any error while reading the narrowing keeps the finding as it is: never a lost hit, never a lost file.
  try { return narrowedSinkOrThrow(nar(), veto(), spans, codeIdx, sinkKind, taints, sinkAt, lineText); } catch { return null; }
}
function narrowedSinkOrThrow(nar, veto, spans, codeIdx, sinkKind, taints, sinkAt, lineText) {
  if (!spans.length) return null;
  const codeSpans = codeIdx === "all" ? spans : [spans[0]];
  const others = codeIdx === "all" ? [] : spans.slice(1);
  if (others.some((a) => taints(a.text))) return null;
  const names = [];
  for (const a of codeSpans) {
    const used = nar.constantArg(a.text, a.start, sinkKind, sinkAt, taints);
    if (!used) return null;
    names.push(...used);
  }
  if (!names.length) return null; // a plain constant is not a sink hit in the first place
  if (veto(nar.narrowed, names, lineText)) return null;
  return names;
}

/**
 * Find code-execution sinks in one file's source.
 * @param {string} source
 * @param {{ library?: boolean }} [opts] - library: also treat exported functions' parameters as sources
 * @returns {{ pattern, call, line, confidence, tainted, library? }[]}
 */
export function findSinks(source, opts = {}) {
  const lexed = lexJs(source);
  // Minified code is still scanned: a "minified" skip hid `exec(req.body.code)`
  // in a small file with one long string literal (Red Team E23, 2.3.2). The read
  // cap bounds the cost. onMinified only lets the coverage ledger note it.
  if (minified(lexed.plain)) opts.onMinified?.();
  return sinksIn(lexed, opts);
}

/** The sinks in lexed JavaScript (lexJs output, or a line-aligned slice of it). */
function sinksIn({ code, plain: src, expr }, opts = {}) {
  const names = taintedNames(src, code);
  const taints = (text) => SOURCE.test(text) || mentions(text, names);
  const live = (m) => code[m.index] === src[m.index];
  // Line starts once, then a binary search per hit: re-splitting the text for
  // each hit was quadratic in the hits (28,000 evals in 492 KB took 4.6 s).
  const lineOf = lineIndex(src);
  let pairs = null;
  const pairOf = (o, limit) => (pairs ||= bracketPairs(code))(o, limit);
  let argsCut = false;
  const endOf = argReader(code, pairOf, () => { argsCut = true; });
  const hits = [];
  let nar = null;
  let veto = null;
  const narrow = () => (nar ||= narrower(src, code, expr));
  const vetoOf = () => (veto ||= lineVetoer(src, SOURCE, code));
  // The sink's line, only when a narrowing proof has passed: looked up by line number, read once per line
  // (an eager lookup per sink was quadratic on one long line, blind review round 1, D1).
  let lineStarts = null;
  const lineText = (i) => {
    lineStarts ||= lineStartsOf(src);
    let lo = 0, hi = lineStarts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (lineStarts[mid] <= i) lo = mid; else hi = mid - 1; }
    return { key: lo, text: () => src.slice(lineStarts[lo], lo + 1 < lineStarts.length ? lineStarts[lo + 1] - 1 : src.length) };
  };
  // compact (scanCodeSinks): one finding per file and pattern is all it reports,
  // so per pattern keep the first FIRST_HITS hits (the lines the finding lists)
  // and the first hit of each kind that decides it (tainted, a library
  // parameter): the same finding, without one object per call (a 16 MiB file of
  // eval(x) lines held 2 million and peaked at 759 MB). Never only "the first N".
  const perPattern = opts.compact ? new Map() : null;
  const keep = (h) => {
    if (!perPattern) { hits.push(h); return; }
    const st = perPattern.get(h.pattern) || { n: 0, tainted: false, parameter: false };
    perPattern.set(h.pattern, st);
    const decides = (h.tainted && !st.tainted) || (h.checked && !st[h.checked]) || (h.library?.kind === "parameter" && !st.parameter);
    if (st.n < FIRST_HITS || decides) hits.push(h);
    st.n++;
    if (h.tainted) st.tainted = true;
    if (h.checked) st[h.checked] = true;
    if (h.library?.kind === "parameter") st.parameter = true;
  };

  for (const sink of [...EVAL_SINKS, ...boundEvalSinks(src)]) {
    for (const m of src.matchAll(sink.re)) {
      if (!live(m) || (sink.accept && !sink.accept(m))) continue;
      const open = m.index + m[0].length - 1;
      const args = callArgs(code, src, open, pairOf, endOf);
      const all = args.join(",");
      const tainted = taints(all);
      const dynamic = sink.args === "all" ? args.some((a) => !LITERAL_ARG.test(a)) : sink.args === "first" ? !LITERAL_ARG.test(args[0] ?? "") : false;
      if (!tainted && !dynamic) continue;
      // Narrowed to fixed values or a number (narrowing.js): an info note, never silent.
      const via = narrowedSink(narrow, vetoOf, argSpans(code, src, open, endOf), sink.args === "all" ? "all" : 0, "eval", taints, m.index, () => lineText(m.index));
      if (via) { keep({ pattern: "eval-narrowed", call: sink.call, line: lineOf(m.index), tainted: false, confidence: "potential", via }); continue; }
      keep({ pattern: "eval", call: sink.call, line: lineOf(m.index), tainted, confidence: tainted ? "likely" : "potential" });
    }
  }

  let lib = null;
  // Every return goes through here: a spent brace budget or library budget makes
  // the run incomplete, also for a file with only eval or vm sinks and no shell
  // module, whose taint analysis was cut short (checklist row 19, Vercel, PR 281).
  const finish = () => {
    if (names.cut) opts.onIncomplete?.("Server Action parameters nest more than the file's work budget allows, so some were not read");
    if (argsCut) opts.onIncomplete?.("call arguments took more than the file's work budget to read, so some calls were read only in part");
    if (braceLists(src, code).over) opts.onIncomplete?.("object and destructuring lists took more than the file's work budget to read, so the rest was not checked");
    if (lib?.incomplete) opts.onIncomplete?.(`library mode read ${LIBRARY_FACTOR} times the file's length of function bodies and stopped (nested exported functions), so the rest was not checked`);
    return hits;
  };
  // SQL text and file paths built from request data (E23 round 3).
  // Taint read on the expression text (string contents blanked, `${…}` kept): a tainted
  // name spelled inside a SQL string is not data. The eval and exec paths keep their reading.
  const taintsExpr = (a) => { const t = expr.slice(a.start, a.start + a.text.length); return SOURCE.test(t) || mentions(t, names); };
  for (const h of dataSinks(src, code, endOf, taintsExpr, taints, narrow, vetoOf, lineText, lineOf)) keep(h);
  // Who chooses the host of an address the server fetches or redirects to (2.7).
  for (const h of urlSinks(src, code, { actionParams: serverActionParams(src, code), lineOf, onIncomplete: opts.onIncomplete })) keep(h);
  const sinks = commandSinks(src, code);
  if (!sinks.length) return finish();
  const optionObjects = shellOptionObjects(src, code);
  const libraryFns = () => (lib ||= withContaining(librarySources(code, expr, LIBRARY_BUDGET(code.length))));
  const seen = new Set();
  for (const sink of sinks) {
    for (const m of src.matchAll(sink.re)) {
      if (!sink.accept(m) || !live(m) || seen.has(m.index)) continue;
      // A called name stops before its "(" (see commandSinks).
      const open = m.index + m[0].length - (src[m.index + m[0].length - 1] === "(" ? 1 : 0);
      if (code[open] !== "(") continue;
      const args = callArgs(code, src, open, pairOf, endOf);
      // The command text with string contents blanked (`${...}` kept), for the parameter check.
      const exprArgs = callArgs(code, expr, open, pairOf, endOf);
      let command = exprArgs.slice(0, 1);
      if (sink.kind === "spawn") {
        const how = spawnRunsShell(args, optionObjects);
        if (!how) continue;
        command = how === "sh-c" ? exprArgs.slice(1, 2) : exprArgs.slice(0, 2);
      }
      seen.add(m.index);
      const line = lineOf(m.index);
      // `sh -c <command>` keeps its command in the second argument: not narrowed here.
      const shellHow = sink.kind === "spawn" ? spawnRunsShell(args, optionObjects) : null;
      if (taints(args.join(",")) && shellHow !== "sh-c") {
        const via = narrowedSink(narrow, vetoOf, argSpans(code, src, open, endOf), 0, "shell", taints, m.index, () => lineText(m.index));
        if (via) { keep({ pattern: "command-injection-narrowed", call: sink.call, line, tainted: false, confidence: "potential", via }); continue; }
      }
      if (taints(args.join(","))) {
        keep({ pattern: "command-injection", call: sink.call, line, tainted: true, confidence: "likely" });
        continue;
      }
      if (!opts.library) continue;
      const text = command.join(",");
      for (const fn of libraryFns().containing(m.index)) {
        if (!fn.uses(text)) continue;
        const bare = /^\s*([\w$]+)(?:\s*\.\s*[\w$]+)*\s*$/.exec(command[0] || "");
        const runsArgument = Boolean(bare && fn.params.has(bare[1]));
        keep({
          pattern: "command-injection", call: sink.call, line, tainted: false, confidence: "potential",
          library: { function: fn.name, kind: runsArgument ? "runs-argument" : "parameter", ...(fn.via ? { via: fn.via } : {}) },
        });
        break;
      }
    }
  }
  return finish();
}

// Library mode reads each exported function's body (and a helper's); nested
// ones read the same text again per level. A file may make it read at most
// this many times its own length, plus a floor for small files.
const LIBRARY_FACTOR = 16;
const LIBRARY_BUDGET = (len) => LIBRARY_FACTOR * len + 4 * 1024 * 1024;

/**
 * `fns` with `containing(i)`: the ones whose body holds index i, in list
 * order. Function bodies nest, so the bodies sorted by start form a forest;
 * the ones holding i are ancestors of the last body that starts at or before
 * i. Checking every function for every sink was functions x sinks.
 */
function withContaining(fns) {
  const order = fns.map((f, i) => ({ f, i })).sort((a, b) => a.f.bodyStart - b.f.bodyStart || b.f.bodyEnd - a.f.bodyEnd || a.i - b.i);
  const parent = [];
  const stack = [];
  for (let k = 0; k < order.length; k++) {
    while (stack.length && order[stack.at(-1)].f.bodyEnd < order[k].f.bodyStart) stack.pop();
    parent.push(stack.length ? stack.at(-1) : -1);
    stack.push(k);
  }
  fns.containing = (i) => {
    let lo = 0, hi = order.length - 1, k = -1;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (order[mid].f.bodyStart <= i) { k = mid; lo = mid + 1; } else hi = mid - 1; }
    const out = [];
    for (; k !== -1; k = parent[k]) if (order[k].f.bodyEnd >= i) out.push(order[k]);
    return out.sort((a, b) => a.i - b.i).map((x) => x.f);
  };
  return fns;
}

// The info note for a narrowed sink, by pattern.
const NOTE = {
  eval: { what: "eval", holds: "fixed values or a number", as: "code injection", fix: "Replace the eval with a lookup or a parser, so no future edit can turn it back into code injection." },
  "command-injection": { what: "shell command", holds: "fixed values, a number or plain characters", as: "command injection", fix: "Use execFile or spawn with an argument array and no shell, so no future edit to the check can turn it back into command injection." },
  "sql-injection": { what: "SQL query", holds: "fixed values, a number or plain characters inside quotes", as: "SQL injection", fix: "Pass the value as a query parameter, so no future edit to the check can turn it back into SQL injection." },
  "path-traversal": { what: "file path", holds: "fixed names or a path inside a fixed folder", as: "path traversal", fix: "Keep the check next to the file call, or map names to files with an allowlist, so no future edit reopens path traversal." },
};

// The two address rules (url-sinks.js): what happens, what it lets someone do, how to fix it.
const ADDRESS = {
  ssrf: {
    does: "The server fetches an address that comes from the request",
    risk: "A visitor can make it call internal services or the cloud metadata address, from inside your network.",
    fix: "Compare the hostname with a fixed list before the fetch (new URL(url).hostname), fetch that parsed URL, and set redirect: \"error\" so an allowed site can't send the request on. If any site must work, resolve the name first and refuse private, loopback and link-local addresses.",
  },
  "path-traversal": {
    does: "A file path that comes from the request reaches a file call",
    risk: "With `../` or a full path in it, a visitor can reach files outside the folder you meant.",
  },
  "open-redirect": {
    does: "The server sends the visitor on to an address that comes from the request",
    risk: "A link that starts at your site can end at a fake login page, and a sign-in redirect can carry a code with it.",
    fix: "Put your own origin in front of a path that starts with \"/\" (`${origin}${path}`), or compare with a fixed list of pages. A test for one leading \"/\" is not enough alone: browsers read \"/\\\\evil.com\" as another site.",
  },
};
// The same in Python, and the file paths read there (py-addresses.js).
const PY_ADDRESS = {
  ssrf: "Compare urlparse(url).hostname with a fixed list, then fetch an address you build from the checked host and the path (f\"https://{host}{path}\"), not the text the visitor sent: urlparse and requests can read one text as two hosts. Follow no redirects (allow_redirects=False, or httpx without follow_redirects), so an allowed site can't send the request on. If any site must work, resolve the name first and refuse private, loopback and link-local addresses.",
  "open-redirect": "Take the name of a page and look it up in a fixed list, or build the address with url_for. If a path must come from the visitor, put your own origin and a \"/\" in front of it: `https://a.com` + `@evil.com` is another site.",
  "path-traversal": "Use a function that keeps the path inside one folder (Flask's send_from_directory, werkzeug's safe_join), or check it: Path(base, name).resolve().is_relative_to(base). For an upload, save under a name you make yourself.",
};
const LOWER = { high: "medium", medium: "low" };

function addressFinding(pattern, hits, rel) {
  const { does, risk } = ADDRESS[pattern];
  const fix = rel.endsWith(".py") ? PY_ADDRESS[pattern] : ADDRESS[pattern].fix;
  const what = pattern === "path-traversal" ? "path" : "address";
  // The worst one decides: a file with one unchecked address is not a file with a check.
  const top = hits.find((h) => h.checked === "none") || hits.find((h) => h.checked === "some") || hits[0];
  const where = hits.filter((h) => h.checked === top.checked).slice(0, FIRST_HITS).map((h) => `${h.call} on line ${h.line}`).join(", ");
  const said = {
    none: `${risk} Penthera saw no check on the ${what}.`,
    some: `${risk} The file checks the ${what}, but Penthera can't tell if that check holds.`,
    strong: "The file checks the address first, in a way that keeps the visitor out of the choice, so this is a note. One edit to that check reopens it.",
  }[top.checked];
  const finding = {
    severity: top.checked === "none" ? SEVERITY[pattern] : top.checked === "some" ? LOWER[SEVERITY[pattern]] : "info",
    title: top.checked === "strong" ? `Checked address from the request in ${rel}` : `${pattern} in ${rel}`,
    description: `${does} in \`${rel}\`: ${where}. ${said}`,
    remediation: fix,
    url: rel,
    file: rel,
    line: top.line,
    pattern,
    category: "code-pattern",
    source: "static-analysis",
    confidence: top.confidence,
  };
  if (top.checked === "strong") finding.narrowed = true;
  else finding.tainted = true;
  return finding;
}

const describeHit = (h) => `${h.call} on line ${h.line}${h.tainted ? " (from the request)" : h.library ? ` (from a parameter of \`${h.library.function}\`${h.library.via ? `, through \`${h.library.via}\`` : ""})` : ""}`;

/**
 * Scan a repository's server code for code-execution sinks.
 * @param {string} repoPath
 * @param {{ library?: { enabled: boolean, readDirs?: string[] }, ignored?: { dirs: Set<string> } | null, refused?: object[] }} [opts]
 *   `ignored` is gitIgnored(repoPath): folders git ignores are build output or local, so they are skipped.
 *   `minified`: the repo-relative path of each minified file (no findings) is
 *   pushed there, for the coverage ledger.
 *   `refused`: each code file that could not be read is pushed there as
 *   `{ path, reason, message }`, so the caller can name it and mark the run incomplete.
 * @returns {object[]} findings, one per file and sink kind
 */
export function scanCodeSinks(repoPath, opts = {}) {
  const library = opts.library?.enabled ? opts.library : null;
  const ignoredDirs = opts.ignored?.dirs ? new Set([...opts.ignored.dirs].map((d) => resolve(d))) : null;
  const findings = [];
  const late = [];
  const unread = [];
  const refuse = (path, reason) => opts.refused?.push({ path, reason, message: `${relative(resolve(repoPath), path).split(sep).join("/")} was not read: ${reason}` });
  const own = walk(resolve(repoPath), [], resolve(repoPath), library?.readDirs || [], ignoredDirs, late, unread);
  const files = own.slice(0, MAX_FILES).concat(late.slice(0, MAX_FILES));
  for (const u of unread) refuse(u.path, u.reason);
  for (const file of files) {
    const rel = relative(resolve(repoPath), file).split(sep).join("/");
    // Route files are read too (Mythos A6, B1): this scan can tell what reaches a sink,
    // and it is the independent check beside the route records' patterns.
    const sinkOpts = {
      library: Boolean(library) && !LIBRARY_SKIP.test(rel),
      onMinified: () => opts.minified?.push(rel),
      // Read, but not checked to the end: named, and the run is incomplete.
      onIncomplete: (reason) => opts.refused?.push({ path: file, reason, message: `${rel} was not fully checked: ${reason}`, partial: true }),
    };
    let hits;
    // A read error, or a file over READ_MAX_BYTES, is never silent: the file is
    // named and the run is incomplete.
    try {
      const buf = readRepoFile(file, { maxBytes: READ_MAX_BYTES, root: resolve(repoPath), encoding: null });
      if (isUtf16(buf)) refuse(file, UTF16_REASON);
      const text = buf.toString("utf-8");
      hits = rel.endsWith(".py") ? findPySinks(text, sinkOpts) : findSinks(text, { ...sinkOpts, compact: true });
    } catch (e) {
      if (e.code !== "ENOENT") refuse(file, e.reason || e.code || e.message);
      continue;
    }
    const byPattern = new Map();
    for (const hit of hits) {
      const list = byPattern.get(hit.pattern) || [];
      list.push(hit);
      byPattern.set(hit.pattern, list);
    }
    for (const [pattern, hits] of byPattern) {
      if (ADDRESS[pattern] && hits[0].checked) { findings.push(addressFinding(pattern, hits, rel)); continue; }
      if (pattern.endsWith("-narrowed")) {
        const base = pattern.slice(0, -"-narrowed".length);
        // The full finding already covers the file: the note would only repeat it.
        if (byPattern.has(base)) continue;
        const h = hits[0];
        findings.push({
          severity: "info",
          title: `Narrowed ${NOTE[base].what} in ${rel}`,
          description: `${h.call} on line ${h.line} takes request data, but \`${h.via.join("`, `")}\` can only hold ${NOTE[base].holds} by then, so Penthera does not report it as ${NOTE[base].as}. ${hits.length > 1 ? `${hits.length} such calls in this file. ` : ""}The call is still a risky habit: one edit to the check reopens it.`,
          remediation: NOTE[base].fix,
          url: rel,
          file: rel,
          line: h.line,
          pattern: base,
          category: "code-pattern",
          source: "static-analysis",
          confidence: "potential",
          narrowed: true,
        });
        continue;
      }
      const top = hits.find((h) => h.tainted) || hits.find((h) => h.library?.kind === "parameter") || hits[0];
      const lines = hits.map(describeHit).slice(0, 5).join(", ");
      const finding = {
        severity: top.library ? LIBRARY_SEVERITY[top.library.kind] : SEVERITY[pattern] || (pattern === "deserialization" && !top.tainted ? "medium" : PY_SEVERITY[pattern]),
        title: `${pattern} in ${rel}`,
        description: top.tainted
          ? `Data derived from the request reaches a code-execution sink in \`${rel}\`: ${lines}.`
          : top.library?.kind === "parameter"
            ? `A parameter of the exported function \`${top.library.function}\` reaches a shell command in \`${rel}\`: ${lines}. Whoever calls this library decides what that parameter holds.`
            : top.library
              ? `The exported function \`${top.library.function}\` runs its argument as a shell command in \`${rel}\`: ${lines}. That may be its job, but callers must not pass untrusted input to it.`
              : `A code-execution sink in \`${rel}\` takes a value Penthera cannot trace to a constant: ${lines}. Check where it comes from.`,
        remediation: pattern === "eval"
          ? (rel.endsWith(".py") ? "Do not evaluate data as code. Parse it (json.loads, ast.literal_eval for literals) instead." : "Do not evaluate data as code. Parse it (JSON.parse, a math parser) instead; node:vm is not a sandbox.")
          : pattern === "sql-injection" && !rel.endsWith(".py")
            ? "Pass the values as query parameters (db.query(sql, [value]), Prisma's $queryRaw tagged template, Sequelize replacements), never by building the SQL text."
          : pattern === "path-traversal"
            ? "Resolve the path against a fixed folder and check it stays inside (path.resolve(base, name), then startsWith(base + \"/\")), or map names to files with an allowlist."
          : pattern === "sql-injection"
            ? "Pass the values as query parameters (cursor.execute(sql, params), Model.objects.raw(sql, params)), never by building the SQL text."
          : pattern === "deserialization"
            ? "Load untrusted data with a format that can't build objects: json, or yaml.safe_load. Never pickle, marshal or yaml.load with an unsafe Loader."
          : rel.endsWith(".py") && !top.library
            ? "Pass an argument list with shell=False (subprocess.run([\"echo\", value])), and validate the input against an allowlist."
          : top.library
            ? "Pass the parameter as an argument to execFile or spawn, with an argument array and no shell. If the function must take a command line, say in its documentation that callers must never pass untrusted input."
            : "Use execFile or spawn with an argument array and no shell, and validate the input against an allowlist.",
        url: rel,
        file: rel,
        line: top.line,
        pattern,
        category: "code-pattern",
        source: "static-analysis",
        confidence: top.confidence,
      };
      if (top.library) finding.library = top.library.kind;
      // Request data reaches the sink: the brief ranks it by input (Mythos F), and no
      // file-name bucket ever moves it to Likely noise.
      if (top.tainted) finding.tainted = true;
      findings.push(finding);
    }
  }
  const over = own.length + late.length - files.length;
  if (over) {
    const cap = MAX_FILES.toLocaleString("en-US");
    // A file past either limit was not checked, generated or not: the run is incomplete
    // (final review of 2.6, blocker 4).
    for (const [list, what] of [[own, ""], [late, " for generated output"]]) {
      const past = list.length - MAX_FILES;
      if (past > 0) refuse(list[MAX_FILES], `it is past the code check's ${cap}-file limit${what} (${past.toLocaleString("en-US")} not read)`);
    }
    findings.push({
      severity: "info",
      title: `Code-execution check stopped at ${MAX_FILES} files`,
      description: `The eval and exec check reads at most ${cap} files of a project's own code and ${cap} files of generated output (out/, storybook-static/). ${over} more ${over === 1 ? "was" : "were"} not read, so the scan is incomplete and exits 2; Coverage lists them as past the limit.`,
      remediation: "Scan the folders that hold server code on their own (penthera --repo <folder>).",
      category: "code-pattern",
      source: "static-analysis",
    });
  }
  return findings;
}
