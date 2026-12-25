/**
 * Code-execution, shell, SQL and deserialization sinks in Python server code,
 * with the same taint-lite check as the JavaScript scan (code-sinks.js): request
 * data, and every name assigned from an expression that uses it, within one
 * file. No call graph beyond one step: a local function called with request
 * data has its parameters marked too.
 *
 * Sinks (sink-names.js has the tables):
 *   eval               eval, exec, compile with a non-literal argument
 *   command-injection  os.system, os.popen, subprocess.* with shell=True or
 *                      ["sh", "-c", cmd], with request data in the command
 *   sql-injection      cursor.execute, Model.objects.raw, .extra, text(),
 *                      RawSQL with request data in the SQL text
 *   ssrf, open-redirect, path-traversal  py-addresses.js: who chooses the host or the file
 *   deserialization    pickle, dill, marshal, jsonpickle, shelve, and
 *                      yaml.load without a safe Loader, on a non-literal value
 *
 * Request data: PY_REQUEST_SOURCE, plus the parameters of route functions
 * (`@app.get(…)`, `@app.route("/<x>")`, `@router.post(…)`) and of Django
 * views (`def view(request, slug)`), except `request`, `self`, `Depends(…)`
 * and the framework's own objects.
 *
 * Confidence: `likely` when request data reaches the sink; `potential` for an
 * eval or a deserializer of a value Penthera cannot trace.
 */
import { lexPy, logicalLines, oneLineBreak } from "./py-lex.js";
import { bracketPairs } from "./js-lex.js";
import {
  PY_REQUEST_SOURCE, PY_EVAL, PY_SHELL, PY_SHELL_OPTION, PY_DESERIALIZE, PY_YAML_LOAD,
  PY_YAML_SAFE_LOADER, PY_SQL_METHODS, PY_SQL_FUNCS,
} from "./sink-names.js";
import { pyNarrower } from "./py-narrowing.js";
import { nextAt, positionsOf, spansAround } from "./spans.js";
import { pyAddressHits } from "./py-addresses.js";

const SOURCE = new RegExp(PY_REQUEST_SOURCE);
const SOURCE_G = new RegExp(PY_REQUEST_SOURCE, "g");
// A name, or `self.attr` / `cls.attr` as one name.
const MENTION = /(?<![\w.])([A-Za-z_]\w*)(?:\s*\.\s*([A-Za-z_]\w*))?/g;
const PY_LITERAL = /^\s*(?:[rRbBuU]{0,2}(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")|-?\d+(?:\.\d+)?|None|True|False)\s*$/;
const NOT_SOURCES = new Set(["self", "cls", "request", "req", "response", "background_tasks", "call_next", "exc", "websocket"]);
const FRAMEWORK_TYPES = /^\s*(?:Request|WebSocket|Response|BackgroundTasks|Session|AsyncSession|HttpRequest|starlette\.\w+|fastapi\.\w+)\b/;
const ROUTE_DECORATOR = /^\s*@[\w.]+\s*\.\s*(?:route|get|post|put|patch|delete|api_route|websocket|head|options)\s*\(/;
const NON_VIEW_DECORATOR = /^\s*@[\w.]+\s*\.\s*(?:middleware|exception_handler|errorhandler|after_request|before_request|teardown_request|on_event|context_processor|template_filter)\b/;
const MUTATORS = new Set(["append", "extend", "insert", "update", "add", "setdefault", "write", "appendleft", "extendleft"]);
const SQL_TEXT = /(?:^|[^\w])[rRbBuUfF]{0,2}(?:"""|'''|"|')\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE|MERGE|CREATE|DROP|ALTER|PRAGMA|TRUNCATE)\b/i;
const SQL_TEXT_G = new RegExp(SQL_TEXT.source, "gi");
const SHELL_NAME = /^\s*[rbuRBU]?["'](?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:ba|da|z|k|c|tc)?sh["']\s*$/;
const ENV_NAME = /^\s*[rbuRBU]?["'](?:\/usr\/bin\/)?env["']\s*$/;
// "-c", "-lc", "-ec": a flag group that holds c. Other flags may come before it ("-e", "--login").
const DASH_C = /^\s*[rbuRBU]?["']-[abd-zA-Z]*c[a-zA-Z]*["']\s*$/;
const FLAG = /^\s*[rbuRBU]?["']--?[a-zA-Z-]+["']\s*$/;
// Wrappers that run what follows: sudo, doas, nohup, nice, env and its VAR=value words.
const WRAPPER = /^\s*[rbuRBU]?["'](?:\/(?:usr\/)?(?:local\/)?s?bin\/)?(?:sudo|doas|nohup|nice|env|[A-Za-z_]\w*=[^"']*)["']\s*$/;

export const PY_SEVERITY = { eval: "high", "command-injection": "critical", "sql-injection": "high", deserialization: "high" };

/** Split `text` (with its masked twin `masked`) at top-level commas: [{ text, start }] relative to `base`. */
function splitArgs(masked, text, base) {
  const out = [];
  let depth = 0, from = 0;
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0) { out.push({ text: text.slice(from, i), start: base + from }); from = i + 1; }
  }
  if (text.slice(from).trim() || out.length) out.push({ text: text.slice(from), start: base + from });
  return out;
}

/** `a.b as c` -> ["a.b", "c"]; `a.b` -> ["a.b"]. Split on blanks, no pattern. */
function asParts(part) {
  const t = part.trim().split(/[ \t\n\r]/).filter(Boolean);
  return t.length === 3 && t[1] === "as" ? [t[0], t[2]] : [t.join(" ")];
}

/** Strip characters in `set` from both ends of `t`. */
function stripEnds(t, set) {
  let a = 0, b = t.length;
  while (a < b && set.includes(t[a])) a++;
  while (b > a && set.includes(t[b - 1])) b--;
  return t.slice(a, b);
}

/** The import aliases of a file: local name -> qualified name. */
function importAliases(code, lines) {
  const alias = new Map();
  const star = new Set();
  for (const [s, e] of lines) {
    const line = code.slice(s, e).trim();
    let m;
    if ((m = /^import[ \t]([\s\S]*)$/.exec(line))) {
      for (const part of m[1].split(",")) {
        const [mod, as] = asParts(part);
        if (!/^[\w.]+$/.test(mod || "")) continue;
        if (as && /^\w+$/.test(as.trim())) alias.set(as.trim(), mod);
        else alias.set(mod.split(".")[0], mod.split(".")[0]);
      }
    } else if ((m = /^from[ \t]+([\w.]+)[ \t]+import[ \t]([\s\S]*)$/.exec(line))) {
      const mod = m[1];
      const names = m[2].replace(/[()\\\n\r]/g, " ");
      for (const part of names.split(",")) {
        const [name, as] = asParts(part);
        if (name === "*") { star.add(mod); continue; }
        if (!/^\w+$/.test(name || "")) continue;
        alias.set((as || name).trim(), `${mod}.${name}`);
      }
    }
  }
  return { alias, star };
}

/** The physical lines of `code`: where each starts and ends, and its indentation (-1 for a blank line). */
function physicalLines(code) {
  const starts = [0];
  for (const i of positionsOf(code, "\n")) starts.push(i + 1);
  const endOf = (li) => (li + 1 < starts.length ? starts[li + 1] - 1 : code.length);
  const indent = starts.map((s, li) => {
    const e = endOf(li);
    let k = s;
    while (k < e && /\s/.test(code[k])) k++;
    return k === e ? -1 : k - s;
  });
  const lineOf = (p) => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= p) lo = mid; else hi = mid - 1; } return lo; };
  return { starts, endOf, indent, lineOf };
}

/**
 * For each { line, indent } the start of the first line below `line` that is not
 * blank and not indented deeper, or `end`. One pass from the last line up, with
 * the lines that can still close a body on a stack: reading down from every def
 * was quadratic in nested defs.
 */
function bodyEnds(lines, wanted, end) {
  const out = new Array(wanted.length).fill(end);
  const byLine = wanted.map((_, i) => i).sort((a, b) => wanted[b].line - wanted[a].line);
  const stack = []; // line numbers, indentation falling towards the bottom of the file
  let li = lines.starts.length - 1;
  for (const w of byLine) {
    for (; li > wanted[w].line; li--) {
      if (lines.indent[li] === -1) continue;
      while (stack.length && lines.indent[stack[stack.length - 1]] >= lines.indent[li]) stack.pop();
      stack.push(li);
    }
    // From the top of the stack down the indentation falls: the nearest line at or under `indent`.
    let lo = 0, hi = stack.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (lines.indent[stack[mid]] <= wanted[w].indent) lo = mid + 1; else hi = mid; }
    if (lo > 0) out[w] = lines.starts[stack[lo - 1]];
  }
  return out;
}

/** Function definitions: name, params (with their text), body range, decorators. */
function functionDefs(code, pairOf, onCut) {
  const defs = [];
  const lines = physicalLines(code);
  const colons = positionsOf(code, ":");
  const wanted = [];
  // Parameter lists can nest (a def inside a def's brackets), so their text is charged to a budget.
  let left = 16 * code.length + (1 << 20);
  let lastLine = -1;
  for (const m of code.matchAll(/(?<![\w.])def[ \t]+([A-Za-z_]\w*)[ \t]*\(/g)) {
    // Only the first `def` of a line can start it: a second one is inside an expression or a suite.
    const li = lines.lineOf(m.index);
    if (li === lastLine) continue;
    lastLine = li;
    const open = m.index + m[0].length - 1;
    const close = pairOf(open);
    if (close === -1) continue;
    const ls = lines.starts[li];
    const indentText = code.slice(ls, m.index).replace(/async[ \t]+$/, "");
    if (/\S/.test(indentText)) continue; // `def` inside an expression: not a definition
    const indent = indentText.length;
    // Decorators: the lines right above at the same indentation that start with "@".
    const decorators = [];
    for (let k = li - 1; k >= 0; k--) {
      if (lines.indent[k] === -1) continue;
      const lineText = code.slice(lines.starts[k], lines.endOf(k));
      if (!/^\s*@/.test(lineText)) break;
      decorators.push(lineText);
    }
    // The body: lines after the signature with more indentation than the def.
    const colon = nextAt(colons, close);
    wanted.push({ line: lines.lineOf(colon === -1 ? close : colon), indent });
    left -= close - open;
    if (left < 0) { onCut?.(); defs.push({ name: m[1], indent, start: ls, open, close, bodyStart: close + 1, bodyEnd: code.length, decorators, params: [] }); continue; }
    const params = [];
    for (const part of splitArgs(code.slice(open + 1, close), code.slice(open + 1, close), open + 1)) {
      const t = part.text.trim().replace(/^\*{1,2}/, "");
      const name = /^[A-Za-z_]\w*/.exec(t)?.[0];
      if (!name) continue;
      const rest = t.slice(name.length);
      const eq = rest.indexOf("=");
      const annotation = rest.startsWith(":") || /^\s*:/.test(rest) ? rest.slice(rest.indexOf(":") + 1, eq === -1 ? undefined : eq) : "";
      const dflt = eq === -1 ? "" : rest.slice(eq + 1);
      params.push({ name, annotation, dflt, at: part.start + part.text.indexOf(name) });
    }
    defs.push({ name: m[1], indent, start: ls, open, close, bodyStart: close + 1, bodyEnd: code.length, decorators, params });
  }
  bodyEnds(lines, wanted, code.length).forEach((end, i) => { defs[i].bodyEnd = end; });
  return defs;
}

/** Route and view parameters that carry request data. */
function sourceParams(defs) {
  const out = new Set();
  for (const d of defs) {
    const route = d.decorators.some((t) => ROUTE_DECORATOR.test(t));
    const nonView = d.decorators.some((t) => NON_VIEW_DECORATOR.test(t));
    const names = d.params.map((p) => p.name);
    const first = names[0] === "self" || names[0] === "cls" ? 1 : 0;
    const django = !nonView && (names[first] === "request" || /\bHttpRequest\b/.test(d.params[first]?.annotation || ""));
    if (!route && !django) continue;
    for (const [i, p] of d.params.entries()) {
      if (NOT_SOURCES.has(p.name) || (django && !route && i <= first)) continue;
      if (/\bDepends\s*\(/.test(p.dflt) || FRAMEWORK_TYPES.test(p.annotation)) continue;
      out.add(p.name);
    }
  }
  return out;
}

/** Base name of an assignment target: `a`, `a[k]` -> a, `a.b` -> a (not self/cls). */
function targetNames(text) {
  const out = [];
  for (const raw of text.split(",")) {
    let t = stripEnds(raw.trim().replace(/^\*/, ""), "()[]").trim();
    t = t.split(":")[0].trim(); // an annotation
    const m = /^[A-Za-z_]\w*/.exec(t);
    if (!m) continue;
    // `self.cmd = …` taints the attribute as one name, `self.cmd` (blind review M1).
    if (m[0] === "self" || m[0] === "cls") {
      const attr = /^(?:self|cls)\s*\.\s*([A-Za-z_]\w*)/.exec(t);
      if (attr) out.push(`${m[0]}.${attr[1]}`);
      continue;
    }
    out.push(m[0]);
  }
  return out;
}

/**
 * Assignment records: { targets, vs, ve } (the value span in the file). From
 * `a = b = v`, `a: T = v`, `a += v`, `x := v`, `for t in v:`, `with v as t:`,
 * `lst.append(v)`, and calls of local functions (their parameters).
 */
function assignments(code, lines, defs, pairOf) {
  const recs = [];
  const defsByName = new Map(defs.map((d) => [d.name, d]));
  for (const [s, e] of lines) {
    // Top-level "=" signs of this logical line.
    const eqs = [];
    let depth = 0;
    for (let i = s; i < e; i++) {
      const c = code[i];
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") depth--;
      else if (c === "=" && depth === 0) {
        const prev = code[i - 1], next = code[i + 1];
        if (next === "=" || prev === "=" || prev === "!" || prev === "<" || prev === ">") continue;
        eqs.push(i);
      } else if (c === ":" && code[i + 1] === "=") {
        // walrus anywhere: the name right before it
        let b = i;
        while (b > s && /\s/.test(code[b - 1])) b--;
        let k = b;
        while (k > s && /\w/.test(code[k - 1])) k--;
        const name = code.slice(k, b);
        if (/^[A-Za-z_]/.test(name)) recs.push({ targets: [name], vs: i + 2, ve: e });
      }
    }
    const head = code.slice(s, e).trimStart();
    const lead = e - s - head.length + s;
    let m;
    if ((m = /^(?:async\s+)?for\s+/.exec(head))) {
      const inAt = topLevelWord(code, lead + m[0].length, e, " in ");
      if (inAt !== -1) recs.push({ targets: targetNames(code.slice(lead + m[0].length, inAt)), vs: inAt + 4, ve: e });
    } else if ((m = /^(?:async\s+)?with\s+/.exec(head))) {
      const asAt = topLevelWord(code, lead + m[0].length, e, " as ");
      if (asAt !== -1) {
        const target = code.slice(asAt + 4, e);
        const colon = target.indexOf(":");
        recs.push({ targets: targetNames(colon === -1 ? target : target.slice(0, colon)), vs: lead + m[0].length, ve: asAt });
      }
    }
    if (eqs.length && !/^(?:def|class|if|elif|while|return|lambda|assert|print)\b/.test(head)) {
      const last = eqs[eqs.length - 1];
      const aug = /[-+*/%&|^@]$|\*\*$|\/\/$|>>$|<<$/.test(code.slice(Math.max(s, last - 2), last));
      const targets = [];
      let from = s;
      for (const q of eqs) { targets.push(...targetNames(stripEnds(code.slice(from, aug && q === last ? q - 1 : q), "-+*/%&|^@<>"))); from = q + 1; }
      recs.push({ targets, vs: last + 1, ve: e });
    }
    // lst.append(v), d.update(v): the object takes the value.
    for (const c of code.slice(s, e).matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*\.\s*(\w+)\s*\(/g)) {
      if (!MUTATORS.has(c[2])) continue;
      const open = s + c.index + c[0].length - 1;
      const close = pairOf(open);
      if (close !== -1) recs.push({ targets: [c[1]], vs: open + 1, ve: close });
    }
    // f(v) for a function defined in this file: its parameters take the value.
    for (const c of code.slice(s, e).matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*\(/g)) {
      const d = defsByName.get(c[1]);
      if (!d || (s + c.index >= d.start && s + c.index < d.close)) continue;
      const open = s + c.index + c[0].length - 1;
      const close = pairOf(open);
      // One record per call, the def's own parameter list shared (no copy per call: a def with
      // thousands of parameters called thousands of times ran out of memory, blind review H3).
      if (close !== -1) recs.push({ targets: d.paramNames ||= d.params.map((p) => p.name).filter((n) => n !== "self" && n !== "cls"), vs: open + 1, ve: close, def: d });
    }
  }
  return recs;
}

/** The first top-level occurrence of `word` in code[from, to), or -1. */
function topLevelWord(code, from, to, word) {
  let depth = 0;
  for (let i = from; i < to; i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (depth === 0 && c === word[0] && code.startsWith(word, i)) return i;
  }
  return -1;
}

/**
 * Names that hold request data, followed through the assignment records. A
 * record is tainted when request data or a tainted name stands inside its value.
 * Both are found by position (spans.js), each record once: reading every
 * record's text on its own was quadratic, in time and in memory, on one long
 * line of nested values.
 */
function taintedNames(expr, recs, params) {
  const names = new Set(params);
  const around = spansAround(recs);
  // Where each name that can hold request data is mentioned.
  const wanted = new Set(params);
  for (const r of recs) for (const t of r.targets) wanted.add(t);
  const at = new Map();
  const note = (key, i) => {
    if (!wanted.has(key)) return;
    const l = at.get(key);
    if (l) l.push(i); else at.set(key, [i]);
  };
  for (const m of expr.matchAll(MENTION)) {
    // The name itself always (`cmd.strip()` reads cmd), and `self.attr` as one name beside it
    // (a superset: the dotted key alone lost `data.get(…)`, blind review round 3, H1).
    note(m[1], m.index);
    if (m[2] && (m[1] === "self" || m[1] === "cls")) note(`${m[1]}.${m[2]}`, m.index);
  }
  const queue = [...params];
  const takeAt = (p) => {
    for (const i of around(p)) {
      const d = recs[i].def;
      // A local function's parameters are tainted once, whichever call taints them.
      if (d) { if (d.tainted) continue; d.tainted = true; }
      for (const t of recs[i].targets) if (!names.has(t)) { names.add(t); queue.push(t); }
    }
  };
  for (const m of expr.matchAll(SOURCE_G)) takeAt(m.index);
  for (let k = 0; k < queue.length; k++) for (const p of at.get(queue[k]) || []) takeAt(p);
  return names;
}

/**
 * Find sinks in one Python file.
 * @param {string} source
 * @returns {{ pattern, call, line, tainted, confidence }[]}
 */
export function findPySinks(text, opts = {}) {
  const source = oneLineBreak(text);
  const lexed = lexPy(source);
  if (!lexed.unterminated) return pySinksIn(source, lexed, opts);
  // A string that never closes (or one too nested to read) would blank the code after it. The file
  // is marked incomplete, and it is read a second time with strings left as code: a superset that
  // may report a sink spelled inside a string, but never hides one (blind review round 3, M5).
  opts.onIncomplete?.("a string in this file never closes, so it was read a second time with strings as code");
  const first = pySinksIn(source, lexed, opts);
  const raw = { code: lexed.plain, plain: lexed.plain, expr: lexed.plain, unterminated: 0 };
  // No narrowing on the second read: a fake guard in a string must not lower anything.
  const second = pySinksIn(source, raw, { ...opts, noNarrowing: true });
  const seen = new Set(first.map((h) => `${h.pattern}@${h.line}`));
  return [...first, ...second.filter((h) => !seen.has(`${h.pattern}@${h.line}`))];
}

function pySinksIn(source, { code, plain, expr }, opts) {
  const pairOf = bracketPairs(code);
  const lines = logicalLines(code);
  const { alias, star } = importAliases(code, lines);
  const defs = functionDefs(code, pairOf, () => opts.onIncomplete?.("parameter lists took more than the file's work budget to read, so some were not checked"));
  const params = sourceParams(defs);
  const recs = assignments(code, lines, defs, pairOf);
  const names = taintedNames(expr, recs, params);
  const taints = (s, e) => {
    const t = expr.slice(s, e);
    if (SOURCE.test(t)) return true;
    for (const m of t.matchAll(MENTION)) if (names.has(m[1]) || (m[2] && names.has(`${m[1]}.${m[2]}`))) return true;
    return false;
  };
  // Values assigned to each name (for "is this a SQL string?").
  // Names ever assigned SQL text: every value read (no first-N cap a decoy could fill, blind review M3).
  let sqlNames = null;
  const sqlish = (s, e) => {
    if (SQL_TEXT.test(plain.slice(s, e))) return true;
    // `q`, `q.format(…)`, `q % (…)`, `q + …`: a name that holds SQL text, used as the query.
    const name = /^\s*([A-Za-z_]\w*)\b/.exec(code.slice(s, e))?.[1];
    if (!name) return false;
    if (!sqlNames) {
      sqlNames = new Set();
      const values = recs.filter((r) => !r.def);
      const around = spansAround(values);
      // The match may start on the character before the quote, which can be the "=" of the assignment.
      for (const m of plain.matchAll(SQL_TEXT_G)) for (const i of around(m.index + m[0].search(/["']/))) for (const t of values[i].targets) sqlNames.add(t);
    }
    return sqlNames.has(name);
  };
  // What `from subprocess import *` brings in: the sink names of each such module, once. (Every call
  // name read every star import, quadratic in a file of both.)
  const starNames = new Map();
  if (star.size) for (const q of [...PY_SHELL, ...PY_SHELL_OPTION, ...PY_DESERIALIZE, ...PY_YAML_LOAD]) {
    const dot = q.lastIndexOf(".");
    if (star.has(q.slice(0, dot)) && !starNames.has(q.slice(dot + 1))) starNames.set(q.slice(dot + 1), q);
  }
  const resolve = (dotted) => {
    const parts = dotted.split(".");
    const head = alias.get(parts[0]);
    if (head) return [head, ...parts.slice(1)].join(".");
    return (parts.length === 1 && starNames.get(parts[0])) || dotted;
  };
  // Previous non-blank character, for "is this name part of a longer chain?".
  const lineOf = lineIndexOf(source);
  const hits = [];
  let narrow = null;
  const narrowOf = () => (narrow ||= opts.noNarrowing ? { constantArg: () => false, lastUsed: null, over: false } : pyNarrower(plain, code, defs, expr));
  const keep = (h) => hits.push(h);

  // Calls are read on expr, which keeps f-string fields: `f"{os.system(cmd)}"` is a call too.
  // A superset of reading them on code (fields blank there).
  // Read on both, the union kept: a misread field on one side can't hide a call on the other.
  const exprPairs = bracketPairs(expr);
  const seenCall = new Set();
  const allCalls = [];
  for (const c of [...calls(expr, plain, exprPairs), ...calls(code, plain, pairOf).map((x) => ({ ...x, fromCode: true }))]) {
    const key = `${c.at}:${c.name}`;
    if (!seenCall.has(key)) { seenCall.add(key); allCalls.push({ ...c, masked: c.fromCode ? code : expr }); }
  }
  // Arguments are split only for calls named like a sink, and charged to one budget per file:
  // nested calls cost their full span each (67 s at 1 MiB, verification review). Past the budget
  // the rest is not checked and the run is incomplete (rows 15, 17).
  const argLimit = 16 * source.length + (1 << 20);
  let argWork = 0;
  for (const call of allCalls) {
    const q = resolve(call.name);
    const last = call.name.split(".").pop();
    const sinkNamed = PY_EVAL.has(q) || PY_SHELL.has(q) || PY_SHELL_OPTION.has(q) || PY_DESERIALIZE.has(q) || PY_YAML_LOAD.has(q)
      || PY_SQL_FUNCS.has(q) || (call.name.includes(".") && PY_SQL_METHODS.has(last)) || /^os\.(?:exec|spawn|posix_spawn)/.test(q);
    if (!sinkNamed) continue;
    argWork += call.close - call.open;
    if (argWork > argLimit) { opts.onIncomplete?.("call arguments took more than the file's work budget to read, so the rest of the calls were not checked"); break; }
    const masked = call.masked;
    const args = splitArgs(masked.slice(call.open + 1, call.close), plain.slice(call.open + 1, call.close), call.open + 1);
    const positional = args.filter((a) => !/^\s*[A-Za-z_]\w*\s*=(?!=)/.test(a.text) && !/^\s*\*/.test(a.text));
    const kw = (k) => args.find((a) => new RegExp(String.raw`^\s*${k}\s*=(?!=)`).test(a.text));
    const kwValue = (a) => a.text.slice(a.text.indexOf("=") + 1).trim();
    const line = lineOf(call.at);
    const span = (a) => [a.start, a.start + a.text.length];
    if (PY_EVAL.has(q) && (q.includes(".") || !alias.has(call.name))) {
      const a = positional[0] || kw("source") || kw("object");
      if (!a || PY_LITERAL.test(a.text)) continue;
      const tainted = taints(...span(a));
      if (narrowOf().constantArg(a, call, "eval")) { keep({ pattern: "eval-narrowed", call: last, line, tainted: false, confidence: "potential", via: narrowOf().lastUsed }); continue; }
      keep({ pattern: "eval", call: q, line, tainted, confidence: tainted ? "likely" : "potential" });
      continue;
    }
    let command = null;
    if (PY_SHELL.has(q)) command = positional[0] || kw("cmd") || kw("command");
    else if (PY_SHELL_OPTION.has(q)) {
      const sh = kw("shell");
      const first = positional[0] || kw("args");
      if (sh && !/^(?:False|None|0|''|"")$/.test(kwValue(sh))) command = first;
      else if (first) command = shellDashC(masked, plain, first) || null;
    }
    else if (/^os\.(?:exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)$/.test(q)) {
      // os.execl("/bin/sh", "sh", "-c", cmd) and os.execv("/bin/sh", ["sh", "-c", cmd]).
      const at = q.startsWith("os.spawn") ? 1 : 0; // spawn* take a mode first
      const path = positional[at];
      const list = positional.slice(at + 1);
      if (path && (SHELL_NAME.test(path.text) || /^\s*[rbuRBU]?["'][^"']*\/(?:ba|da|z|k|c|tc)?sh["']\s*$/.test(path.text))) {
        command = list.length === 1 && /^\s*[[(]/.test(list[0].text) ? shellDashC(masked, plain, list[0]) : dashC(masked, plain, list);
      }
    }
    if (command) {
      if (!taints(...span(command)) && !args.some((a) => a !== command && /^\s*args\s*=/.test(a.text) && taints(...span(a)))) continue;
      if (narrowOf().constantArg(command, call, "shell")) { keep({ pattern: "command-injection-narrowed", call: q, line, tainted: false, confidence: "potential", via: narrowOf().lastUsed }); continue; }
      keep({ pattern: "command-injection", call: q, line, tainted: true, confidence: "likely" });
      continue;
    }
    const yamlUnsafe = PY_YAML_LOAD.has(q) && !yamlSafe(args, positional, kw, kwValue);
    if (PY_DESERIALIZE.has(q) || yamlUnsafe) {
      const a = positional[0] || kw("data") || kw("stream") || kw("file") || kw("s");
      if (!a || PY_LITERAL.test(a.text)) continue;
      const tainted = taints(...span(a));
      keep({ pattern: "deserialization", call: q, line, tainted, confidence: tainted ? "likely" : "potential" });
      continue;
    }
    const sqlMethod = call.name.includes(".") && PY_SQL_METHODS.has(last);
    if (sqlMethod || PY_SQL_FUNCS.has(q)) {
      const a = last === "extra" ? { text: plain.slice(call.open + 1, call.close), start: call.open + 1 } : positional[0] || kw("sql") || kw("query") || kw("raw_query");
      if (!a) continue;
      if (!taints(...span(a)) || !(sqlish(...span(a)) || last === "extra" || PY_SQL_FUNCS.has(q))) continue;
      if (narrowOf().constantArg(a, call, "sql")) { keep({ pattern: "sql-injection-narrowed", call: last, line, tainted: false, confidence: "potential", via: narrowOf().lastUsed }); continue; }
      keep({ pattern: "sql-injection", call: sqlMethod ? `.${last}()` : q, line, tainted: true, confidence: "likely" });
    }
  }
  hits.push(...pyAddressHits({
    plain, code, defs, params, recs, resolve, splitArgs, pairOf, lineOf, onIncomplete: opts.onIncomplete,
    calls: allCalls.filter((c) => code[c.at] === plain[c.at] && code[c.open] === "(" && pairOf(c.open) === c.close),
  }));
  if (narrow?.over) opts.onIncomplete?.("the narrowing check took more than the file's work budget, so its findings were kept as they are");
  return hits;
}

/** yaml.load(…) with a safe Loader named (second positional or Loader=). */
function yamlSafe(args, positional, kw, kwValue) {
  const loader = kw("Loader") || positional[1];
  if (!loader) return false;
  const v = loader === positional[1] ? loader.text.trim() : kwValue(loader);
  return PY_YAML_SAFE_LOADER.test(v);
}

/** `["sh", "-c", cmd]` (also `/bin/sh`, `bash`, `/usr/bin/env bash`): the command elements after "-c". */
function shellDashC(code, plain, a) {
  const t = code.slice(a.start, a.start + a.text.length).trim();
  if (!/^[[(]/.test(t)) return null;
  const inner = a.text.trim().slice(1, -1);
  const innerStart = a.start + a.text.indexOf(a.text.trim()) + 1;
  return dashC(code, plain, splitArgs(code.slice(innerStart, innerStart + inner.length), inner, innerStart));
}

/** Argument words (a list's elements, or exec's arguments): the command after `[wrappers] shell [flags] -c`. */
function dashC(code, plain, parts) {
  let i = 0;
  while (parts[i] && (ENV_NAME.test(parts[i].text) || WRAPPER.test(parts[i].text))) i++;
  if (!parts[i] || !SHELL_NAME.test(parts[i].text)) return null;
  i++;
  while (parts[i] && FLAG.test(parts[i].text) && !DASH_C.test(parts[i].text)) i++;
  if (!parts[i] || !DASH_C.test(parts[i].text)) return null;
  const rest = parts.slice(i + 1);
  if (!rest.length) return null;
  const s = rest[0].start;
  const e = rest[rest.length - 1].start + rest[rest.length - 1].text.length;
  return { text: plain.slice(s, e), start: s };
}

/**
 * Every call in the file: { name (dotted, blanks removed), at, open, close }.
 * A name is read forward from its first identifier, across `.` with blanks; a
 * name that follows a "." is part of an earlier chain and not a start. Linear.
 */
function calls(code, plain, pairOf) {
  const out = [];
  const n = code.length;
  const isId = (c) => c !== undefined && /\w/.test(c);
  const blank = (c) => c === " " || c === "\t";
  for (const m of code.matchAll(/[A-Za-z_]\w*/g)) {
    const at = m.index;
    if (isId(code[at - 1])) continue;
    let b = at - 1;
    while (b >= 0 && blank(code[b])) b--;
    if (code[b] === ".") continue;
    let name = m[0];
    let i = at + m[0].length;
    for (;;) {
      let k = i;
      while (k < n && blank(code[k])) k++;
      if (code[k] !== ".") { i = k; break; }
      k++;
      while (k < n && blank(code[k])) k++;
      const s = k;
      while (k < n && isId(code[k])) k++;
      if (k === s) { i = k; break; }
      name += "." + code.slice(s, k);
      i = k;
    }
    if (code[i] !== "(") continue;
    if (/^(?:def|class|if|elif|while|for|return|and|or|not|in|is|lambda|print|with|assert|yield|await|import|from)$/.test(name)) continue;
    const close = pairOf(i);
    if (close === -1) continue;
    out.push({ name, at, open: i, close });
  }
  // `__import__("os").system(cmd)`
  for (const m of plain.matchAll(/__import__\s*\(\s*["'](\w+)["']\s*\)\s*\.\s*(\w+)\s*\(/g)) {
    if (code[m.index] !== plain[m.index]) continue;
    const open = m.index + m[0].length - 1;
    const close = pairOf(open);
    if (close !== -1) out.push({ name: `${m[1]}.${m[2]}`, at: m.index, open, close, imported: true });
  }
  return out;
}

function lineIndexOf(src) {
  const starts = [0];
  for (let i = 0; i < src.length; i++) if (src[i] === "\n") starts.push(i + 1);
  return (pos) => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= pos) lo = mid; else hi = mid - 1; }
    return lo + 1;
  };
}
