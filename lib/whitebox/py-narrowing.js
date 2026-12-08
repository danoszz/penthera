/**
 * Narrowed values at Python sinks (E23, 2.6). The Python twin of narrowing.js:
 * a sink hit is lowered to an info note only when a structural proof and a
 * separate line-based veto both agree. Anything unread keeps the finding.
 *
 * Kinds (in the function that holds the sink):
 *   number   `n = int(x)` or `n = float(x)`: the name's only assignment
 *   choice   `v = "a" if cond else "b"`: the name's only assignment
 *   set      after `if x not in ("ls", "cat"): return …` at the function's top level
 *            or `if not re.fullmatch("^(asc|desc)$", x): return …`
 *   charset  after `if not re.fullmatch("^[a-z0-9 _.-]+$", x): return …` with no
 *            shell metacharacter: shell sinks only
 *   alias    `w = v` or `w = str(v)` of a narrowed v, the alias's only assignment
 *   compiled `c = compile(<narrowed>, "<x>", "exec")`: eval sinks only
 *
 * Python scopes are functions: a name has one binding per function. Every
 * mention of a narrowed name in that function must be accounted for (its
 * assignment, the guard, an alias's value, a sink argument); anything else
 * (a parameter of that name, `global`, `nonlocal`, a loop target, a call it is
 * passed to) voids the narrowing.
 */
import { logicalLines } from "./py-lex.js";
import { regexKind, charsetOf, escapeRegExp } from "./narrowing.js";

const STR = String.raw`[rRuU]?(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")`;
const LIT = String.raw`(?:${STR}|-?\d+(?:\.\d+)?)`;
const LIT_RE = new RegExp(`^${LIT}$`);
const IDENT = /(?<![\w.])[A-Za-z_]\w*/g;
const VALUE_MAX = 2000;
const EXIT = /^(?:return\b|raise\b|abort\s*\(|sys\.exit\s*\(|os\._exit\s*\()/;
const OK_KINDS = {
  eval: new Set(["set", "choice", "number", "compiled"]),
  // No character class at a shell: a prefix like "cd /x && " or "sudo " lets one plain word
  // pick the program (blind review round 3, H2).
  shell: new Set(["set", "choice", "number"]),
  sql: new Set(["set", "choice", "number"]),
};

/**
 * @param {string} plain  comments blanked, strings kept
 * @param {string} code   strings masked
 * @param {object[]} defs  functionDefs from py-sinks.js
 */
export function pyNarrower(plain, code, defs, expr = code) {
  const limit = 16 * code.length + (1 << 20);
  let work = 0;
  const spend = (n) => (work += n) <= limit;
  // A logical line that starts a physical line has an indentation; one after ";" has none (-1).
  const lines = logicalLines(code).map(([s, e]) => {
    const atStart = s === 0 || code[s - 1] === "\n";
    return { s, e, indent: atStart ? /^[ \t]*/.exec(code.slice(s, Math.min(e, s + 400)))[0].length : -1 };
  });
  // The innermost def holding each position, from one sweep (a loop over every def per sink
  // was quadratic, blind review of round 2, H2).
  const innerDef = new Int32Array(code.length + 1).fill(-1);
  {
    const order = defs.map((d, i) => i).sort((a, b) => defs[a].bodyStart - defs[b].bodyStart || defs[b].bodyEnd - defs[a].bodyEnd);
    const stack = [];
    let k = 0;
    for (let i = 0; i <= code.length; i++) {
      while (stack.length && defs[stack[stack.length - 1]].bodyEnd <= i) stack.pop();
      while (k < order.length && defs[order[k]].bodyStart <= i) { if (defs[order[k]].bodyEnd > i) stack.push(order[k]); k++; }
      innerDef[i] = stack.length ? stack[stack.length - 1] : -1;
    }
  }
  const defAt = (p) => (p >= 0 && p <= code.length && innerDef[p] !== -1 ? defs[innerDef[p]] : null);
  // The logical lines inside [s, e): a binary search, not a pass over every line per def.
  const linesIn = (s, e) => {
    let lo = 0, hi = lines.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (lines[mid].s < s) lo = mid + 1; else hi = mid; }
    const out = [];
    for (let i = lo; i < lines.length && lines[i].e <= e; i++) out.push(lines[i]);
    return out;
  };
  // Mentions of each name, once, on the text that keeps f-string fields: a walrus or a call
  // inside a field is a mention too (blind review N2).
  const mentionsOf = new Map();
  for (const m of expr.matchAll(IDENT)) {
    let l = mentionsOf.get(m[0]);
    if (!l) mentionsOf.set(m[0], (l = []));
    l.push(m.index);
  }
  const cache = new Map(); // def -> Map(name -> narrowing)
  const veto = lineVetoer(plain, code);
  const api = { constantArg, lastUsed: null, over: false };

  /** Narrowings in one function body, read once. */
  function narrowingsIn(d) {
    if (cache.has(d)) return cache.get(d);
    const out = new Map();
    cache.set(d, out);
    if (!spend(d.bodyEnd - d.bodyStart)) { api.over = true; return out; }
    // Blank lines carry no indentation: one after the body made `top` 0 (blind review round 3, L4).
    const body = linesIn(d.bodyStart, d.bodyEnd).filter((l) => l.indent >= 0 && code.slice(l.s, l.e).trim());
    const top = body.length ? Math.min(...body.map((l) => l.indent)) : 0;
    const assigns = new Map(); // name -> [{ line, value span }]
    for (const l of body) {
      const t = code.slice(l.s, l.e);
      const m = /^[ \t]*([A-Za-z_]\w*)[ \t]*(?::[^=\n]{1,100})?=(?!=)[ \t]*/.exec(t);
      if (!m) continue;
      let list = assigns.get(m[1]);
      if (!list) assigns.set(m[1], (list = []));
      list.push({ line: l, vs: l.s + m[0].length, ve: l.e, nameAt: l.s + m[0].indexOf(m[1]) });
    }
    // number and choice: the only assignment of the name in this function.
    for (const [name, list] of assigns) {
      if (list.length !== 1) continue;
      const a = list[0];
      const value = plain.slice(a.vs, a.ve).trim();
      const vcode = code.slice(a.vs, a.ve).trim();
      if (vcode.length > VALUE_MAX) continue;
      if (isNumberCall(vcode)) out.set(name, { kind: "number", from: a.ve, at: a.nameAt, def: d });
      else if (isChoice(value, vcode)) out.set(name, { kind: "choice", from: a.ve, at: a.nameAt, def: d });
    }
    // guards at the function's top level.
    for (let i = 0; i < body.length; i++) {
      const l = body[i];
      if (l.indent !== top) continue;
      const g = readGuard(plain, code, l);
      if (!g) continue;
      const end = exitSuite(code, body, i);
      if (end === -1) continue;
      // Every assignment of the name in this function comes before the guard.
      const list = assigns.get(g.name) || [];
      if (list.some((a) => a.vs > l.s)) continue;
      if (!out.has(g.name) || out.get(g.name).kind === "charset") out.set(g.name, { kind: g.kind, chars: g.chars, from: end, guard: { s: l.s, e: end, argAt: g.argAt }, writes: list.map((a) => a.nameAt), def: d });
    }
    // aliases and compile(), the alias's only assignment, after the narrowing.
    for (let round = 0; round < 4; round++) {
      let added = false;
      for (const [name, list] of assigns) {
        if (out.has(name) || list.length !== 1) continue;
        const a = list[0];
        const vcode = code.slice(a.vs, a.ve).trim();
        const m = /^(?:str\s*\(\s*([A-Za-z_]\w*)\s*\)|([A-Za-z_]\w*))$/.exec(vcode);
        const from = m && (m[1] || m[2]);
        const n = from && out.get(from);
        if (n && a.vs > n.from) {
          out.set(name, { kind: n.kind, chars: n.chars, from: a.ve, at: a.nameAt, via: from, viaAt: a.vs + code.slice(a.vs, a.ve).indexOf(from), def: d });
          added = true;
          continue;
        }
        const c = /^compile\s*\(/.exec(vcode);
        if (c) {
          const open = a.vs + code.slice(a.vs, a.ve).indexOf("(");
          const close = matchParen(code, open, a.ve);
          if (close === -1 || code.slice(close + 1, a.ve).trim()) continue;
          const parts = splitTop(code, open + 1, close);
          if (parts.length < 1 || parts.slice(1).some((p) => !LIT_RE.test(plain.slice(p.s, p.e).trim()))) continue;
          const used = constantNames(parts[0], out, "eval", a.vs);
          if (!used) continue;
          out.set(name, { kind: "compiled", from: a.ve, at: a.nameAt, viaUses: used, def: d });
          added = true;
        }
      }
      if (!added) break;
    }
    return out;
  }

  /** The narrowed names in plain[p.s, p.e) if it is constant once they are read as fixed values, else null. */
  function constantNames(p, nar, sink, sinkAt) {
    let rest = "";
    let last = p.s;
    const used = [];
    for (const m of code.slice(p.s, p.e).matchAll(IDENT)) {
      const n = nar.get(m[0]);
      if (!n) continue;
      if (!OK_KINDS[sink].has(n.kind) || sinkAt < n.from) return null;
      // A character class narrows a shell command only as a later argument, without blanks,
      // "-", ".", "/" or a backslash (as in narrowing.js, blind review round 1, B5).
      if (n.kind === "charset" && !(argumentChars(n.chars) && new RegExp(String.raw`^\s*${STR}\s*\+`).test(plain.slice(p.s, p.e)) && /^\s*[rRuU]?(['"])[^\s'"\\]/.test(plain.slice(p.s, p.e)))) return null;
      used.push({ name: m[0], pos: p.s + m.index });
      rest += plain.slice(last, p.s + m.index) + "0";
      last = p.s + m.index + m[0].length;
    }
    rest += plain.slice(last, p.e);
    if (!used.length || !onlyConstantTokens(rest)) return null;
    return used;
  }

  /** Every mention of the name in its function is accounted for. */
  function accounted(name, nar, sinkUses, seen = new Set()) {
    if (seen.has(name)) return true;
    seen.add(name);
    const n = nar.get(name);
    if (!n) return false;
    const ok = new Set(sinkUses.filter((u) => u.name === name).map((u) => u.pos));
    if (n.at !== undefined) ok.add(n.at);
    if (n.guard) { ok.add(n.guard.argAt); for (const w of n.writes) ok.add(w); }
    for (const m of nar.values()) {
      if (m.via === name && m.viaAt !== undefined) ok.add(m.viaAt);
      if (m.viaUses) for (const u of m.viaUses) if (u.name === name) ok.add(u.pos);
    }
    const d = n.def;
    // Only this function's mentions, found by binary search (all of the file's, per sink, was quadratic).
    const all = mentionsOf.get(name) || [];
    let lo = 0, hi = all.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (all[mid] < d.start) lo = mid + 1; else hi = mid; }
    for (let i = lo; i < all.length && all[i] < d.bodyEnd; i++) {
      if (!spend(1)) return false;
      if (!ok.has(all[i])) return false;
    }
    if (n.via && !accounted(n.via, nar, sinkUses, seen)) return false;
    if (n.viaUses) for (const u of n.viaUses) if (!accounted(u.name, nar, sinkUses, seen)) return false;
    return true;
  }

  /**
   * Is the sink argument `a` ({ text, start }) constant once narrowed? On
   * success `api.lastUsed` holds the names. Never throws a finding away on
   * doubt: a cap, a veto or an error returns false.
   */
  function constantArg(a, call, sink) {
    try {
      api.lastUsed = null;
      if (work > limit) { api.over = true; return false; }
      const d = defAt(call.at);
      if (!d) return false;
      const nar = narrowingsIn(d);
      if (!nar.size) return false;
      const used = constantNames({ s: a.start, e: a.start + a.text.length }, nar, sink, call.at);
      if (!used) return false;
      for (const u of used) if (!accounted(u.name, nar, used)) return false;
      const names = [...new Set(used.map((u) => u.name))];
      if (veto(nar, names)) return false;
      api.lastUsed = names;
      return true;
    } catch {
      return false;
    }
  }
  return api;
}

function argumentChars(chars) {
  if (!chars) return false;
  for (const c of chars) if (/\s/.test(c) || c === "-" || c === "." || c === "/" || c === "\\") return false;
  return true;
}

/** The ")" matching the "(" at open, before `end`, or -1. */
function matchParen(code, open, end) {
  let depth = 0;
  for (let i = open; i < end; i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (--depth === 0) return i; }
  }
  return -1;
}

function splitTop(code, s, e) {
  const out = [];
  let depth = 0, from = s;
  for (let i = s; i < e; i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0) { out.push({ s: from, e: i }); from = i + 1; }
  }
  out.push({ s: from, e });
  return out;
}

/** `int(…)` or `float(…)` as the whole value. */
function isNumberCall(vcode) {
  const m = /^(?:int|float)\s*\(/.exec(vcode);
  if (!m) return false;
  return matchParen(vcode, m[0].length - 1, vcode.length) === vcode.length - 1;
}

/** `LIT if cond else LIT`, the condition holding no other top-level `if`, `else` or `lambda`. */
function isChoice(value, vcode) {
  const at = (word, from) => {
    let depth = 0;
    for (let i = from; i < vcode.length; i++) {
      const c = vcode[i];
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") depth--;
      else if (depth === 0 && vcode.startsWith(word, i) && !/\w/.test(vcode[i - 1] || "") && !/\w/.test(vcode[i + word.length] || "")) return i;
    }
    return -1;
  };
  const i = at("if", 0);
  const e = i === -1 ? -1 : at("else", i + 2);
  if (i === -1 || e === -1) return false;
  if (at("if", i + 2) !== -1 && at("if", i + 2) < e) return false;
  if (at("lambda", 0) !== -1) return false;
  return LIT_RE.test(value.slice(0, i).trim()) && LIT_RE.test(value.slice(e + 4).trim());
}

/** Only literals, numbers, `+`, `%`, parentheses, commas, `str(` and `.format(` once names are `0`. */
function onlyConstantTokens(text) {
  const t = text
    .replace(new RegExp(STR, "g"), " ")
    .replace(/(?<![\w.])str(?=\s*\()/g, " ")
    .replace(/\.\s*format(?=\s*\()/g, " ")
    .replace(/(?<![\w.])\d+(?:\.\d+)?/g, " ")
    .replace(/(?<![\w.])[A-Za-z_]\w*\s?=(?!=)/g, " ") // keyword names: where=, params=
    .replace(/[()[\]+%,\s]/g, "");
  return t === "";
}

/** A Python string literal's value, for the regex guard; null for f-strings, bytes or escapes it can't read. */
function stringValue(lit) {
  const m = /^([rRuU]?)(['"])(.*)\2$/s.exec(lit.trim());
  if (!m) return null;
  if (/[rR]/.test(m[1])) return m[3];
  let out = "";
  for (let i = 0; i < m[3].length; i++) {
    const c = m[3][i];
    if (c !== "\\") { out += c; continue; }
    const n = m[3][i + 1];
    if (n === "\\" || n === "'" || n === '"') { out += n; i++; continue; }
    // Python keeps an unknown escape as written: `\-` stays `\-`, `\.` stays `\.`.
    if (/[.\-^$[\]()|*+?{}]/.test(n)) { out += c + n; i++; continue; }
    return null; // \n, \x41, \u…, \N{…}: not read
  }
  return out;
}

/** `if NAME not in (LIT, …):` or `if not re.fullmatch(LIT, NAME | str(NAME)):` on a logical line. */
function readGuard(plain, code, l) {
  const t = plain.slice(l.s, l.e);
  const tc = code.slice(l.s, l.e);
  const colon = topColon(tc);
  if (colon === -1) return null;
  const head = t.slice(0, colon);
  let m = new RegExp(String.raw`^[ \t]*if[ \t]+([A-Za-z_]\w*)[ \t]+not[ \t]+in[ \t]+[([{][ \t]*(${STR}(?:[ \t]*,[ \t]*${STR})*)(?:[ \t]*,)?[ \t]*[)\]}][ \t]*$`).exec(head);
  // `x not in ("ls")` is a substring test: a tuple needs a comma (blind review N5).
  if (m && /\bin[ \t]+\(/.test(head) && !tc.slice(0, colon).includes(",")) return null;
  if (m) return { name: m[1], kind: "set", argAt: l.s + head.indexOf(m[1]), colon: l.s + colon };
  m = new RegExp(String.raw`^[ \t]*if[ \t]+not[ \t]+re[ \t]*\.[ \t]*fullmatch[ \t]*\([ \t]*(${STR})[ \t]*,[ \t]*(?:str[ \t]*\([ \t]*([A-Za-z_]\w*)[ \t]*\)|([A-Za-z_]\w*))[ \t]*\)[ \t]*$`).exec(head);
  if (!m) return null;
  const src = stringValue(m[1]);
  if (src === null) return null;
  const anchored = src.startsWith("^") ? src : `^${src}$`;
  const kind = regexKind(anchored) || regexKind(`^(?:${src})$`);
  if (!kind) return null;
  const name = m[2] || m[3];
  return { name, kind, chars: kind === "charset" ? charsetOf(anchored) : null, argAt: l.s + head.lastIndexOf(name), colon: l.s + colon };
}

/** The ":" ending a compound statement's header (top level), or -1. */
function topColon(tc) {
  let depth = 0;
  for (let i = 0; i < tc.length; i++) {
    const c = tc[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === ":" && depth === 0 && tc[i + 1] !== "=") return i;
  }
  return -1;
}

/**
 * The guard's suite ends in return, raise or abort(): inline after the colon,
 * or the last line at the suite's own indentation. No `elif`/`else` follows.
 * Returns where the guard ends, or -1.
 */
function exitSuite(code, body, i) {
  const l = body[i];
  const tc = code.slice(l.s, l.e);
  const colon = topColon(tc);
  const inline = tc.slice(colon + 1).trim();
  let end, j = i + 1;
  if (inline) {
    if (!EXIT.test(inline)) return -1;
    end = l.e;
  } else {
    const suite = [];
    while (j < body.length && body[j].indent > l.indent) { suite.push(body[j]); j++; }
    if (!suite.length) return -1;
    const base = suite[0].indent;
    const lastAtBase = [...suite].reverse().find((x) => x.indent === base);
    if (!lastAtBase || !EXIT.test(code.slice(lastAtBase.s, lastAtBase.e).trim())) return -1;
    end = suite[suite.length - 1].e;
  }
  // Physical lines after the suite (other logical lines may sit on the guard's line after ";").
  const next = body[j];
  if (next && next.indent === l.indent && /^(?:elif|else)\b/.test(code.slice(next.s, next.e).trim())) return -1;
  if (inline) {
    const after = body[i + 1];
    if (after && after.indent === -1) return -1; // `if …: return; x = 1` on one line
  }
  return end;
}

// ---------------------------------------------------------------------------
// The veto: a separate reading, line by line, with fixed whole-line templates.

const FILE_VOIDS = [
  // Any non-ASCII letter in code: Python folds identifiers by NFKC, so `𝐜𝐦𝐝` is `cmd` (blind review N1).
  /[^\x00-\x7f]/,
  /\bfrom[ \t]+\S+[ \t]+import[ \t]+\*/,
  /\b(?:_getframe|f_locals|f_globals|currentframe|f_back)\b/,
  // A walrus on a built-in anywhere, past blanks, line breaks or a backslash (verification review).
  /(?<![\w.])(?:str|int|float|compile|re|fullmatch)[\s\\]*:=/,
  /(?<![\w.])(?:def|class)[ \t]+(?:str|int|float|compile|eval|exec|fullmatch)\b/,

  /\bimport\b[^\n]*\bas[ \t]+(?:re|str|int|float|compile)\b/,
  /\bfrom[ \t]+\S+[ \t]+import\b[^\n]*(?<![\w.])(?:str|int|float|compile|fullmatch)\b/,
  /__builtins__|\bbuiltins\b|\bsetattr[ \t]*\(|\bglobals[ \t]*\(|\blocals[ \t]*\(|\bvars[ \t]*\(|\bnonlocal\b|(?<![\w.])global[ \t]|\bsys[ \t]*\.[ \t]*modules\b|__class__|__dict__|re[ \t]*\.[ \t]*fullmatch[ \t]*=/,
];

/**
 * A built-in the narrowing relies on (str, int, float, compile, re, fullmatch) named other than
 * as a call or a namespace read: rebound, a parameter, a tuple target, imported from elsewhere
 * (blind review N3, N4). Annotations (`x: str`, `-> int`, `[str]`, `str | None`) and a plain
 * `import re` are fine. One pass over the masked code.
 */
const KEYWORDS = new Set(["if", "elif", "else", "for", "while", "with", "try", "except", "finally", "def", "class", "lambda", "match", "case", "async", "return", "yield", "assert", "del", "global", "nonlocal", "import", "from", "raise", "pass", "break", "continue", "await"]);

function builtinRebound(code) {
  const stripped = code.replace(/^[ \t]*import[ \t][\w., \t]*$/gm, (l) => (/\bas\b/.test(l) ? l : " ".repeat(l.length)));
  // Line starts once; each line's annotation reading once (per mention was quadratic, N1).
  const starts = [0];
  for (let i = stripped.indexOf("\n"); i !== -1; i = stripped.indexOf("\n", i + 1)) starts.push(i + 1);
  const lineOf = (p) => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= p) lo = mid; else hi = mid - 1; } return lo; };
  const info = new Map();
  const lineInfo = (li) => {
    if (info.has(li)) return info.get(li);
    const s0 = starts[li], s1 = li + 1 < starts.length ? starts[li + 1] - 1 : stripped.length;
    const line = stripped.slice(s0, s1);
    // An annotated assignment `name: T = …` or `name: T`, on a line with no ";" and no ":=";
    // its type (between ":" and "=") holds no "(" (`x: str; int = …` and `x: (int := …)`
    // rebind, blind review of the round-3 fixes, N3).
    let typeFrom = -1, typeTo = -1;
    const ann = /^[ \t]*([A-Za-z_]\w*)[ \t]*:/.exec(line);
    if (ann && !KEYWORDS.has(ann[1]) && !line.includes(";") && !line.includes(":=")) {
      const eq = line.indexOf("=", ann[0].length);
      const to = eq === -1 ? line.length : eq;
      if (!line.slice(ann[0].length, to).includes("(")) { typeFrom = ann[0].length; typeTo = to; }
    }
    // A def's parameter list: `def f(a: int, b: str = "") -> int:`.
    const def = /^[ \t]*(?:async[ \t]+)?def[ \t]+\w+[ \t]*\(/.exec(line);
    const v = { s0, line, typeFrom, typeTo, defFrom: def && !line.includes(";") ? def[0].length : -1 };
    info.set(li, v);
    return v;
  };
  for (const m of stripped.matchAll(/(?<![\w.])(?:str|int|float|compile|re|fullmatch)\b/g)) {
    const after = stripped.slice(m.index + m[0].length, m.index + m[0].length + 40);
    // A walrus right after the name rebinds it wherever it sits: a dict, a default, an annotation.
    if (/^[ \t]*:=/.test(after)) return true;
    if (/^[ \t]*[(.]/.test(after)) continue;
    const li = lineInfo(lineOf(m.index));
    const at = m.index - li.s0;
    if (li.typeFrom !== -1 && at >= li.typeFrom && at < li.typeTo) continue;
    if (li.defFrom !== -1 && at >= li.defFrom) {
      let k = at - 1;
      while (k >= 0 && at - k < 40 && (li.line[k] === " " || li.line[k] === "\t")) k--;
      const prev = li.line[k];
      if (prev === ":" || prev === "[" || prev === "|" || (prev === ">" && li.line[k - 1] === "-")) continue;
    }
    return true;
  }
  return false;
}

/**
 * Does this line bind `name` another way than `name = …` at its start: after for, as, import,
 * del, def, class, global or nonlocal; by an augmented assignment or a walrus; or inside a
 * target list (`a, name = …`, `[name] = …`, `(name) = …`)? Read by hand: linear in the line,
 * with each line's assignment and for-target read once (blind review round 3, H3; its fixes, N1).
 */
function boundOtherwise(line, name) {
  const isId = (c) => c !== undefined && /\w/.test(c);
  const eq = topLevelAssign(line);
  const lhsHasList = eq !== -1 && /[,[(]/.test(line.slice(0, eq));
  const f = /(?:^|[^\w.])for\s/.exec(line);
  const inAt = f ? line.indexOf(" in ", f.index) : -1;
  for (let at = line.indexOf(name); at !== -1; at = line.indexOf(name, at + 1)) {
    const before = line[at - 1], after = line[at + name.length];
    if (isId(before) || before === "." || isId(after)) continue;
    let k = at + name.length;
    while (k < line.length && k - at < 40 + name.length && (line[k] === " " || line[k] === "\t")) k++;
    if (/^(?:[-+*/%&|^@]|\*\*|\/\/|>>|<<)=|^:=/.test(line.slice(k, k + 3))) return true;
    let b = at - 1;
    while (b >= 0 && at - b < 40 && (line[b] === " " || line[b] === "\t")) b--;
    let w = b;
    while (w >= 0 && b - w < 12 && isId(line[w])) w--;
    if (["for", "as", "import", "del", "def", "class", "global", "nonlocal"].includes(line.slice(w + 1, b + 1))) return true;
    if (lhsHasList && at < eq) return true;
    if (f && f.index < at && inAt > at) return true;
  }
  return false;
}

/** The index of the first "=" at depth 0 that is an assignment (not ==, <=, >=, !=, :=, =>), or -1. */
function topLevelAssign(line) {
  let depth = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "=" && depth === 0 && line[i + 1] !== "=" && !"=!<>:+-*/%&|^@".includes(line[i - 1] || "")) return i;
  }
  return -1;
}

function lineVetoer(plain, code) {
  // Read with strings masked: a word inside a string never voids the file.
  const voided = FILE_VOIDS.some((re) => re.test(code)) || builtinRebound(code);
  // The veto reads the masked code too: a long string can't feed its patterns (blind review H2).
  const lines = code.split("\n").map((l) => l.trimEnd());
  const budget = { left: 32 * lines.length + 200000 };
  const memo = new Map();
  return (nar, names) => {
    if (voided) return "the file rebinds or patches a built-in the narrowing relies on";
    for (const name of names) {
      const key = `${name}@${nar.get(name)?.def?.start}`;
      if (!memo.has(key)) memo.set(key, vetoName(lines, nar, name, budget, 0));
      if (memo.get(key)) return memo.get(key);
    }
    return null;
  };
}

function vetoName(lines, nar, name, budget, depth) {
  const n = nar.get(name);
  if (!n) return "not narrowed";
  if (depth > 5) return "chain too long";
  budget.left -= 3 * lines.length;
  if (budget.left < 0) return "the veto ran out of its work budget";
  const esc = escapeRegExp(name);
  const assign = new RegExp(String.raw`^[ \t]*${esc}[ \t]*(?::[^=]+)?=(?!=)`);
  // Other bindings: after for/as/import/del/def/class/global/nonlocal, augmented or walrus,
  // or in a tuple target at a statement start. Bounded patterns, no scan to the line end.
  if (lines.some((l) => boundOtherwise(l, name))) return `\`${name}\` is bound another way in the file`;
  const assignLines = lines.filter((l) => assign.test(l));
  if (n.via || n.kind === "compiled") {
    if (assignLines.length !== 1) return `\`${name}\` is assigned on ${assignLines.length} lines`;
    if (n.kind === "compiled") {
      if (!/^[ \t]*\w+[ \t]*=[ \t]*compile\(/.test(assignLines[0])) return "compile line";
      for (const u of n.viaUses || []) { const v = vetoName(lines, nar, u.name, budget, depth + 1); if (v) return v; }
      return null;
    }
    const via = escapeRegExp(n.via);
    if (!new RegExp(String.raw`^[ \t]*${esc}[ \t]*=[ \t]*(?:str\([ \t]*${via}[ \t]*\)|${via})$`).test(assignLines[0])) return `the alias \`${name}\` is not one plain line`;
    return vetoName(lines, nar, n.via, budget, depth + 1);
  }
  if (n.kind === "number") {
    if (assignLines.length !== 1 || !new RegExp(String.raw`^[ \t]*${esc}[ \t]*=[ \t]*(?:int|float)\(.*\)$`).test(assignLines[0])) return `the number \`${name}\` is not one plain line`;
    return null;
  }
  if (n.kind === "choice") {
    const lit = String.raw`(?:[rRuU]?'[^'\\]*'|[rRuU]?"[^"\\]*"|-?\d+(?:\.\d+)?)`;
    if (assignLines.length !== 1 || !new RegExp(String.raw`^[ \t]*${esc}[ \t]*=[ \t]*${lit}[ \t]+if[ \t].*[ \t]else[ \t]+${lit}$`).test(assignLines[0])) return `the choice \`${name}\` is not one plain line`;
    return null;
  }
  // set and charset: the guard on one line, its suite exits, nothing assigns the name after it.
  const guard = new RegExp(String.raw`^([ \t]*)if[ \t]+(?:${esc}[ \t]+not[ \t]+in[ \t]+[([{][^)\]}]*[)\]}]|not[ \t]+re\.fullmatch\([ \t]*[rR]?(?:"[^"]*"|'[^']*')[ \t]*,[ \t]*(?:str\([ \t]*${esc}[ \t]*\)|${esc})[ \t]*\))[ \t]*:(.*)$`);
  const gi = lines.findIndex((l) => guard.test(l) && !/\bnot[ \t]+in[ \t]+\([^),]*\)/.test(l));
  if (gi === -1) return `the guard on \`${name}\` is not one plain line`;
  const [, ind, rest] = guard.exec(lines[gi]);
  const exits = /^[ \t]*(?:return\b|raise\b|abort\(|sys\.exit\(|os\._exit\()/;
  if (rest.trim()) { if (!exits.test(rest)) return "the guard does not exit"; }
  else {
    let k = gi + 1, last = null, base = null;
    for (; k < lines.length; k++) {
      if (!lines[k].trim()) continue;
      const li = /^[ \t]*/.exec(lines[k])[0].length;
      if (li <= ind.length) break;
      if (base === null) base = li;
      if (li === base) last = lines[k];
    }
    if (!last || !exits.test(last)) return "the guard's last line does not exit";
    if (k < lines.length && /^[ \t]*(?:elif|else)\b/.test(lines[k])) return "the guard has an else";
  }
  for (let k = gi + 1; k < lines.length; k++) if (assign.test(lines[k])) return `\`${name}\` is assigned after its guard`;
  return null;
}
