/**
 * Addresses a visitor chooses, in one JavaScript or TypeScript file:
 *
 *   ssrf           the server fetches an address from the request
 *   open-redirect  the server sends the visitor on to an address from the request
 *
 * Both ask who chooses the HOST, not whether request data is nearby. So a value is
 * read as an expression: `https://api.example.com/${id}` and `/invoices/${id}` have
 * a fixed host and are fine, `${body.url}` and `new URL(next, base)` are not. A
 * value that comes out of a call this file can't read (`stripe.create(body).url`)
 * is not counted as the visitor's: that is a known miss, chosen over reporting
 * every checkout redirect.
 *
 * A check on the address (an allowlist, a host compare, a function named
 * `isSafeUrl`) never silences a finding, because no rule here proves that it works:
 *
 *   checked: "none"    no check seen: likely
 *   checked: "some"    a check this file can't judge, or a weak one: potential
 *   checked: "strong"  a host looked up in a fixed list, or a path that must start
 *                      with one "/": an info note
 */
import { lexJs, bracketPairs } from "./js-lex.js";

/** Request data the visitor writes. Cookies, headers and the request's own URL are left out: a link can't set them. */
const SOURCE_PATH = /^(?:(?:ctx|c|context|event|this)\.)?(?:req|request)\.(?:body|query(?:\(\))?|params?(?:\(\))?|json\(\)|formData\(\)|text\(\)|nextUrl\.searchParams)(?![\w$])|^(?:[\w$]+(?:\(\))?\.)+searchParams(?![\w$])|^(?:ctx\.query|event\.(?:queryStringParameters|body)|formData\.get\(\))(?![\w$])/;
/** Methods that hand the same text on. */
const SAME = new Set(["get", "getAll", "trim", "trimStart", "trimEnd", "toString", "toLowerCase", "slice", "substring", "substr", "replace", "replaceAll", "concat", "normalize", "valueOf", "at", "entries"]);
/** Parts of a URL or a parse result that can't choose a host. */
const HARMLESS = new Set(["pathname", "search", "hash", "length", "port", "protocol", "size", "success", "error"]);
const SAME_FN = new Set(["String", "decodeURIComponent", "decodeURI", "unescape", "atob", "Request", "structuredClone"]);
const PARSE = new Set(["parse", "safeParse", "parseAsync", "safeParseAsync"]);

const HTTP_VERB = "get|post|put|patch|delete|head|options|request|stream|fetch";
const FETCHERS = new RegExp(String.raw`^(?:(?:globalThis|global|window|self|event)\.)?fetch$|^(?:nodeFetch|node_fetch|undiciFetch)$|^(?:axios|got|ky|needle)(?:\.(?:${HTTP_VERB}))?$|^(?:superagent|undici|https?)\.(?:${HTTP_VERB})$|(?:^|\.)(?:page|tab)\.goto$`);
const REDIRECTS = /^(?:redirect|permanentRedirect)$|(?:^|\.)(?:res|response|reply|NextResponse|Response|c|ctx|context)\.redirect$/;
const HEADER_SETTERS = /\.(?:setHeader|header|set|append)$/;
const URL_KEYS = /^\s*["']?(?:url|uri|href|baseURL|baseUrl|prefixUrl|host|hostname)["']?\s*:/;

/** The host is settled by this text: what follows it can only be a path or a query. "\u0001" is a value the file sets. */
const HOST_FIXED = /^\s*https?:\/\/[^/?#\\]+[/?#]|^\s*\/[^/\\\u0001]|^\s*[?#]|\u0001[/?#]/i;

const IDENT = /[A-Za-z_$][\w$]*/y;
const MAX_DEPTH = 120;
const MAX_PREFIX = 2048;
const CONTAINER = new Set(["body", "data", "input", "payload", "json", "query", "params", "form", "formData", "values", "args", "result", "parsed"]);
const NOT_CALLEE = new Set(["if", "for", "while", "switch", "catch", "with", "return", "await", "typeof", "function"]);

/** Calls and compares that look like a check of an address. A bare `startsWith("http")` is none. */
const CHECK = /\.(?:hostname|host|origin)\s*[!=]==?|[!=]==?[^;\n]{0,80}\.(?:hostname|host|origin)\b|\b(?:includes|has|test|some|indexOf|endsWith|match)\s*\(|\bstartsWith\s*\(\s*(?!["'`]https?:?\/{0,2}["'`])|\breplace(?:All)?\s*\(|\b[\w$]{0,60}(?:valid|allow|safe|assert|check|verif|permit|block|private|trusted|whitelist|denylist|sanit)[\w$]{0,60}\s*\(/i;

/**
 * @param {string} src   comments blanked, strings kept (lexJs plain)
 * @param {string} code  strings masked (lexJs code)
 * @param {{ actionParams?: Iterable<string>, lineOf: (i: number) => number, onIncomplete?: (why: string) => void }} opts
 * @returns {{ pattern: string, call: string, line: number, tainted: boolean, confidence: string, checked: string }[]}
 */
export function urlSinks(src, code, { actionParams = [], lineOf, onIncomplete }) {
  // A client component runs in the browser: its fetch is not the server's.
  if (/^\s*(?:["']use strict["'];?\s*)?["']use client["']/.test(src.slice(0, 2000))) return [];
  // One budget for the whole file: nested calls and values are one text each, read once per level.
  const work = { left: 24 * code.length + 1024 * 1024 };
  const sinks = findSinks(src, code, work);
  const reader = valueReader(src, code, new Set(actionParams), work);
  const out = [];
  for (const s of sinks) {
    const names = new Set();
    if (!s.values.some(([from, to]) => reader.hostFromVisitor(src.slice(from, to), code.slice(from, to), from, names, 0))) continue;
    const checked = reader.checkOf(names, s.values[0][1], s.pattern);
    out.push({ pattern: s.pattern, call: s.call, line: lineOf(s.at), tainted: true, confidence: checked === "none" ? "likely" : "potential", checked });
  }
  if (work.left < 0) onIncomplete?.("following the addresses it fetches took more than the file's work budget, so some were not checked");
  return out;
}

/** Every call that fetches or redirects, with the ranges that hold its address. */
function findSinks(src, code, work) {
  const out = [];
  const pair = bracketPairs(code);
  const argsOf = (open) => topLevel(code, open + 1, pair(open), work);
  for (const m of code.matchAll(/(?<![\w.$])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[\w$]+){0,12}(?=\s*(?:<[\w$.[\]|, ]{1,80}>\s*)?\()/g)) {
    const call = m[0].replace(/\s|\?/g, "");
    const fetches = FETCHERS.test(call);
    const redirects = !fetches && REDIRECTS.test(call);
    const sets = !fetches && !redirects && HEADER_SETTERS.test(call);
    if (!fetches && !redirects && !sets) continue;
    const open = code.indexOf("(", m.index + m[0].length);
    if (pair(open) === -1) continue;
    const args = argsOf(open);
    if (!args.length) continue;
    let values = [args[0]];
    if (sets) {
      if (args.length < 2 || !/^\s*["'`]location["'`]\s*$/i.test(src.slice(...args[0]))) continue;
      values = [args[1]];
    } else if (redirects && args.length > 1 && /^\s*(?:\d{3}|[\w$.]*(?:status|code)[\w$.]*)\s*$/i.test(src.slice(...args[0]))) values = [args[1]];
    else if (fetches) values = objectUrls(src, code, args[0], pair, work) || values;
    // A declaration (`async function fetch(url) {`) is no call.
    if (declares(code, m.index)) continue;
    out.push({ pattern: fetches ? "ssrf" : "open-redirect", call: sets ? `${call} Location` : call, at: m.index, values });
  }
  // `new Response(null, { headers: { Location: next } })`: the header is always written with a capital in code that sends it.
  for (const m of src.matchAll(/(?<![\w$.])(?:Location|["']Location["'])\s*:(?!:)/g)) {
    if (code[m.index] !== src[m.index]) continue;
    const from = m.index + m[0].length;
    const end = topLevel(code, from, code.length, work, true)[0];
    if (end) out.push({ pattern: "open-redirect", call: "the Location header", at: m.index, values: [end] });
  }
  return out;
}

/** `axios({ url: x })`: the ranges of the properties that name the address, or null when the argument is no object. */
function objectUrls(src, code, [from, to], pair, work) {
  const lead = from + (/^\s*/.exec(code.slice(from, to))[0].length);
  if (code[lead] !== "{") return null;
  const out = [];
  for (const [a, b] of topLevel(code, lead + 1, pair(lead), work)) {
    const m = URL_KEYS.exec(src.slice(a, b));
    if (m) out.push([a + m[0].length, b]);
    else if (/^\s*(?:url|uri|href|host|hostname)\s*$/.test(src.slice(a, b))) out.push([a, b]);
  }
  return out;
}

/** The ranges between top-level commas from `from` to `to`. `one`: only the first, ending at a closing bracket or ";" too. */
function topLevel(code, from, to, work, one = false) {
  const out = [];
  if (work.left < 0) return out;
  let depth = 0, start = from;
  for (let i = from; i < to; i++) {
    const c = code[i];
    work.left--;
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (one && depth === 0) return [[start, i]]; depth--; }
    else if (depth === 0 && (c === "," || (one && c === ";"))) { out.push([start, i]); if (one) return out; start = i + 1; }
  }
  if (code.slice(start, Math.max(start, to)).trim()) out.push([start, to]);
  return out;
}

/** Where an expression that starts at `from` ends: ";", a top-level ",", a closing bracket, or a line end nothing continues. */
function expressionEnd(code, from, work) {
  if (work.left < 0) return from;
  let depth = 0;
  for (let i = from; i < code.length; i++) {
    const c = code[i];
    work.left--;
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (depth === 0) return i; depth--; }
    else if (depth === 0) {
      if (c === ";" || c === ",") return i;
      if (c === "\n" && code.slice(from, i).trim()) {
        let k = i + 1;
        while (k < code.length && /\s/.test(code[k])) k++;
        let b = i - 1;
        while (b > from && /\s/.test(code[b])) b--;
        if (!/[.?:+|&=]/.test(code[k] || ";") && !/[+?:|&=(,.]/.test(code[b])) return i;
        i = k - 1;
      }
    }
  }
  return code.length;
}

/**
 * Reads who chooses a value. Everything is looked up from a sink backwards, so a file
 * without one costs nothing, and each name's value is read once.
 */
function valueReader(src, code, actionParams, work) {
  const spend = (n) => { work.left -= n; return work.left >= 0; };
  let table = null;
  const bindings = () => (table ||= readBindings(src, code, work));
  const memo = new Map();
  let checks = null;

  /** True when the visitor chooses the host of this expression. */
  function hostFromVisitor(p, c, at, names, depth) {
    if (!spend(p.length + 1)) return false;
    if (depth > MAX_DEPTH) return true; // a chain nobody writes by hand: reported, never dropped
    return alternatives(c).some(([a, b]) => concatFromVisitor(p.slice(a, b), c.slice(a, b), at + a, names, depth + 1));
  }

  /** `"https://" + host + "/x"` and templates: pieces in order, until the host is settled. */
  function concatFromVisitor(p, c, at, names, depth) {
    // Read up to MAX_PREFIX: past it the host counts as open, so padding can't settle one.
    let text = "";
    const unknown = () => { if (!text.endsWith("\u0001")) text += "\u0001"; };
    const settled = () => text.length <= MAX_PREFIX && HOST_FIXED.test(text);
    for (const [a, b] of splitPlus(c)) {
      const lead = a + /^\s*/.exec(c.slice(a, b))[0].length;
      const raw = p.slice(lead, b).trimEnd();
      if (/^(?:"[^"]*"|'[^']*')$/.test(c.slice(lead, lead + raw.length))) text += raw.slice(1, -1);
      else if (raw[0] === "`" && c.indexOf("`", lead + 1) === lead + raw.length - 1) {
        for (const piece of templatePieces(raw)) {
          if (piece.text !== undefined) text += piece.text;
          else {
            if (!spend(piece.expr.length)) return false;
            const lexed = lexJs(piece.expr);
            if (hostFromVisitor(lexed.plain, lexed.code, at + lead, names, depth)) return true;
            unknown();
          }
          if (settled()) return false;
        }
      } else if (atomFromVisitor(p.slice(a, b), c.slice(a, b), at + a, names, depth)) return true;
      else unknown();
      if (settled()) return false;
    }
    return false;
  }

  /** One operand: a name, a member chain, a call, `new URL(…)`, or something in parentheses. */
  function atomFromVisitor(p, c, at, names, depth) {
    const atom = readChain(p, c, work);
    if (!atom) return false;
    const { head, inner, tail } = atom;
    let i = 0;
    let from = false;
    const read = (r) => Boolean(r) && hostFromVisitor(p.slice(...r), c.slice(...r), at + r[0], names, depth);
    if (inner) from = read(inner);
    else {
      const path = head + tail.map((t) => (t.args ? "()" : t.name === undefined ? "[]" : `.${t.name}`)).join("");
      const m = SOURCE_PATH.exec(path);
      if (m) {
        from = true;
        for (let left = m[0].length - head.length; left > 0; i++) left -= tail[i].args ? 2 : tail[i].name === undefined ? 2 : tail[i].name.length + 1;
        names.add(p.trim().replace(/^(?:await|new)\s+/, ""));
      } else if (tail[0]?.args) {
        const [a0, a1] = tail[0].args;
        if (head === "URL") from = read(a0) || (Boolean(a0) && !/^\s*["'`]https?:\/\//i.test(p.slice(...a0)) && read(a1));
        else if (SAME_FN.has(head)) from = read(a0);
        i = 1;
      } else from = nameFromVisitor(head, at, names, depth);
    }
    // `schema.parse(body)`, wherever in the chain it stands.
    for (let k = tail.length - 1; k > 0 && !from; k--) {
      if (tail[k].args && PARSE.has(tail[k - 1].name) && read(tail[k].args[0])) { from = true; i = k + 1; }
    }
    if (!from) return false;
    for (; i < tail.length; i++) {
      const t = tail[i];
      if (t.args) return false;
      if (HARMLESS.has(t.name)) return false;
      if (tail[i + 1]?.args) { if (!SAME.has(t.name)) return false; i++; }
    }
    return true;
  }

  function nameFromVisitor(name, at, names, depth) {
    // The query of the request, whichever way the file got it: destructured, or a page's own prop.
    if (name === "searchParams") return true;
    const all = bindings().get(name);
    if (!all) return false;
    const declared = all.filter((b) => b.declares);
    if (!spend(all.length)) return false;
    const decl = innermost(declared, at);
    let found = false;
    for (const b of all) {
      if (b !== decl) {
        if (b.declares) continue;
        if (!spend(declared.length + 1)) break;
        if (innermost(declared, b.at) !== decl) continue;
      }
      if (bindingFromVisitor(b, names, depth)) { found = true; break; }
    }
    if (found && decl) names.add(decl);
    return found;
  }

  function bindingFromVisitor(b, names, depth) {
    const known = memo.get(b);
    if (known) { if (known.from) for (const n of known.names) names.add(n); return known.from; }
    const mine = new Set();
    memo.set(b, { from: false, names: mine }); // a name that reads itself adds nothing
    let from = false;
    if (b.param) {
      from = b.nest || actionParams.has(b.name) || (b.fn ? b.fn.calls() : []).some((args) => {
        const r = args[b.index];
        if (!r) return false;
        const field = b.field && fieldOf(src, code, r, b.field, work);
        const [x, y] = field || r;
        return hostFromVisitor(src.slice(x, y), code.slice(x, y), x, mine, depth + 1);
      });
    } else from = hostFromVisitor(src.slice(b.from, b.to), code.slice(b.from, b.to), b.from, mine, depth + 1) && !(b.field && HARMLESS.has(b.field));
    memo.set(b, { from, names: mine });
    if (from) for (const n of mine) names.add(n);
    return from;
  }

  /**
   * How the address is checked before the sink at `sinkAt`: "none", "some" or "strong".
   * Read from the lines that name the value, or a value read from it to check it.
   */
  function checkOf(names, sinkAt, pattern) {
    const watched = new Set();
    const texts = [];
    for (const n of names) if (typeof n === "string") texts.push(n); else watched.add(n);
    // `const host = new URL(url).hostname` and `const ok = url.startsWith("/")`: read to check it.
    for (const b of [...watched]) {
      for (const list of bindings().values()) {
        for (const d of list) {
          if (d.param || watched.has(d) || d.at < b.block[0] || d.at > b.block[1] || !spend(d.to - d.from + 1)) continue;
          const text = src.slice(d.from, d.to);
          if (new RegExp(NAMED(b.name)).test(code.slice(d.from, d.to)) && (CHECK.test(text) || /\bnew\s+URL\s*\(|\.(?:hostname|host|origin)\b/.test(text)) && !/\bawait\s+[\w$.]*fetch\b/.test(text)) watched.add(d);
        }
      }
    }
    checks ||= [...lines(code)].filter((l) => CHECK.test(judged(src.slice(l[0], l[1]))));
    let seen = "none";
    for (const [from, to] of checks) {
      if (from > sinkAt) break;
      if (!spend(to - from + 1)) return "none";
      const text = src.slice(from, to);
      const byText = texts.some((x) => text.includes(x) && (to < sinkAt || CHECK.test(text.replace(x, ""))));
      const by = [...watched].filter((b) => {
        if (from > b.block[1] || to < b.block[0]) return false;
        // `validate(body)` checks the body, not the address in it; `isAllowed(body.url)` does.
        return new RegExp(NAMED(b.name) + (CONTAINER.has(b.name) ? "\\s*\\??\\." : "")).test(code.slice(from, to));
      });
      if (!byText && !by.length) continue;
      seen = "some";
      if (by.some((b) => (pattern === "ssrf" ? listedHost(text, b, from) : ownPath(text, b.name)) && !writtenBetween(b, to, sinkAt)) && used(text, to, sinkAt)) return "strong";
    }
    return seen;
  }

  /** `if (!HOSTS.has(url.hostname)) { return …`, with HOSTS a constant list of plain names. */
  function listedHost(text, b, from) {
    const m = /^\s*if\s*\(.*!\s*([\w$]+)\s*\.\s*(?:has|includes)\s*\(\s*([\w$]+)\s*(?:\.\s*(?:hostname|host|origin)\s*)?\)/.exec(text);
    if (!m || m[2] !== b.name) return false;
    const list = bindings().get(m[1]) || [];
    if (list.length !== 1 || !fixedList(src.slice(list[0].from, Math.min(list[0].to, list[0].from + 20_000)))) return false;
    return /\b(?:return|throw)\b|\berror\s*\(/.test(code.slice(from, from + 400).split("\n").slice(0, 3).join("\n"));
  }

  /** One "/" first and not two, in one expression: the visitor stays on this site. */
  function ownPath(text, name) {
    const n = escapeRegExp(name);
    const starts = (what) => String.raw`${n}\s*\??\.\s*startsWith\s*\(\s*["'\x60]${what}["'\x60]\s*\)`;
    return (new RegExp(`(?<![!\\w$.])${starts("/")}\\s*&&`).test(text) && new RegExp(String.raw`!\s*${starts("//")}`).test(text))
      || new RegExp(String.raw`/\^\\/\(\?!(?:\\/|\[\\?/\\\\\])\)/\s*\.\s*test\s*\(\s*${n}\s*\)`).test(text);
  }

  /** `const ok = <check>;` counts only if something reads `ok` before the address is used. */
  function used(text, to, sinkAt) {
    const name = /^\s*(?:const|let|var)\s+([\w$]+)/.exec(text)?.[1];
    return !name || new RegExp(NAMED(name)).test(src.slice(to, Math.max(to, sinkAt))); // src: `${origin}${safe}` counts
  }

  function writtenBetween(b, from, to) {
    return (bindings().get(b.name) || []).some((w) => w !== b && !w.declares && w.at > from && w.at < to);
  }

  return { hostFromVisitor, checkOf };
}

/** A name as a whole word in masked code, not a property of something else. */
const NAMED = (name) => String.raw`(?<![\w$.])${escapeRegExp(name)}(?![\w$])`;
const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The line without tests that only ask for http or https: they say nothing about the host. */
const judged = (text) => text.replace(/\/\^\(?(?:\?:)?https?\??\)?:?(?:\\\/){0,2}\/[a-z]{0,4}\s*\.\s*test\s*\(/g, "");

/** Is the name at `i` being declared (`function fetch(`), not called? */
const declares = (code, i) => /\bfunction[\s*]*$/.test(code.slice(Math.max(0, i - 20), i));

/** `new Set(["a.com", "b.com"])` or `["a.com"]`: nothing in it but plain quoted names. */
function fixedList(value) {
  let v = value.trim();
  if (/^new\s+Set\s*\(/.test(v) && v.endsWith(")")) v = v.slice(v.indexOf("(") + 1, -1).trim();
  if (!v.startsWith("[") || !v.endsWith("]")) return false;
  const items = v.slice(1, -1).split(",").map((x) => x.trim());
  if (items.at(-1) === "") items.pop();
  return items.length > 0 && items.every((x) => /^(["'])[\w.:/-]+\1$/.test(x));
}

/** The file's lines, as [from, to]. */
function* lines(code) {
  let from = 0;
  for (let i = code.indexOf("\n"); i !== -1; i = code.indexOf("\n", from)) { yield [from, i]; from = i + 1; }
  yield [from, code.length];
}

/** Of the declarations whose block holds `at`, the innermost. */
function innermost(list, at) {
  let best;
  for (const b of list) if (b.block[0] <= at && at <= b.block[1] && (!best || b.block[0] >= best.block[0])) best = b;
  return best;
}

/** In `{ url: x, … }`, the range of one property's value; undefined when the text is no object literal. */
function fieldOf(src, code, [from, to], field, work) {
  const lead = from + /^\s*/.exec(code.slice(from, to))[0].length;
  if (code[lead] !== "{") return undefined;
  for (const [a, b] of topLevel(code, lead + 1, code.lastIndexOf("}", to - 1), work)) {
    const m = /^\s*["']?([\w$]+)["']?\s*(:?)/.exec(src.slice(a, b));
    if (m && m[1] === field) return m[2] ? [a + m[0].length, b] : [a, b];
  }
  return [lead, lead];
}

/**
 * The parts of an expression that can be its value: both sides of `||` and `??`, both
 * branches of a ternary, the right side of `&&`. A comparison or a function has none.
 */
function alternatives(c) {
  const out = [];
  let depth = 0, from = 0;
  const push = (to) => { const t = c.slice(from, to); if (t.trim() && !/[=!]==?|=>|\s(?:in|instanceof)\s|^\s*!(?!=)/.test(flat(t))) out.push([from, to]); };
  for (let i = 0; i < c.length; i++) {
    const ch = c[i];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") depth--;
    if (depth !== 0) continue;
    if (ch === "=" && c[i + 1] === ">") return [];
    const two = c.slice(i, i + 2);
    if (two === "||" || two === "??") { push(i); from = i + 2; i++; }
    else if (two === "&&") { from = i + 2; i++; }
    else if (ch === "?" && c[i + 1] !== ".") from = i + 1;
    else if (ch === ":") { push(i); from = i + 1; }
  }
  push(c.length);
  return out;
}

/** The text with everything inside brackets blanked. */
function flat(t) {
  let depth = 0, out = "";
  for (const ch of t) {
    if (ch === ")" || ch === "]" || ch === "}") depth--;
    out += depth > 0 ? " " : ch;
    if (ch === "(" || ch === "[" || ch === "{") depth++;
  }
  return out;
}

function splitPlus(c) {
  const out = [];
  let depth = 0, from = 0;
  for (let i = 0; i < c.length; i++) {
    const ch = c[i];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") depth--;
    else if (ch === "+" && depth === 0) { out.push([from, i]); from = i + 1; }
  }
  out.push([from, c.length]);
  return out;
}

/** A template literal (its backticks included) as its texts and its `${…}` expressions, in order. */
function templatePieces(raw) {
  const out = [];
  let text = "";
  const end = raw.length - 1;
  for (let i = 1; i < end; i++) {
    if (raw[i] === "\\") { text += raw[++i] ?? ""; continue; }
    if (raw[i] !== "$" || raw[i + 1] !== "{") { text += raw[i]; continue; }
    if (text) out.push({ text });
    text = "";
    const close = holeEnd(raw, i + 2, end);
    out.push({ expr: raw.slice(i + 2, close) });
    i = close;
  }
  if (text) out.push({ text });
  return out;
}

/** The "}" that closes a `${`, past strings and templates inside it. */
function holeEnd(raw, from, end) {
  const stack = ["}"];
  for (let i = from; i < end; i++) {
    const want = stack[stack.length - 1];
    const ch = raw[i];
    if (ch === "\\") { i++; continue; }
    if (ch === want) { stack.pop(); if (!stack.length) return i; continue; }
    if (want === '"' || want === "'") continue;
    if (want === "`") { if (ch === "$" && raw[i + 1] === "{") { stack.push("}"); i++; } continue; }
    if (ch === "{") stack.push("}");
    else if (ch === '"' || ch === "'" || ch === "`") stack.push(ch);
  }
  return end;
}

/**
 * `await x.y(z)!.w as T` as { head, inner, tail }: the first name (or the range inside
 * leading parentheses) and what follows it. Null for anything else.
 */
function readChain(p, c, work) {
  let i = 0;
  const ws = () => { while (i < c.length && /\s/.test(c[i])) i++; };
  ws();
  for (let m; (m = /^(?:await|new)(?=[\s(])\s*/.exec(c.slice(i, i + 200)));) i += m[0].length;
  const tail = [];
  let head = "", inner = null;
  const close = (open) => { let d = 0; for (let k = open; k < c.length; k++) { if ("([{".includes(c[k])) d++; else if (")]}".includes(c[k]) && --d === 0) return k; } return -1; };
  if (c[i] === "(") {
    const e = close(i);
    if (e === -1) return null;
    inner = [i + 1, e];
    i = e + 1;
  } else {
    IDENT.lastIndex = i;
    const m = IDENT.exec(c);
    if (!m) return null;
    head = m[0];
    i = IDENT.lastIndex;
  }
  for (;;) {
    ws();
    if (c[i] === "!" && c[i + 1] !== "=") { i++; continue; }
    if (c[i] === "?" && c[i + 1] === ".") { i += 2; ws(); if (c[i] !== "(" && c[i] !== "[") i--; if (c[i] === "?") i++; }
    if (c[i] === ".") {
      i++;
      ws();
      IDENT.lastIndex = i;
      const m = IDENT.exec(c);
      if (!m) return null;
      tail.push({ name: m[0] });
      i = IDENT.lastIndex;
    } else if (c[i] === "(" || c[i] === "[") {
      const e = close(i);
      if (e === -1) return null;
      const key = c[i] === "[" && /^\s*["'`]([\w$]+)["'`]\s*$/.exec(p.slice(i + 1, e))?.[1];
      if (c[i] === "(") tail.push({ args: topLevel(c, i + 1, e, work) });
      else if (key || /^\s*\d+\s*$/.test(p.slice(i + 1, e))) tail.push({ name: key || "0" });
      else return null; // `TARGETS[body.name]`: a lookup in a list the file sets
      i = e + 1;
    } else if (c[i] === "<") {
      const g = /^<[\w$.[\]|, <>{}:;"']{1,200}>(?=\s*\()/.exec(c.slice(i, i + 220));
      if (!g) return null;
      i += g[0].length;
    } else break;
  }
  const rest = c.slice(i).trim();
  return !rest || /^(?:as|satisfies)\s/.test(rest) ? { head, inner, tail } : null;
}

/** Every name the file binds: declarations, assignments, destructured fields and parameters, each with its block. */
function readBindings(src, code, work) {
  const table = new Map();
  const pair = bracketPairs(code);
  const openOf = new Map();
  const blocks = [];
  for (let i = 0; i < code.length; i++) {
    if (code[i] !== "{" && code[i] !== "(") continue;
    const e = pair(i);
    if (e === -1) continue;
    if (code[i] === "(") openOf.set(e, i);
    else blocks.push([i, e]);
  }
  /** The innermost braces around each position, for positions in increasing order. */
  const sweep = () => {
    const stack = [[0, code.length]];
    let k = 0;
    return (at) => {
      while (k < blocks.length && blocks[k][0] < at) { while (stack.length > 1 && stack.at(-1)[1] < blocks[k][0]) stack.pop(); stack.push(blocks[k++]); }
      while (stack.length > 1 && stack.at(-1)[1] < at) stack.pop();
      return stack.at(-1);
    };
  };
  const add = (b) => { const l = table.get(b.name); if (l) l.push(b); else table.set(b.name, [b]); };
  const blockAt = sweep();
  /** `{ a, b: c = d, ...rest }` as [field, name] pairs, one level deep and inside. */
  const fields = (from, to, visit) => {
    for (const [a, b] of topLevel(code, from, to, work)) {
      const m = /^\s*(?:\.\.\.\s*)?["']?([\w$]+)["']?\s*(?::\s*([\w$]+|\{))?/.exec(src.slice(a, Math.min(b, a + 400)));
      if (!m) continue;
      if (m[2] === "{") { const o = code.indexOf("{", a); if (pair(o) !== -1) fields(o + 1, pair(o), visit); } else visit(m[1], m[2] || m[1]);
    }
  };
  for (const m of code.matchAll(/\b(const|let|var)\s+(?=[\w$])([\w$]+)|\b(?:const|let|var)\s*(\{)|(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\|\||\?\?|\+)?=(?![=>])/g)) {
    const block = blockAt(m.index);
    if (m[3]) {
      const open = m.index + m[0].length - 1;
      const close = pair(open);
      const eq = close === -1 ? null : /^\s*(?::[^=;]{1,300})?=(?![=>])/.exec(code.slice(close + 1, close + 320));
      if (!eq) continue;
      const from = close + 1 + eq[0].length;
      const to = expressionEnd(code, from, work);
      fields(open + 1, close, (field, name) => add({ name, field, at: m.index, from, to, block, declares: true }));
      continue;
    }
    if (m[1]) {
      const after = m.index + m[0].length;
      const eq = /^[\s!]*(?::[^=;\n]{1,300})?=(?![=>])/.exec(code.slice(after, after + 320));
      if (eq) { const from = after + eq[0].length; add({ name: m[2], at: m.index, from, to: expressionEnd(code, from, work), block, declares: true }); }
      else add({ name: m[2], at: m.index, from: after, to: after, block, declares: true });
      continue;
    }
    if (/\b(?:const|let|var)\s+$/.test(code.slice(Math.max(0, m.index - 12), m.index))) continue; // read above
    const from = m.index + m[0].length;
    add({ name: m[4], at: m.index, from, to: expressionEnd(code, from, work), block, declares: false });
  }

  // Functions: their parameters are declared in the body, and a named one is followed to its calls in this file.
  const callers = new Map();
  let called = null;
  const callsOf = (name) => {
    if (callers.has(name)) return callers.get(name);
    if (!called) {
      called = new Map();
      for (const m of code.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g)) {
        if (NOT_CALLEE.has(m[1]) || declares(code, m.index)) continue;
        const l = called.get(m[1]);
        if (l) l.push(m.index + m[0].length - 1); else called.set(m[1], [m.index + m[0].length - 1]);
      }
    }
    const list = (called.get(name) || []).filter((o) => pair(o) !== -1).map((o) => topLevel(code, o + 1, pair(o), work));
    callers.set(name, list);
    return list;
  };
  const addParams = (open, close, body, name) => {
    const fn = name ? { calls: () => callsOf(name) } : null;
    topLevel(code, open + 1, close, work).forEach(([a, b], index) => {
      const text = code.slice(a, Math.min(b, a + 600));
      const nest = /^\s*@(?:Body|Query|Param)\s*\([^()]*\)\s*/.exec(text);
      const at = a + (nest ? nest[0].length : 0);
      const brace = /^\s*\{/.exec(code.slice(at, at + 60));
      const base = { at: body[0], block: body, declares: true, param: true, fn, index, nest: Boolean(nest) };
      if (brace) { const o = at + brace[0].length - 1; if (pair(o) !== -1) fields(o + 1, pair(o), (field, n) => add({ ...base, name: n, field })); return; }
      const m = /^\s*(?:(?:public|private|readonly|protected)\s+)*(?:\.\.\.\s*)?([A-Za-z_$][\w$]*)/.exec(code.slice(at, at + 200));
      if (m) add({ ...base, name: m[1] });
    });
  };
  /** The name of the function whose parameters open at `i`: `function load(`, `const load = async (`. */
  const nameBefore = (i) => {
    const text = code.slice(Math.max(0, i - 300), i).trimEnd().replace(/<[^<>()]{1,100}>$/, "").trimEnd();
    const named = /\bfunction[\s*]+([\w$]{1,80})$/.exec(text);
    if (named) return named;
    const value = text.replace(/\bfunction[\s*]*$/, "").trimEnd().replace(/\basync$/, "").trimEnd();
    return value.endsWith("=") ? /\b(?:const|let|var)\s+([\w$]{1,80})(?:\s*:[^=;\n]{1,200})?$/.exec(value.slice(0, -1).trimEnd()) : null;
  };
  for (const m of code.matchAll(/=>|\)\s*(?::[^={}();\n]{1,200})?\{/g)) {
    if (m[0] === "=>") {
      let k = m.index - 1;
      while (k >= 0 && /\s/.test(code[k])) k--;
      const bodyFrom = m.index + 2 + /^\s*/.exec(code.slice(m.index + 2, m.index + 200))[0].length;
      const body = code[bodyFrom] === "{" && pair(bodyFrom) !== -1 ? [bodyFrom, pair(bodyFrom)] : [bodyFrom, expressionEnd(code, bodyFrom, work)];
      let close = k;
      if (code[k] !== ")") {
        // `x => …`, or a return type between the parameters and the arrow.
        const typed = /\)\s*:[^()=;{}]{1,200}$/.exec(code.slice(Math.max(0, k - 220), k + 1));
        if (typed) close = Math.max(0, k - 220) + typed.index;
        else {
          const one = /(?<![\w$.])([A-Za-z_$][\w$]*)$/.exec(code.slice(Math.max(0, k - 80), k + 1));
          if (one) { const at = k + 1 - one[1].length; const n = nameBefore(at); add({ name: one[1], at: body[0], block: body, declares: true, param: true, index: 0, nest: false, fn: n ? { calls: () => callsOf(n[1]) } : null }); }
          continue;
        }
      }
      const open = openOf.get(close);
      if (open === undefined) continue;
      const n = nameBefore(open);
      addParams(open, close, body, n && (n[1]));
      continue;
    }
    const open = openOf.get(m.index);
    const bodyFrom = m.index + m[0].length - 1;
    if (open === undefined || pair(bodyFrom) === -1) continue;
    const callee = /(?<![\w$])[\w$]{1,60}$/.exec(code.slice(Math.max(0, open - 80), open).trimEnd())?.[0];
    if (callee && callee !== "function" && NOT_CALLEE.has(callee)) continue;
    const n = nameBefore(open);
    addParams(open, m.index, [bodyFrom, pair(bodyFrom)], n && (n[1]));
  }
  return table;
}
