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
 * A check on the address never silences a finding, because no rule here proves that
 * every check works:
 *
 *   checked: "none"    no check seen: likely
 *   checked: "some"    a check this file can't judge, or a weak one: potential
 *   checked: "strong"  a redirect behind the site's own origin (ownPath): a note
 *
 * A fetch is never "strong". Two reviews in a row found ways past the one form that was.
 */
import { lexJs, bracketPairs } from "./js-lex.js";
import { any, Ways } from "./ways.js";

/** Request data the visitor writes. Cookies, headers and the request's own URL are left out: a link can't set them. */
const SOURCE_PATH = /^(?:(?:ctx|c|context|event|this)\.)?_?(?:req|request)\.(?:body|query(?:\(\))?|params?(?:\(\))?|json\(\)|formData\(\)|text\(\)|valid\(\)|parseBody\(\)|nextUrl\.searchParams)(?![\w$])|^(?:[\w$]+(?:\(\))?\.)+searchParams(?![\w$])|^(?:ctx\.(?:query|params)|event\.(?:queryStringParameters|body)|formData\.get\(\)|(?:getQuery|readBody|readValidatedBody|getValidatedQuery)\(\))(?![\w$])/;
/** Methods that hand the same text on. */
const SAME = new Set(["get", "getAll", "trim", "trimStart", "trimEnd", "toString", "toLowerCase", "slice", "substring", "substr", "replace", "replaceAll", "concat", "normalize", "valueOf", "at", "entries", "catch", "split"]);
/** The parts of a request a visitor fills in, when a file takes them off it: `const { body } = req`. */
const REQUEST_PARTS = new Set(["body", "query", "params"]);
/** Parts of a URL or a parse result that can't choose a host. */
const HARMLESS = new Set(["pathname", "search", "hash", "length", "port", "protocol", "size", "success", "error"]);
const SAME_FN = new Set(["String", "decodeURIComponent", "decodeURI", "unescape", "atob", "Request", "structuredClone"]);
const PARSE = new Set(["parse", "safeParse", "parseAsync", "safeParseAsync"]);

const HTTP_VERB = "get|post|put|patch|delete|head|options|request|stream|fetch";
const FETCHERS = new RegExp(String.raw`^(?:(?:globalThis|global|window|self|event)\.)?fetch$|^(?:nodeFetch|node_fetch|undiciFetch)$|^(?:axios|got|ky|needle)(?:\.(?:${HTTP_VERB}))?$|^(?:superagent|undici|https?)\.(?:${HTTP_VERB})$|(?:^|\.)(?:page|tab)\.goto$|(?:^|\.)httpService(?:\.axiosRef)?\.(?:${HTTP_VERB})$`);
const VERB = new RegExp(`^(?:${HTTP_VERB})$`);
const REDIRECTS = /^(?:redirect|permanentRedirect)$|(?:^|\.)(?:res|response|reply|NextResponse|Response|c|ctx|context)\.redirect$/;
const HEADER_SETTERS = /(?:^|\.)(?:res|response|reply|c|ctx|h|headers|[\w$]+Headers)\.(?:setHeader|header|set|append)$/;
const LOCATION_CALL = /(?:^|\.)(?:res|response|reply)\.location$/;
const URL_KEYS = /^\s*["']?(?:url|uri|href|baseURL|baseUrl|prefixUrl|host|hostname)["']?\s*:/;

/** The host is settled by this text: what follows it can only be a path or a query. "\u0001" is a value the file sets. */
const HOST_FIXED = /^\s*\/\/[^/?#\\\u0001]+[/?#]|^\s*[a-z][\w+.-]*:\/\/[^/?#\\]+[/?#]|^\s*(?:mailto|tel|sms|data|blob):|^\s*[\w.-]+\/|^\s*\/[^/\\\u0001]|^\s*[?#]|\u0001[/?#]/i;

const IDENT = /[A-Za-z_$][\w$]*/y;
const MAX_DEPTH = 120;
const MAX_PREFIX = 2048;
const CONTAINER = new Set(["body", "data", "input", "payload", "json", "query", "params", "form", "formData", "values", "args", "result", "parsed"]);
const NOT_CALLEE = new Set(["if", "for", "while", "switch", "catch", "with", "return", "await", "typeof", "function"]);

/** Lists a host or an address is looked up in, by the names people give them. A cache is no list of what is allowed. */
const LIST_NAME = String.raw`(?![\w$.]{0,60}(?:cache|seen|visited|history))[\w$.]{0,60}(?:allow|white|trust|safe|permit|block|deny|valid|known|host|domain|origin|site|private|internal)[\w$]{0,60}`;
/** Functions named for a check. Parsers (`safeParse`) say what shape a value has, not where it points. */
const CHECK_WORD = "(?:valid|allow|safe|assert|check|verif|permit|block|private|trusted|whitelist|denylist|sanit)";
const CHECK_NAME = String.raw`(?![\w$.]{0,60}(?:safeParse|rate|limit|quota|session|csrf|cache|captcha|token|signature|log(?:ger)?\b))[\w$.]{0,60}${CHECK_WORD}[\w$]{0,60}`;
/** What such a function is asked about, when the address is not its first argument. */
const ADDRESS_CHECK = String.raw`(?=[\w$.]{0,120}(?:ur[li]|host|domain|origin|address|redirect|link|target))${CHECK_NAME}`;
/** A test that a value is there, or is text: `assert(url, "required")`, `assertString(url)`. */
const ONLY_PRESENT = /^(?:assert|assert\.ok|invariant)$|(?:String|Defined|Exists?|Present|NonEmpty|NotEmpty|NonNull|NotNull|Truthy|Type)$/;
/** `isAllowed(url);` on a line of its own does nothing; `assertAllowed(url);` can stop the request. */
const BARE_CALL = /^(?:(?:await|void) +)?([\w$.]+)\((?!.*=>).*\);?$/s;
const STOPS = /^(?:assert|ensure|validate|verify|check|require|enforce|guard|block|reject|refuse|deny|must|throw)/i;
/** A pattern for the whole text, made of plain characters: `/^[a-z0-9-]+$/`. */
const WHOLE = String.raw`/\^(?![^/\n]{0,80}\[\^)(?:\((?:[^/\n\\.]|\\[wd.-]){1,80}\)|(?:[^/\n\\.|]|\\[wd.-]){1,80})\$/[a-z]{0,4}`;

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
    const ways = new Ways();
    if (!any(s.values, ([from, to]) => reader.hostFromVisitor(src.slice(from, to), code.slice(from, to), from, ways, 0))) continue;
    const checked = reader.checkOf(ways, s);
    out.push({ pattern: s.pattern, call: s.call, line: lineOf(s.at), tainted: true, confidence: checked === "none" ? "likely" : "potential", checked });
  }
  if (work.left < 0) onIncomplete?.("following the addresses it fetches took more than the file's work budget, so some were not checked");
  return out;
}

/** Every call that fetches or redirects, with the ranges that hold its address. */
function findSinks(src, code, work) {
  const out = [];
  const pair = bracketPairs(code);
  const clients = clientNames(src, code);
  const argsOf = (open) => topLevel(code, open + 1, pair(open), work);
  for (const m of code.matchAll(/(?<![\w.$])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[\w$]+){0,12}(?=\s*(?:<[^()]{1,200}>\s*)?\()|(?<=\))\s*\.\s*(?:redirect|setHeader|header)(?=\s*\()/g)) {
    const chained = !/^[A-Za-z_$]/.test(m[0]); // `res.status(302).redirect(`
    const call = m[0].replace(/[\s?]/g, "").replace(/^\./, "");
    const dot = call.indexOf(".");
    const own = clients.get(dot === -1 ? call : call.slice(0, dot));
    const fetches = !chained && (FETCHERS.test(call) || (own && (dot === -1 || VERB.test(call.slice(dot + 1)))));
    const redirects = (chained && call === "redirect") || (!fetches && (REDIRECTS.test(call) || LOCATION_CALL.test(call)));
    const sets = !fetches && !redirects && (chained || HEADER_SETTERS.test(call));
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
    else if (fetches && call === "needle" && args.length > 1 && VERB.test(src.slice(...args[0]).trim().slice(1, -1))) values = [args[1]];
    else if (fetches) values = objectUrls(src, code, args[0], pair, work) || namedObject(src, code, args[0], m.index, pair, work) || values;
    // A declaration (`async function fetch(url) {`) is no call.
    if (declares(code, m.index)) continue;
    out.push({ pattern: fetches ? "ssrf" : "open-redirect", call: sets ? `${call} Location` : call, at: m.index, values, args });
  }
  // `new Response(null, { headers: { Location: next } })`, and only inside headers: a table has a location too.
  for (const m of src.matchAll(/(?<![\w$.])(?:[Ll]ocation|["'][Ll]ocation["'])\s*:(?!:)/g)) {
    if (code[m.index] !== src[m.index] || !/(?:\bheaders\s*[:=]\s*|\bHeaders\s*\(\s*|\bwriteHead\s*\([^(){}]{0,80})\{[^{}]*$/.test(code.slice(Math.max(0, m.index - 300), m.index))) continue;
    const from = m.index + m[0].length;
    const end = topLevel(code, from, code.length, work, true)[0];
    if (end && inFetch(code, m.index, clients, work)) continue; // a header it sends, not one it answers with
    if (end) out.push({ pattern: "open-redirect", call: "the Location header", at: m.index, values: [end] });
  }
  return out;
}

/** Is `at` inside the arguments of a call that fetches? */
function inFetch(code, at, clients, work) {
  let depth = 0;
  for (let i = at - 1; i >= Math.max(0, at - 2000); i--) {
    work.left--;
    const c = code[i];
    if (c === ")" || c === "]" || c === "}") depth++;
    else if (c === "(" || c === "[" || c === "{") {
      if (depth) { depth--; continue; }
      const callee = c === "(" && /[\w$][\w$.]{0,80}$/.exec(code.slice(Math.max(0, i - 81), i))?.[0];
      if (callee && (FETCHERS.test(callee) || clients.has(callee.split(".")[0]))) return true;
    } else if (c === ";" && !depth) return false;
  }
  return false;
}

/** Names that fetch: `const api = axios.create(…)`, `import { request } from "undici"`. */
function clientNames(src, code) {
  const out = new Map();
  for (const m of code.matchAll(/\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:axios\s*\.\s*create|got\s*\.\s*extend|ky\s*\.\s*(?:create|extend))\s*\(/g)) out.set(m[1], true);
  for (const m of src.matchAll(/\{([^{}]{1,300})\}\s*(?:from\s*|=\s*require\s*\(\s*)["']undici["']/g)) {
    for (const part of m[1].split(",")) {
      const [name, local = name] = part.split(/:|\bas\b/).map((x) => x.trim());
      if (/^(?:request|fetch|stream)$/.test(name) && /^[\w$]+$/.test(local)) out.set(local, true);
    }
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

/** `const config = { url: x }; axios(config)`: the same for an object the line's own function names just before. */
function namedObject(src, code, [from, to], at, pair, work) {
  const name = code.slice(from, Math.min(to, from + 80)).trim();
  if (!/^[A-Za-z_$][\w$]*$/.test(name)) return null;
  const start = Math.max(0, at - 3000);
  work.left -= (at - start) >> 4; // one pattern over plain text
  if (work.left < 0) return null;
  const made = [...code.slice(start, at).matchAll(/\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=;\n]{1,200})?=\s*(?=\{)/g)].filter((m) => m[1] === name).at(-1);
  if (!made) return null;
  const open = start + made.index + made[0].length;
  return pair(open) === -1 || pair(open) > at ? null : objectUrls(src, code, [open, pair(open) + 1], pair, work);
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
  let last = ""; // the last character that is no space
  for (let i = from; i < code.length; i++) {
    const c = code[i];
    work.left--;
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (depth === 0) return i; depth--; }
    else if (depth === 0) {
      if (c === ";" || c === ",") return i;
      if (c === "\n" && last) {
        let k = i + 1;
        while (k < code.length && /\s/.test(code[k])) { k++; work.left--; }
        if (!/[.?:+|&=]/.test(code[k] || ";") && !/[+?:|&=(,.]/.test(last)) return i;
        i = k - 1;
        continue;
      }
    }
    if (!/\s/.test(c)) last = c;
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
  const returned = new Map();
  let checks = null;
  const patterns = new Map();

  /** True when the visitor chooses the host of this expression. */
  function hostFromVisitor(p, c, at, names, depth) {
    if (!spend(p.length + 1)) return false;
    if (depth > MAX_DEPTH) { names.add([]); return true; } // a chain nobody writes by hand: reported, never dropped
    return any(alternatives(c), ([a, b]) => {
      const mine = new Ways();
      if (!concatFromVisitor(p.slice(a, b), c.slice(a, b), at + a, mine, depth + 1)) return false;
      names.take(mine);
      return true;
    });
  }

  /** `"https://" + host + "/x"` and templates: pieces in order, until the host is settled. */
  function concatFromVisitor(p, c, at, names, depth) {
    // Read up to MAX_PREFIX: past it the host counts as open, so padding can't settle one.
    let text = "";
    let found = false;
    const unknown = () => { if (!text.endsWith("\u0001")) text += "\u0001"; };
    // `const BASE = "https://api.x.com/v1/"`: its text counts, so `BASE + id` has a fixed host.
    const known = (expr) => { const v = constantText(expr.trim(), at); if (v === null) unknown(); else text += v; };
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
            if (hostFromVisitor(lexed.plain, lexed.code, at + lead, names, depth)) { found = true; unknown(); } else known(piece.expr);
          }
          if (settled()) return found;
        }
      } else {
        const mine = new Ways();
        if (atomFromVisitor(p.slice(a, b), c.slice(a, b), at + a, mine, depth)) { found = true; names.take(mine); unknown(); } else known(raw);
      }
      if (settled()) return found;
    }
    return found;
  }

  /** The text of a name bound once to a quoted string; for a template or a joined text, what its end settles. Else null. */
  function constantText(name, at) {
    if (!/^[A-Za-z_$][\w$]*$/.test(name)) return null;
    const all = bindings().get(name);
    if (!all || all.length !== 1 || all[0].param || all[0].field || innermost(all, at) !== all[0]) return null;
    const v = src.slice(all[0].from, Math.min(all[0].to, all[0].from + MAX_PREFIX)).trim();
    if (/^(["'`])[^"'`$\\]*\1$/.test(v)) return v.slice(1, -1);
    return /\/["'`]$/.test(v) && all[0].to - all[0].from < MAX_PREFIX ? "\u0001/" : null;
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
        names.add([p.trim().replace(/^(?:await|new)\s+/, "")]);
      } else if (tail[0]?.args) {
        const [a0, a1] = tail[0].args;
        if (head === "URL") from = read(a0) || (Boolean(a0) && !/^\s*["'`]https?:\/\//i.test(p.slice(...a0)) && read(a1));
        else if (SAME_FN.has(head)) from = read(a0);
        // `safeRedirect(req.query.to)`, written in this file: what it returns.
        else from = returnsVisitor(head, names, depth);
        i = 1;
      } else from = nameFromVisitor(head, at, names, depth);
    }
    // `schema.parse(body)`, wherever in the chain it stands.
    for (let k = tail.length - 1; k > 0 && !from; k--) {
      if (tail[k].args && (PARSE.has(tail[k - 1].name) || (head === "Object" && /^(?:fromEntries|assign)$/.test(tail[k - 1].name))) && any(tail[k].args, read)) { from = true; i = k + 1; }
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

  function returnsVisitor(name, names, depth) {
    const ranges = bindings().returns.get(name);
    if (!ranges) return false;
    let known = returned.get(name);
    if (!known) {
      known = { from: false, names: new Ways() };
      returned.set(name, known); // a function that returns itself adds nothing
      known.from = any(ranges, ([x, y]) => hostFromVisitor(src.slice(x, y), code.slice(x, y), x, known.names, depth));
    }
    if (known.from) names.take(known.names);
    return known.from;
  }

  function nameFromVisitor(name, at, names, depth) {
    // The query of the request, whichever way the file got it: destructured, or a page's own prop.
    const all = bindings().get(name);
    if (!all) { if (name === "searchParams") names.add([]); return name === "searchParams"; }
    const declared = all.filter((b) => b.declares);
    if (!spend(all.length)) return false;
    const decl = innermost(declared, at);
    if (name === "searchParams" && !(decl && /^\s*new\s+URLSearchParams\s*\(\s*[{[]/.test(src.slice(decl.from, decl.from + 200)))) { names.add([]); return true; }
    let found = false;
    const mine = new Ways();
    for (const b of all) {
      if (b !== decl) {
        if (b.declares) continue;
        if (!spend(declared.length + 1)) break;
        if (innermost(declared, b.at) !== decl) continue;
      }
      if (bindingFromVisitor(b, mine, depth)) found = true;
    }
    if (found) names.take(mine, decl || null);
    return found;
  }

  function bindingFromVisitor(b, names, depth) {
    const known = memo.get(b);
    if (known) { if (known.from) names.take(known.names); return known.from; }
    const mine = new Ways();
    memo.set(b, { from: false, names: mine }); // a name that reads itself adds nothing
    let from = false;
    if (b.param) {
      const given = b.nest || b.handler || actionParams.has(b.name);
      if (given) mine.add([]);
      from = given || any(b.fn ? b.fn.calls() : [], (args) => {
        const r = args[b.index];
        if (!r) return false;
        const field = b.field && fieldOf(src, code, r, b.field, work);
        const [x, y] = field || r;
        return hostFromVisitor(src.slice(x, y), code.slice(x, y), x, mine, depth + 1);
      });
    } else if (REQUEST_PARTS.has(b.field) && /^\s*(?:(?:ctx|c)\s*\.\s*)?(?:req|request|ctx)\s*$/.test(code.slice(b.from, Math.min(b.to, b.from + 60)))) { from = true; mine.add([]); }
    else if (b.appends && settledStart(b)) from = false;
    else from = hostFromVisitor(src.slice(b.from, b.to), code.slice(b.from, b.to), b.from, mine, depth + 1) && !(b.field && HARMLESS.has(b.field));
    memo.set(b, { from, names: mine });
    if (from) names.take(mine);
    return from;
  }

  /** `let url = "https://api.x.com/?a=1"; url += …`: what is added can't change the host. */
  function settledStart(b) {
    const decl = innermost((bindings().get(b.name) || []).filter((x) => x.declares), b.at);
    if (!decl || decl.param || decl.field) return false;
    if ((bindings().get(b.name) || []).some((x) => x !== decl && !x.appends)) return false;
    const v = src.slice(decl.from, Math.min(decl.to, decl.from + MAX_PREFIX)).trim();
    return /^["'`]/.test(v) && HOST_FIXED.test(v.slice(1).split("${")[0]);
  }

  /**
   * How the address is checked before the sink at `sinkAt`: "none", "some" or "strong".
   * Read from the lines that name the value, or a value read from it to check it.
   */
  function checkOf(ways, sink) {
    return ownPath(sink) ? "strong" : ways.worst((way) => checkOfWay(way, sink));
  }
  function checkOfWay(names, sink) {
    const watched = new Set();
    const texts = [];
    for (const n of names) if (typeof n === "string") texts.push(n); else watched.add(n);
    // `const host = new URL(url).hostname`: a host read from it, to check that.
    const hosts = new Set();
    for (const b of watched) {
      const re = new RegExp(NAMED(b.name));
      for (const d of bindings().readsHost) {
        if (!spend(1) || watched.has(d) || d.at < b.block[0] || d.at > b.block[1] || !spend(d.to - d.from + 1)) continue;
        if (re.test(code.slice(d.from, d.to))) hosts.add(d);
      }
    }
    const [from, to] = sink.values[0];
    const says = [];
    // The patterns for a name are the same at every call: made once, and counted, since making them is the slow part.
    const look = (v, isHost) => {
      const key = `${sink.pattern}${isHost}${v}`;
      if (!patterns.has(key)) { spend(400); patterns.set(key, looksChecked(v, isHost, sink.pattern === "ssrf")); } else spend(20);
      return patterns.get(key);
    };
    // Each with the first word of its text: a line without that word can't match.
    for (const x of texts) says.push([look(escapeRegExp(x), false), null, wordsOf(x)[0]]);
    // `validate(body)` checks the body, not the address in it; `isAllowed(body.url)` does.
    for (const b of watched) says.push([look(NAMED(b.name) + (CONTAINER.has(b.name) ? String.raw`\s*\??\.\s*[\w$]+` : ""), false), b, wordsOf(b.name)[0]]);
    for (const b of hosts) says.push([look(NAMED(b.name), true), b, wordsOf(b.name)[0]], [look(NAMED(b.name), false), b, wordsOf(b.name)[0]]);
    for (const [a, z, words] of checkLines()) {
      if (!spend(says.length)) return "none";
      for (const [say, b, word] of says) {
        if (word && !words.has(word)) continue;
        if (b && (a > b.block[1] || z < b.block[0])) continue;
        // Before the call, or in its address. In a function called on the way, anywhere.
        const far = b && (b.block[0] > to || b.block[1] < sink.at);
        const end = far ? z : Math.min(z, a <= sink.at && z >= sink.at && z < from ? sink.at : to);
        if (end <= a) continue;
        if (!spend(end - a + 1)) return "none";
        if (a <= sink.at && z >= sink.at ? stopsAt(say, a, sink.at) || stopsAt(say, Math.max(a, from), end) : stopsAt(say, a, end)) return "some";
      }
    }
    return "none";
  }

  /** Does the text from `a` to `z` check the value, in a way that can change what happens? */
  function stopsAt({ code: inCode, text: inText, list: inList }, a, z) {
    if (z <= a) return false;
    const c = code.slice(a, z);
    const s = src.slice(a, z);
    if (!inCode.test(c) && !inText.test(s) && ![...c.matchAll(inList)].some((m) => knownList(m[1] || m[2]))) return false;
    // On a line of its own, and not the middle of a longer condition.
    const before = code.slice(Math.max(0, a - 200), a).trimEnd().slice(-1);
    const after = code.slice(z, z + 200).trimStart().slice(0, 1);
    const bare = /[=(&|?:,!]/.test(before) || /[?&|).,:]/.test(after) ? null : BARE_CALL.exec(c.trim())?.[1];
    if (bare && ONLY_PRESENT.test(bare) && !/safe|allow|public|private|internal|trust|permit|validate/i.test(bare) && !/[=!]==?|\bin\b|&&|\|\||[\w)]\s*\(/.test(c.slice(c.indexOf("(") + 1))) return false;
    if (bare && !NOT_CALLEE.has(bare) && !STOPS.test(bare.slice(bare.lastIndexOf(".") + 1))) return false;
    // `const ok = isAllowed(url)`, and nobody reads `ok`.
    const kept = /^\s*(?:const|let|var)\s+([\w$]+)\s*=/.exec(c)?.[1];
    return !kept || !spend(code.length >> 6) || new RegExp(NAMED(kept)).test(src.slice(z, z + 20_000).replace(/^[ \t]*(?:console|log|logger)\b[^\n]*$/gm, ""));
  }

  /** `REGIONS.includes(region)`, `SLUG.test(name)`: a constant that is a list of texts, or a pattern for the whole text. */
  function knownList(name) {
    const all = bindings().get(name);
    // `import { REGIONS } from "./config"`: a constant of another file, which may be a list.
    if (!all) return /^(?!\w*(?:CACHE|SEEN|VISITED|HISTORY|DONE|QUEUE|JOBS|TASKS|RESULTS|REQUESTS|PENDING|LOADED|FETCHED|PROCESSED))[A-Z][A-Z\d_]{2,60}$/.test(name);
    if (all.length !== 1 || all[0].param || all[0].field) return false;
    const v = src.slice(all[0].from, Math.min(all[0].to, all[0].from + 20_000));
    return spend(v.length >> 4) && (fixedList(v) || new RegExp(`^\\s*${WHOLE}\\s*$`).test(v));
  }

  const checkLines = () => (checks ||= [...lines(code)].filter((l) => /[!=]==?|\bin\b|\b(?:has|includes|test|some|every|endsWith|startsWith|match|exec)\s*\(|valid|allow|safe|assert|check|verif|permit|block|private|trusted|whitelist|denylist|sanit/i.test(src.slice(l[0], l[1]))).map(([a, z]) => [a, z, new Set(wordsOf(src.slice(a, z)))]));

  /** The site's own origin: read off the request's address, never off a value the visitor sends. */
  function ownOrigin(path, at) {
    const root = path.split(".")[0];
    if (/^(?:req|request)$/.test(root)) return true;
    const list = bindings().get(root);
    if (list?.length !== 1 || list[0].param || innermost(list, at) !== list[0] || (root === "origin") !== (list[0].field === "origin")) return false;
    return /^\s*(?:new\s+URL\s*\(\s*(?:req|request)\.url\s*\)|(?:req|request)\.nextUrl)\s*$/.test(code.slice(list[0].from, Math.min(list[0].to, list[0].from + 200)));
  }

  /**
   * The one check that can be read whole: `${origin}${next}`, where next is a constant that starts
   * with "/". After a host, any path stays there. A path on its own is never one: "/\\evil.com" and
   * "/<tab>/evil.com" start with one "/" and leave the site.
   */
  function ownPath(sink) {
    if (sink.pattern !== "open-redirect" || sink.values.length !== 1) return false;
    const [from, to] = sink.values[0];
    const single = (name) => { const l = bindings().get(name); return l?.length === 1 && !l[0].param && !l[0].field ? l[0] : null; };
    const two = /^`\$\{([\w$.]+)\}\$\{([\w$]+)\}`$/.exec(src.slice(from, to).trim());
    if (!two || !/^(?:origin|(?:(?:req|request)\.)?(?:nextUrl|url)\.origin)$/.test(two[1]) || !ownOrigin(two[1], from)) return false;
    const next = single(two[2]);
    if (!next || innermost([next], sink.at) !== next || !/\bconst\s*$/.test(code.slice(Math.max(0, next.nameAt - 12), next.nameAt))) return false;
    const m = /^([\w$]+)\.startsWith\((["'`])\/\2\)(?:\s*&&\s*![\w$]+\.(?:startsWith|includes)\((?:"[^"]{1,9}"|'[^']{1,9}')\)){0,6}\s*\?\s*([\w$]+)\s*:\s*(["'`])\/[^"'`$]*\4$/.exec(src.slice(next.from, next.to).trim());
    return Boolean(m) && m[1] === m[3] && single(m[1]) !== null;
  }

  return { hostFromVisitor, checkOf };
}

/** A name as a whole word in masked code, not a property of something else. */
const NAMED = (name) => String.raw`(?<![\w$.])${escapeRegExp(name)}(?![\w$])`;
const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * What checks the value `v` (a regex source). `code`: a host compare, a lookup in a list, a function
 * named for it, read with texts blanked, so words in a log line are no check. `text`: what needs the
 * texts. `list`: a lookup in a name that says nothing, for the caller to read.
 */
function looksChecked(v, isHost, fetched) {
  const host = isHost ? v : String.raw`${v}[^;\n]{0,40}\.\s*(?:hostname|host|origin)\b`;
  const arg = String.raw`[^;\n]{0,80}?${v}`;
  return {
    code: new RegExp([
      String.raw`${host}\s*\)?\s*[!=]==?`,
      String.raw`[!=]==?\s*(?:new\s+URL\s*\(\s*)?${host}`,
      String.raw`${host}\s*\.\s*(?:endsWith|startsWith|match|includes)\s*\(`,
      String.raw`(?<![\w$.])${LIST_NAME}\s*\.\s*(?:has|includes|some|every|test|indexOf)\s*\(${arg}`,
      String.raw`(?<![\w$.])${CHECK_NAME}\s*\([^,;\n]{0,80}?${v}`,
      String.raw`(?<![\w$.])${ADDRESS_CHECK}\s*\(${arg}`,
      // `urls.every(isAllowed)`
      String.raw`${v}\s*\??\.\s*(?:every|some)\s*\(\s*${CHECK_NAME}\s*\)`,
    ].join("|"), "i"),
    text: new RegExp([
      // `if (url.startsWith("/")) url = base + url` completes an address; turned around, or for a redirect, it is a check.
      String.raw`${v}\s*\??\.\s*startsWith\s*\(\s*(?!["'\x60](?:https?:?/{0,2}${fetched ? "|/{1,2}|www\\." : ""})["'\x60])`,
      ...(fetched ? [String.raw`!\s*${v}\s*\??\.\s*startsWith\s*\(\s*["'\x60]/["'\x60]`, String.raw`${v}\s*\??\.\s*startsWith\s*\(\s*["'\x60]/["'\x60]\s*\)\s*\?\s*${v}\s*:`] : []),
      String.raw`${fetched ? "!\\s*" : ""}/\^\\/[^\n]{0,60}/[a-z]{0,4}\s*\.\s*test\s*\(${arg}`,
      String.raw`${WHOLE}\s*\.\s*test\s*\(\s*${v}\s*\)`,
      String.raw`\[\s*["'][^"'\n]+["'][^\][\n]{0,400}\]\s*\.\s*includes\s*\(${arg}`,
    ].join("|"), "i"),
    list: new RegExp(String.raw`(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s*\.\s*(?:has|includes|test)\s*\(\s*(?:new\s+URL\s*\(\s*)?${v}|${v}\s+in\s+([A-Za-z_$][\w$]{0,60})`, "g"),
  };
}

/** The words of a text, in lower case, since the patterns for a check don't look at case. */
const wordsOf = (text) => text.toLowerCase().match(/(?:(?!\s)[\w$\u0080-\uffff])+/g) || [];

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
  // The innermost braces around a position: the last block that starts before it, or one around that.
  const parents = [];
  const open = [];
  for (let k = 0; k < blocks.length; k++) {
    while (open.length && blocks[open.at(-1)][1] < blocks[k][0]) open.pop();
    parents.push(open.length ? open.at(-1) : -1);
    open.push(k);
  }
  table.pair = pair;
  table.blockOf = (at) => {
    let lo = 0, hi = blocks.length - 1, k = -1;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (blocks[mid][0] < at) { k = mid; lo = mid + 1; } else hi = mid - 1; }
    for (; k !== -1; k = parents[k]) { work.left--; if (blocks[k][1] >= at) return blocks[k]; }
    return [0, code.length];
  };
  table.returns = new Map();
  table.readsHost = [];
  /** The same for positions in increasing order. */
  const sweep = () => {
    const stack = [[0, code.length]];
    let k = 0;
    return (at) => {
      while (k < blocks.length && blocks[k][0] < at) { while (stack.length > 1 && stack.at(-1)[1] < blocks[k][0]) stack.pop(); stack.push(blocks[k++]); }
      while (stack.length > 1 && stack.at(-1)[1] < at) stack.pop();
      return stack.at(-1);
    };
  };
  const add = (b) => {
    const l = table.get(b.name);
    if (l) l.push(b); else table.set(b.name, [b]);
    if (b.param || b.to - b.from > 2000) return;
    const value = code.slice(b.from, b.to);
    if (/\bnew\s+URL\s*\(|\.\s*(?:hostname|host|origin)\b/.test(value) && !/\bfetch\b/.test(value)) table.readsHost.push(b);
  };
  const blockAt = sweep();
  /** `{ a, b: c = d, ...rest }` as [field, name] pairs, one level deep and inside. */
  const fields = (from, to, visit) => {
    for (const [a, b] of topLevel(code, from, to, work)) {
      // Past the spaces a blanked comment leaves, however long it was.
      let lead = a;
      while (lead < b && /\s/.test(code[lead])) lead++;
      work.left -= lead - a;
      const m = /^(?:\.\.\.\s*)?["']?([\w$]+)["']?\s*(?::\s*([\w$]+|\{))?/.exec(src.slice(lead, Math.min(b, lead + 400)));
      if (!m) continue;
      if (m[2] === "{") { const o = code.indexOf("{", a); if (pair(o) !== -1) fields(o + 1, pair(o), visit); } else visit(m[1], m[2] || m[1]);
    }
  };
  for (const m of code.matchAll(/\b(const|let|var)\s+(?=[\w$])([\w$]+)|\b(?:const|let|var)\s*(\{)|(?<![\w$.])([A-Za-z_$][\w$]*)\s*(\|\||\?\?|\+)?=(?![=>])/g)) {
    const block = blockAt(m.index);
    if (m[3]) {
      const open = m.index + m[0].length - 1;
      const close = pair(open);
      const eq = close === -1 ? null : /^\s*(?::\s*\{[^{}]{0,300}\}\s*|:[^=;]{1,300})?=(?![=>])|^\s+of\s+/.exec(code.slice(close + 1, close + 340));
      if (!eq) continue;
      const from = close + 1 + eq[0].length;
      const to = expressionEnd(code, from, work);
      fields(open + 1, close, (field, name) => add({ name, field, at: m.index, from, to, block, declares: true }));
      continue;
    }
    if (m[1]) {
      const after = m.index + m[0].length;
      const nameAt = after - m[2].length;
      const eq = /^[\s!]*(?::[^=;\n]{1,300})?=(?![=>])/.exec(code.slice(after, after + 320));
      if (eq) { const from = after + eq[0].length; add({ name: m[2], at: m.index, nameAt, from, to: expressionEnd(code, from, work), block, declares: true }); }
      else {
        // `for (const url of urls)`
        const of = /^\s+of\s+/.exec(code.slice(after, after + 40));
        const from = after + (of ? of[0].length : 0);
        add({ name: m[2], at: m.index, nameAt, from, to: of ? expressionEnd(code, from, work) : from, block, declares: true });
      }
      continue;
    }
    if (/\b(?:const|let|var)\s+$/.test(code.slice(Math.max(0, m.index - 12), m.index))) continue; // read above
    const from = m.index + m[0].length;
    // `url += "&q=" + q`, and the same written out: `url = url + …`, url = `${url}…`.
    const own = /^\s*(?:([\w$]+)\s*\+|`\$\{\s*([\w$]+)\s*\})/.exec(src.slice(from, from + 200));
    add({ name: m[4], at: m.index, from, to: expressionEnd(code, from, work), block, declares: false, appends: m[5] === "+" || (own?.[1] || own?.[2]) === m[4] });
  }

  // `({ url } = await req.json());`
  for (const m of code.matchAll(/\(\s*\{(?=[^{}]{1,600}\}\s*=(?![=>]))/g)) {
    const open = m.index + m[0].length - 1;
    const from = code.indexOf("=", pair(open)) + 1;
    if (pair(open) === -1 || !from) continue;
    const to = expressionEnd(code, from, work);
    fields(open + 1, pair(open), (field, name) => add({ name, field, at: m.index, from, to, block: table.blockOf(m.index), declares: false }));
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
  /** `urls.map((url) => …)`: the range of the list each item comes from. */
  const listBefore = (at) => {
    const text = code.slice(Math.max(0, at - 200), at).trimEnd().replace(/\basync$/, "").trimEnd();
    const m = /(?<![\w$.])([A-Za-z_$][\w$.?]{0,100}?)\??\.(?:map|forEach|flatMap|some|every|filter)\($/.exec(text);
    return m ? [Math.max(0, at - 200) + m.index, Math.max(0, at - 200) + m.index + m[1].length] : null;
  };
  const bodies = [];
  const addParams = (open, close, body, name) => {
    const fn = name ? { calls: () => callsOf(name) } : null;
    const list = topLevel(code, open + 1, close, work);
    // `({ body }, res) => …` is a route handler; `.mutation(({ input }) => …)` a tRPC one.
    const procedure = !name && /\.\s*(?:mutation|query|subscription)\s*\(\s*(?:async\s*)?$/.test(code.slice(Math.max(0, open - 60), open));
    const from = name ? null : listBefore(open);
    list.forEach(([a, b], index) => {
      const text = code.slice(a, Math.min(b, a + 600));
      const nest = /^\s*@(?:Body|Query|Param)\s*\([^()]*\)\s*/.exec(text);
      const at = a + (nest ? nest[0].length : 0);
      const brace = /^\s*\{/.exec(code.slice(at, at + 60));
      const base = { at: body[0], block: body, declares: true, param: true, fn, index, nest: Boolean(nest) };
      if (brace) { const o = at + brace[0].length - 1; if (pair(o) !== -1) fields(o + 1, pair(o), (field, n) => add(from && index === 0 ? { name: n, field, at: body[0], block: body, declares: true, from: from[0], to: from[1] } : { ...base, name: n, field, handler: index === 0 && !name && ((list.length > 1 && REQUEST_PARTS.has(field)) || (procedure && field === "input")) })); return; }
      const m = /^\s*(?:(?:public|private|readonly|protected)\s+)*(?:\.\.\.\s*)?([A-Za-z_$][\w$]*)/.exec(code.slice(at, at + 200));
      if (m && from && index === 0) add({ name: m[1], at: body[0], block: body, declares: true, from: from[0], to: from[1] });
      else if (m) add({ ...base, name: m[1] });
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
  for (const m of code.matchAll(/=>|\)\s*(?::[^={}();\n]{1,200}|:\s*[\w$.]{1,60}<[^=(){};\n]{0,60}\{[^(){}]{0,300}\}[^=(){};\n]{0,20}>\s*)?\{/g)) {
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
          if (one) { const at = k + 1 - one[1].length; 
            const n = nameBefore(at);
            const from = n ? null : listBefore(at);
            const b = { name: one[1], at: body[0], block: body, declares: true };
            add(from ? { ...b, from: from[0], to: from[1] } : { ...b, param: true, index: 0, nest: false, fn: n ? { calls: () => callsOf(n[1]) } : null });
            bodies.push([body, n?.[1]]);
          }
          continue;
        }
      }
      const open = openOf.get(close);
      if (open === undefined) continue;
      const n = nameBefore(open);
      addParams(open, close, body, n?.[1]);
      bodies.push([body, n?.[1]]);
      continue;
    }
    const open = openOf.get(m.index);
    const bodyFrom = m.index + m[0].length - 1;
    if (open === undefined || pair(bodyFrom) === -1) continue;
    const callee = /(?<![\w$])[\w$]{1,60}$/.exec(code.slice(Math.max(0, open - 80), open).trimEnd())?.[0];
    if (callee && callee !== "function" && NOT_CALLEE.has(callee)) continue;
    const n = nameBefore(open);
    addParams(open, m.index, [bodyFrom, pair(bodyFrom)], n?.[1]);
    bodies.push([[bodyFrom, pair(bodyFrom)], n?.[1]]);
  }

  // What each named function returns: the body of `(x) => value`, or each `return` whose innermost function it is.
  bodies.sort((a, b) => a[0][0] - b[0][0]);
  const give = (name, range) => { const l = table.returns.get(name); if (l) l.push(range); else table.returns.set(name, [range]); };
  for (const [body, name] of bodies) if (name && code[body[0]] !== "{") give(name, body);
  const inside = [];
  let k = 0;
  for (const m of code.matchAll(/(?<![\w$.])return(?=[\s(`"'])[^\S\n]*/g)) {
    while (k < bodies.length && bodies[k][0][0] < m.index) { while (inside.length && inside.at(-1)[0][1] < bodies[k][0][0]) inside.pop(); inside.push(bodies[k++]); }
    while (inside.length && inside.at(-1)[0][1] < m.index) inside.pop();
    const name = inside.at(-1)?.[1];
    const from = m.index + m[0].length;
    if (name) give(name, [from, expressionEnd(code, from, work)]);
  }
  return table;
}
