/**
 * Who chooses the host, or the file: `ssrf`, `open-redirect` and `path-traversal`
 * in Python (Flask, FastAPI, Django). The Python twin of url-sinks.js.
 *
 * The other Python sinks follow names across the whole file (py-sinks.js). For an
 * address that is too loose: `url` is in every file. Here each value is read where
 * it stands, in its own function: through its assignments, the parameters of a
 * route, and the arguments of a call in the same file. A value it can't read is
 * not reported.
 *
 *   checked: "none"  no check seen: likely
 *   checked: "some"  a check this file can't judge: potential
 *
 * No check is good enough for a note. Even the host against a fixed list can be passed:
 * urlparse reads a.com in `http://10.0.0.1\\@a.com/`, and requests connects to 10.0.0.1.
 */
import { lexPy } from "./py-lex.js";
import { any, Ways } from "./ways.js";

const VERB = "get|post|put|patch|delete|head|options";
const FETCH = new RegExp(`^(?:(?:requests|httpx)(?:\\.api)?\\.(?:${VERB}|request|stream)|urllib\\.request\\.(?:urlopen|Request|urlretrieve)|urllib2\\.urlopen|aiohttp\\.request)$`);
const CLIENT = /^(?:requests\.(?:sessions\.)?[Ss]ession|httpx\.(?:Async)?Client|aiohttp\.(?:client\.)?ClientSession|urllib3\.PoolManager)$/;
const VERBS = new RegExp(`^(?:${VERB}|request|stream)$`);
const CLIENT_CALL = new RegExp(`^(?:${VERB}|request|stream|urlopen|ws_connect)$`);
const REDIRECT = /^(?:flask\.(?:helpers\.)?redirect|werkzeug\.utils\.redirect|django\.shortcuts\.redirect|(?:fastapi|starlette)\.responses\.RedirectResponse|django\.http\.(?:response\.)?HttpResponse(?:Permanent)?Redirect)$/;
const FILE = /^(?:open|io\.open|codecs\.open|aiofiles\.open|os\.(?:open|remove|unlink|rmdir|removedirs|listdir|scandir|makedirs|mkdir)|shutil\.(?:rmtree|copy|copy2|copyfile|copytree|move)|flask\.(?:helpers\.)?send_file|(?:fastapi|starlette)\.responses\.FileResponse)$/;
const FILE_METHOD = /^(?:read_text|read_bytes|write_text|write_bytes|unlink|iterdir|rmdir|open)$/;
/** Calls that hand their first argument on. */
const SAME_FN = /^(?:str|bytes|json\.loads|orjson\.loads|urllib\.parse\.(?:unquote|unquote_plus|urlparse|urlsplit|urlunparse)|os\.path\.(?:abspath|realpath|normpath|expanduser|expandvars)|os\.fspath|pathlib\.(?:Pure)?(?:Posix)?Path|pydantic\.HttpUrl|yarl\.URL|httpx\.URL|urllib\.request\.Request|markupsafe\.escape)$/;
const JOIN_FN = /^os\.path\.join$/;
/** Methods that hand their object on. */
const SAME = /^(?:strip|lstrip|rstrip|lower|upper|replace|removeprefix|removesuffix|decode|encode|split|rsplit|partition|format|geturl|unicode_string|resolve|absolute|expanduser|as_posix|get|getlist|pop|copy|to_dict|dict|model_dump|first)$/;
const HARMLESS = { host: /^(?:path|query|scheme|fragment|port|params|username|password)$/, path: /^(?:name|stem|suffix|size|content_type|file|stream)$/ };
const SOURCE = /^(?:self\.|flask\.)?request\.(?:args|form|values|json|data|GET|POST|query_params|path_params|view_args|get_json|get_data|body)(?!\w)/;
const UPLOAD = /^(?:self\.|flask\.)?request\.(?:files|FILES)\b/;
const REAL_TYPE = /\b(?:int|float|bool|UUID[1-5]?|Decimal|date|datetime|time|Literal|Enum)\b/;
const HOST_FIXED = /^\s*[a-z][\w+.-]*:\/\/[^/?#\\]+[/?#]|^\s*(?:mailto|tel|sms):|^\s*[\w.-]+\/|^\s*\/[^/\\\u0001]|^\s*[?#]|\u0001[/?#]/i;
const MAX_PREFIX = 2048;
const MAX_DEPTH = 400;

/** A list by its name, or one written out with a text in it. A cache is no list of what is allowed. */
const LIST = String.raw`(?:(?![\w.]{0,60}(?:cache|seen|visited|history))[\w.]{0,60}(?:allow|white|trust|safe|permit|block|deny|valid|known|host|domain|origin|private|internal)\w{0,60}|[({\[]\s*(?:(?:""|''|None)\s*,\s*){0,4}r?["'][^"'\n]+["'])`;
const IMPORTED_LIST = /^(?!\w*(?:CACHE|SEEN|VISITED|HISTORY|DONE|QUEUE|JOBS|TASKS|RESULTS|REQUESTS|PENDING|LOADED|FETCHED|PROCESSED))[A-Z][A-Z\d_]{2,60}$/;
const NOT_A_CHECK = String.raw`(?![\w.]{0,60}(?:rate|limit|quota|session|csrf|cache|captcha|token|signature|log(?:ger)?\b))`;
const CHECK_FN = String.raw`(?<![\w.])${NOT_A_CHECK}[\w.]{0,60}(?:valid|allow|safe|assert|check|verif|permit|block|private|trusted|whitelist|denylist|sanit)\w{0,60}\s*\(`;
const ADDRESS_CHECK = String.raw`(?<![\w.])(?=[\w.]{0,120}(?:ur[li]|host|domain|origin|address|redirect|link|target|path|file))${CHECK_FN.slice("(?<![\\w.])".length)}`;
/** `is_allowed(url)` on a line of its own does nothing; `assert_allowed(url)` can stop the request. */
const BARE_CALL = /^(?:await +)?([\w.]+)\(.*\)$/s;
/** The files that are in a folder. */
const LISTING = /^\s*(?:(?:set|list|sorted)\s*\(\s*)?os\s*\.\s*listdir\s*\(/;
const STOPS = /^_*(?:relative_to$|assert|ensure|validate|verify|check|require|enforce|guard|block|reject|refuse|deny|must|raise|abort)/i;
/** What a framework fills in, not the visitor. FastAPI's own docs name these types `SessionDep` and `CurrentUser`. */
const INJECTED = /\b(?:Depends|Security|Cookie|Header)\s*\(|\b(?:\w*Deps?|Depends\w*|Current[A-Z]\w*|Settings|Session|AsyncSession)\b/;

/** What makes a text harmless, or a look-up whose answer the file decides. */
const CLEANS = /^(?:int|float|bool|len|ord|hash|abs|round|type|isinstance|uuid\w*|UUID|secure_filename|basename|safe_join|splitext|split|rsplit|url_for|reverse|get|get\w*_or_\w+|first|one|one_or_none|scalar\w*|query|filter\w*|find\w*|fetch\w*|lookup\w*|execute|open|md5|sha\d\w*|blake\w*|hexdigest|quote_plus|urlencode|slugify|count|index)$/;
/** `"{0}/{name}.{}"`: for each number or name, the text before its first place. */
function slotsOf(text, fill) {
  const out = new Map();
  let before = "";
  let from = 0;
  let auto = 0;
  for (const m of text.matchAll(/\{\{|\{(\w*)(?:[^{}]|\{\w*\}){0,80}\}/g)) {
    before += text.slice(from, m.index);
    from = m.index + m[0].length;
    if (m[1] === undefined) { before += "{"; continue; }
    const name = m[1] || String(auto++);
    if (!out.has(name)) out.set(name, before);
    if (before.length < MAX_PREFIX) before += fill(name);
  }
  return out;
}

/** Line starts, indentation and loops of a file, for reading its blocks. */
function readLines(code, pairOf) {
  const starts = [0];
  for (let i = code.indexOf("\n"); i !== -1; i = code.indexOf("\n", i + 1)) starts.push(i + 1);
  const lineOf = (at) => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= at) lo = mid; else hi = mid - 1; }
    return lo;
  };
  const indent = new Int32Array(starts.length).fill(-1);
  const loops = []; // the outermost ones, in order: [start, end]
  let loop = null;
  let inside = -1; // the end of a bracket that is still open
  for (let k = 0; k < starts.length; k++) {
    const s = starts[k];
    const e = k + 1 < starts.length ? starts[k + 1] - 1 : code.length;
    let i = s;
    while (i < e && (code[i] === " " || code[i] === "\t" || code[i] === "\f")) i++;
    if (inside < s && i < e && code[i] !== "\r" && !(s > 1 && code[s - 2] === "\\")) {
      indent[k] = i - s;
      if (loop && indent[k] <= loop.indent) { loops.push([loop.start, s]); loop = null; }
      if (!loop && /^(?:async[ \t]+)?(?:for|while)\b/.test(code.slice(i, i + 40))) loop = { indent: indent[k], start: s };
    }
    for (i = Math.max(i, inside + 1); i < e; i++) if (code[i] === "(" || code[i] === "[" || code[i] === "{") {
      const p = pairOf(i);
      if (p !== -1) { inside = p; i = p; }
    } else if (code[i] === '"' || code[i] === "'") {
      // A text over more lines: its last line can start anywhere.
      const q = code.startsWith(code[i].repeat(3), i) ? code[i].repeat(3) : code[i];
      const p = code.indexOf(q, i + q.length);
      if (p !== -1) { inside = p + q.length - 1; i = inside; }
    }
  }
  if (loop) loops.push([loop.start, code.length]);
  // table[j][k]: the lowest indentation of the 2^j lines from k. Made when it is first asked for.
  let table = null;
  const HIGH = 0x7fffffff;
  const lowest = (from, to) => {
    if (from > to) return HIGH;
    if (!table) {
      table = [indent.map((x) => (x === -1 ? HIGH : x))];
      for (let w = 1; 2 * w <= starts.length; w *= 2) {
        const last = table.at(-1);
        const next = new Int32Array(starts.length - 2 * w + 1);
        for (let k = 0; k < next.length; k++) next[k] = Math.min(last[k], last[k + w]);
        table.push(next);
      }
    }
    const j = 31 - Math.clz32(to - from + 1);
    return Math.min(table[j][from], table[j][to - (1 << j) + 1]);
  };
  const loopEnd = (at) => {
    let lo = 0, hi = loops.length - 1;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (loops[mid][1] <= at) lo = mid + 1; else if (loops[mid][0] > at) hi = mid - 1; else return loops[mid][1]; }
    return -1;
  };
  /** Where the block under the line of `at` ends: the first line after it that is not indented deeper than `indent`. */
  const blockEnd = (at, indent) => {
    let lo = lineOf(at) + 1, hi = starts.length;
    const from = lo;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (lowest(from, mid) <= indent) hi = mid; else lo = mid + 1; }
    return lo < starts.length ? starts[lo] : code.length;
  };
  return { starts, lineOf, lowest, loopEnd, blockEnd };
}

/**
 * @param {object} f the file, as py-sinks.js has read it
 * @returns {{ pattern: string, call: string, line: number, tainted: boolean, confidence: string, checked: string }[]}
 */
export function pyAddressHits({ plain, code, defs: found, params, recs, calls, resolve, splitArgs, pairOf, lineOf, onIncomplete }) {
  const work = { left: 24 * code.length + (1 << 20) };
  const spend = (n) => { work.left -= n; return work.left >= 0; };
  let inText = false; // the value stands behind other text: `f"{folder}/x.{ext}"`
  /** Read a part of a longer text, or a whole value of its own. */
  const within = (on, read) => { const was = inText; inText = on; const out = read(); inText = was; return out; };
  let deep = false; // a value came through more names than this follows
  let layout = null;
  /** The file's lines: where each starts, its indentation, and its outer loops. */
  const lines = () => (layout ||= readLines(code, pairOf));
  // A text that closes at the left margin does not end the function it is in.
  const defs = found.map((d) => ({ ...d, bodyEnd: lines().blockEnd(d.close, d.indent) }));
  const own = recs.filter((r) => !r.def).sort((a, b) => a.vs - b.vs);
  const isDef = [...defs].sort((a, b) => a.bodyStart - b.bodyStart);
  /** The innermost function around a position, or null for the module. */
  const defAt = (at) => {
    let found = null;
    let lo = 0, hi = isDef.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (isDef[mid].bodyStart <= at) lo = mid + 1; else hi = mid; }
    for (let i = lo - 1; i >= 0; i--) { if (!spend(1)) break; if (isDef[i].bodyEnd > at) { found = isDef[i]; break; } }
    return found;
  };
  // name → function (or null) → its assignments there.
  const table = new Map();
  for (const r of own) {
    const d = defAt(r.vs);
    for (const t of r.targets) {
      if (!table.has(t)) table.set(t, new Map());
      const by = table.get(t);
      if (by.has(d)) by.get(d).push(r); else by.set(d, [r]);
    }
  }
  const outer = (d) => (d ? defAt(d.start - 1) : undefined);
  /** Where a name used at `at` gets its value: { def, recs, param } or null. */
  const lookup = (name, def) => {
    for (let d = def, n = 0; d !== undefined && n < MAX_DEPTH; d = outer(d), n++) {
      const here = table.get(name)?.get(d) || [];
      const param = d?.params.find((p) => p.name === name) || null;
      if (here.length || param) return { def: d, recs: here, param };
    }
    return null;
  };
  let callsOf = null;
  const callers = (name) => {
    if (!callsOf) { callsOf = new Map(); for (const c of calls) if (/^\w+$/.test(c.name)) { const l = callsOf.get(c.name); if (l) l.push(c); else callsOf.set(c.name, [c]); } }
    return callsOf.get(name) || [];
  };
  const isAug = (r) => /[-+*/%&|^@]=\s*$/.test(code.slice(Math.max(0, r.vs - 4), r.vs));

  const trim = (s, e) => {
    while (s < e && /\s/.test(code[s])) s++;
    while (e > s && /\s/.test(code[e - 1])) e--;
    return [s, e];
  };
  /** Positions of top-level operators in [s, e). */
  const topLevel = (s, e) => {
    const found = [];
    for (let i = s; i < e; i++) {
      const c = code[i];
      if (c === "(" || c === "[" || c === "{") { const p = pairOf(i); if (p === -1 || p >= e) return found; i = p; continue; }
      if (c === "+" || c === "%" || c === ",") found.push([c, i, i + 1]);
      else if (c === "/" && code[i + 1] !== "/" && code[i - 1] !== "/") found.push([c, i, i + 1]);
      else if ((c === "=" && code[i + 1] === "=") || (c === "!" && code[i + 1] === "=")) { found.push(["cmp", i, i + 2]); i++; } else if (c === "<" || c === ">") found.push(["cmp", i, i + 1]);
      else if (/[a-z]/.test(c) && !/[\w.]/.test(code[i - 1] || " ")) {
        const w = /^[a-z]+\b/.exec(code.slice(i, i + 8))?.[0];
        if (w && /^(?:or|and|if|else|not|in|is|lambda|for)$/.test(w)) found.push([w, i, i + w.length]);
        while (i + 1 < e && /\w/.test(code[i + 1])) i++;
      }
    }
    return found;
  };

  /** Does the visitor choose the host (or the file) in code[s, e)? Adds the names it went through to `via`. */
  function chosen(s, e, kind, via, depth) {
    // What a value that turns out harmless went through is dropped.
    const mine = new Ways();
    if (!chosenHere(s, e, kind, mine, depth)) return false;
    via.take(mine);
    return true;
  }
  function chosenHere(s, e, kind, via, depth) {
    [s, e] = trim(s, e);
    while (code.startsWith("await ", s)) [s, e] = trim(s + 6, e);
    if (depth > MAX_DEPTH) { deep = true; return false; }
    if (s >= e || !spend(e - s + 1)) return false;
    if (code[s] === "(" && pairOf(s) === e - 1) return chosen(s + 1, e - 1, kind, via, depth + 1);
    const ops = topLevel(s, e);
    const has = (w) => ops.find((o) => o[0] === w);
    if (has("lambda") || has("for") || has(",")) return false;
    const iff = has("if");
    if (iff) {
      const els = ops.find((o) => o[0] === "else" && o[1] > iff[1]);
      return any([[s, iff[1]], ...(els ? [[els[2], e]] : [])], ([a, b]) => chosen(a, b, kind, via, depth + 1));
    }
    if (has("or") || has("and")) {
      let from = s;
      return any([...ops.filter((x) => x[0] === "or" || x[0] === "and"), ["end", e, e]], (o) => { const a = from; from = o[2]; return chosen(a, o[1], kind, via, depth + 1); });
    }
    if (has("cmp") || has("not") || has("in") || has("is")) return false;
    const joins = ops.filter((o) => o[0] === "+" || o[0] === "/" || o[0] === "%");
    if (joins.length) return joined(s, e, joins, kind, via, depth);
    return literalPieces(s, e) ? pieces(literalPieces(s, e), kind, via, depth) : atom(s, e, kind, via, depth);
  }

  /** The parts of a quoted text: [{ text }] or, for an f-string, also [{ at, to }] of each field. Null for anything else. */
  function literalPieces(s, e) {
    const m = /^([rRbBuUfFtT]{0,2})("""|'''|"|')/.exec(plain.slice(s, s + 5));
    if (!m || e - s < m[0].length + m[2].length || !plain.startsWith(m[2], e - m[2].length)) return null;
    const from = s + m[0].length;
    const to = e - m[2].length;
    // Two texts side by side ("a" "b") are one: read only when the first one spans it all.
    if (code.slice(from, to).includes(m[2])) return null;
    if (!/[fFtT]/.test(m[1])) return [{ text: plain.slice(from, Math.min(to, from + MAX_PREFIX)) }];
    const out = [];
    let text = "";
    for (let i = from; i < to; i++) {
      const c = plain[i];
      if ((c === "{" || c === "}") && plain[i + 1] === c) { text += c; i++; continue; }
      if (c !== "{") { if (text.length < MAX_PREFIX) text += c; continue; }
      let depth = 1;
      let k = i + 1;
      while (k < to && depth) { if (plain[k] === "{" || plain[k] === "[" || plain[k] === "(") depth++; else if (plain[k] === "}" || plain[k] === "]" || plain[k] === ")") depth--; k++; }
      out.push({ text });
      text = "";
      out.push({ at: i + 1, to: k - 1 });
      i = k - 1;
    }
    out.push({ text });
    return out;
  }

  /** A field of an f-string: its code is blanked in `code`, so it is lexed on its own: a name, a member or a source. */
  function field(at, to, kind, via, depth) {
    const raw = plain.slice(at, to);
    const text = raw.replace(/(?:![rsa])?(?::[^{}()[\]"']{0,40})?$/, "").trim();
    if (!spend(4 * raw.length + 16)) return false;
    const m = /^(?:str\(\s*)?([A-Za-z_][\w.]*)\s*\)?$/.exec(text);
    if (m) return chain(m[1].split(".")[0], m[1].split(".").slice(1).map((name) => ({ name })), at, kind, via, depth);
    const sub = nested(text, at, kind, via, depth);
    return sub;
  }
  /** A longer field, `{request.args.get("host")}`: read with its own positions, names looked up from here. */
  function nested(text, at, kind, via, depth) {
    const lexed = lexPy(text);
    const flat = lexed.code.replace(/\s+/g, "").replace(/\([^()]*\)/g, "()").replace(/\[[^\][]*\]/g, "[]");
    if (SOURCE.test(flat)) { if (/type=(?:int|float|bool)\b/.test(lexed.code.replace(/\s+/g, ""))) return false; via.add([]); return true; }
    const inner = /^(?:[\w.]*\.)?(?:unquote|quote_plus|str)\(([\w.]+)\)$/.exec(lexed.code.replace(/\s+/g, ""));
    const m = /^([A-Za-z_]\w*)((?:\.\w+|\[[^\][]*\]|\(\))*)$/.exec(flat);
    if (inner && !/quote_plus/.test(flat)) return chain(inner[1].split(".")[0], inner[1].split(".").slice(1).map((name) => ({ name })), at, kind, via, depth);
    if (!m) return false;
    const tail = [...m[2].matchAll(/\.(\w+)|\[\]|\(\)/g)].map((x) => (x[1] ? { name: x[1] } : x[0] === "()" ? { call: null } : { index: true }));
    if (tail[0]?.index && /^\s*\w+\s*\[\s*(?:-1|1)\s*\]/.test(lexed.code)) tail[0].last = true;
    return chain(m[1], tail, at, kind, via, depth);
  }

  const constant = (name, at) => {
    const found = lookup(name, defAt(at));
    if (!found || found.param || found.recs.length !== 1) return null;
    const parts = literalPieces(...trim(found.recs[0].vs, found.recs[0].ve));
    if (!parts) return null;
    return parts.map((p) => p.text ?? "\u0001").join("").slice(0, MAX_PREFIX);
  };

  function pieces(parts, kind, via, depth, start = "") {
    let text = start;
    let found = false;
    for (const p of parts) {
      if (p.text !== undefined) text += p.text;
      else {
        if (within(inText || text !== "", () => field(p.at, p.to, kind, via, depth + 1))) { found = true; text += "\u0001"; } else text += constant(plain.slice(p.at, p.to).trim(), p.at) ?? "\u0001";
      }
      if (kind === "host" && text.length <= MAX_PREFIX && HOST_FIXED.test(text)) return found;
    }
    return found;
  }

  /** `BASE + path`, `folder / name`, `"https://%s/x" % host`. */
  function joined(s, e, joins, kind, via, depth) {
    let text = "";
    let from = s;
    let found = false;
    for (const o of [...joins, ["end", e, e]]) {
      const [a, b] = trim(from, o[1]);
      from = o[2];
      const parts = literalPieces(a, b);
      if (parts) {
        if (pieces(parts, kind, via, depth + 1, text)) found = true;
        text += parts.map((p) => p.text ?? "\u0001").join("");
        // `"https://%s/x" % host`: settled when a host stands before the first %.
        if (o[0] === "%") text = text.split("%")[0];
      } else {
        if (within(o[0] !== "/" && joins[0][0] !== "/" && (inText || text !== ""), () => chosen(a, b, kind, via, depth + 1)) || (code[a] === "(" && tupleChosen(a, b, kind, via, depth, text !== ""))) { found = true; text += "\u0001"; } else text += constant(plain.slice(a, b), a) ?? "\u0001";
      }
      if (kind === "host" && text.length <= MAX_PREFIX && HOST_FIXED.test(text)) return found;
    }
    return found;
  }
  /** The values of `"%s.%s" % (a, b)`: every one but the first stands behind other text. */
  const tupleChosen = (a, b, kind, via, depth, behind) => pairOf(a) === b - 1 && any(splitArgs(code.slice(a + 1, b - 1), plain.slice(a + 1, b - 1), a + 1).slice(0, kind === "host" ? 1 : 20), (x, i) => within(inText || behind || i > 0, () => chosen(x.start, x.start + x.text.length, kind, via, depth + 1)));

  /** A name, a member chain or a call. */
  function atom(s, e, kind, via, depth) {
    const lit = /^[rRbBuUfFtT]{0,2}["']/.test(plain.slice(s, s + 3));
    if (lit) {
      // `"https://{}/x".format(host)`
      const dot = code.lastIndexOf(".format(", e);
      const parts = dot > s ? literalPieces(s, dot) : null;
      if (!parts || pairOf(dot + 7) !== e - 1) return false;
      const given = splitArgs(code.slice(dot + 8, e - 1), plain.slice(dot + 8, e - 1), dot + 8).slice(0, 20);
      const nameOf = (x, i) => /^\s*(\w+)\s*=(?!=)/.exec(x.text)?.[1] ?? String(i);
      // `"{}{}".format(API, path)`: what the file itself puts in a place is text too.
      const texts = new Map(given.map((x, i) => {
        const [a, b] = trim(valueAt(x), x.start + x.text.length);
        const own = /^[rRbBuU]{0,2}["']/.test(plain.slice(a, a + 3)) ? literalPieces(a, b) : null;
        return [nameOf(x, i), own ? own.map((p) => p.text ?? "\u0001").join("") : constant(plain.slice(a, b), a)];
      }));
      const template = parts.map((p) => p.text ?? "\u0001").join("");
      if (!spend(template.length)) return false;
      const slots = slotsOf(template, (n) => (texts.get(n) ?? "\u0001").slice(0, MAX_PREFIX));
      return any(given, (x, i) => {
        const name = nameOf(x, i);
        // `*parts` and `**row` can stand anywhere, so also in front.
        const before = /^\s*\*/.test(x.text) ? "" : slots.get(name);
        if (before === undefined || (kind === "host" && HOST_FIXED.test(before))) return false;
        return within(inText || before !== "", () => chosen(valueAt(x), x.start + x.text.length, kind, via, depth + 1));
      });
    }
    // `(BASE / name).resolve()`
    const group = code[s] === "(" ? pairOf(s) : -1;
    const m = group === -1 ? /^[A-Za-z_]\w*/.exec(code.slice(s, Math.min(e, s + 200))) : null;
    if (!m && group === -1) return false;
    const tail = [];
    let i = m ? s + m[0].length : group + 1;
    while (i < e) {
      if (/\s/.test(code[i])) { i++; continue; }
      if (code[i] === ".") { const n = /^\.\s*([A-Za-z_]\w*)/.exec(code.slice(i, i + 200)); if (!n) return false; tail.push({ name: n[1] }); i += n[0].length; continue; }
      if (code[i] !== "(" && code[i] !== "[") return false;
      const close = pairOf(i);
      if (close === -1 || close >= e) return false;
      tail.push(code[i] === "(" ? { call: [i + 1, close] } : { index: true, last: /^\s*(?:-1|1)\s*$/.test(code.slice(i + 1, close)) });
      i = close + 1;
    }
    return m ? chain(m[0], tail, s, kind, via, depth) : chosen(s, group + 1, kind, via, depth + 1) && follow(tail, kind);
  }

  const valueAt = (a) => { const k = /^\s*[A-Za-z_]\w*\s*=(?!=)/.exec(code.slice(a.start, a.start + a.text.length)); return a.start + (k ? k[0].length : 0); };
  const argList = (range) => (range ? splitArgs(code.slice(...range), plain.slice(...range), range[0]) : []);

  function chain(head, tail, at, kind, via, depth) {
    const mine = new Ways();
    if (!chainHere(head, tail, at, kind, mine, depth)) return false;
    via.take(mine);
    return true;
  }
  function chainHere(head, tail, at, kind, via, depth) {
    if (!spend(tail.length + 1)) return false;
    // `def view(req: Request)`: the request under another name.
    if (head !== "request" && lookup(head, defAt(at))?.param?.annotation.match(/^\s*(?:\w+\.)?(?:Http)?Request\s*$/)) head = "request";
    const shape = head + tail.map((t) => (t.name ? `.${t.name}` : t.index ? "[]" : "()")).join("");
    const src = SOURCE.exec(shape);
    if (src) {
      if (tail.some((t) => t.call && /\btype\s*=\s*(?:int|float|bool)\b/.test(code.slice(...t.call)))) return false;
      via.add([head]);
      let n = 0;
      for (let len = head.length; len < src[0].length; n++) len += tail[n].name.length + 1;
      return follow(tail.slice(n), kind);
    }
    if (UPLOAD.test(shape)) { if (kind !== "path" || tail.at(-1)?.name !== "filename") return false; via.add([head]); return true; }
    // A call: the dotted name up to the first bracket.
    const open = tail.findIndex((t) => !t.name);
    if (open !== -1 && "call" in tail[open]) {
      const names = tail.slice(0, open).map((t) => t.name);
      const q = resolve([head, ...names].join("."));
      const args = argList(tail[open].call);
      const arg = (x) => Boolean(x) && within(false, () => chosen(valueAt(x), x.start + x.text.length, kind, via, depth + 1));
      const rest = tail.slice(open + 1);
      if (SAME_FN.test(q)) return (kind === "path" && /Path$/.test(q) ? any(args, arg) : arg(args[0])) && follow(rest, kind);
      if (JOIN_FN.test(q)) return kind === "path" && any(args, arg) && follow(rest, kind);
      // `os.path.splitext(name)[0]`; its [1] is an extension, harmless behind other text.
      if (q === "os.path.splitext") return kind === "path" && !(inText && rest[0]?.last) && arg(args[0]) && follow(rest, kind);
      // `ALIASES.get(url, url)`: what it falls back on. (`db.get(Hook, id)` looks a record up.)
      if (names.at(-1) === "get" && args.length === 2 && args[0].text.trim() === args[1].text.trim() && arg(args[1])) return follow(rest, kind);
      // `urljoin(base, x)`: an absolute x replaces the base.
      if (q === "urllib.parse.urljoin") return kind === "host" && any([args[1], args[0]], arg) && follow(rest, kind);
      if (!names.length) {
        const fn = defs.find((d) => d.name === head);
        return Boolean(fn) && spend(defs.length) && returned(fn, kind, via, depth) && follow(rest, kind);
      }
      if (names.at(-1) === "joinpath" && kind === "path") return any(args, arg) && follow(rest, kind);
    }
    return named(head, at, tail, kind, via, depth);
  }

  /** What follows a value the visitor chose: is the result still theirs? */
  function follow(tail, kind) {
    for (let i = 0; i < tail.length; i++) {
      const t = tail[i];
      if (t.index) continue;
      if (!t.name) { if (i === 0) continue; return false; } // `request.json()`
      if (HARMLESS[kind].test(t.name) && !tail[i + 1]?.call) return false;
      // `name.rsplit(".", 1)[-1]` behind other text: a file's extension, which holds no ".". Alone it can be "/etc/passwd".
      if (kind === "path" && inText && /^r?split$/.test(t.name) && tail[i + 1]?.call && tail[i + 2]?.last && (t.name === "split" ? /^\s*["']\.["']\s*$/ : /^\s*["']\.["']\s*(?:,\s*(?:maxsplit\s*=\s*)?1\s*)?$/).test(plain.slice(...tail[i + 1].call))) return false;
      if ("call" in (tail[i + 1] || {})) { if (!SAME.test(t.name)) return false; i++; }
    }
    return true;
  }

  /** `for u in urls:` and `if (u := …):` end before the ":" or the bracket. */
  const valueEnd = (r) => {
    for (let i = r.vs; i < r.ve; i++) {
      const c = code[i];
      if (c === "(" || c === "[" || c === "{") { const p = pairOf(i); if (p === -1) return r.ve; i = p; } else if (c === ")" || c === "]" || c === "}" || c === ":") return i;
    }
    return r.ve;
  };
  /** The last plain assignment before `at` that every way to `at` goes through: a line of its own, in a block that is still open. Its index in `recs`, or -1. */
  function settledBy(recs, at) {
    const here = lines().lineOf(at);
    for (let k = firstAfter(recs, at) - 1; k >= 0; k--) {
      const x = recs[k];
      if (!spend(1)) return -1;
      if (x.ve > at || isAug(x)) continue;
      const li = lines().lineOf(x.vs);
      const lead = /^([ \t]*)[A-Za-z_]\w*[ \t]*(?::[^=\n]{1,200})?=[ \t]*$/.exec(code.slice(lines().starts[li], x.vs));
      if (lead && lines().lowest(li + 1, here) >= lead[1].length) return k;
    }
    return -1;
  }
  /** The index of the first assignment whose value starts at or after `at`: they are in the file's order. */
  const firstAfter = (recs, at) => {
    let lo = 0, hi = recs.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (recs[mid].vs < at) lo = mid + 1; else hi = mid; }
    return lo;
  };

  /**
   * Read a thing once. One that is still being read adds nothing to itself; an answer that met such an
   * unfinished one further out is not kept, or a loop of names could leave a false "clean" behind. A
   * few tries each, so tangled names stay cheap.
   */
  const reading = [];
  let met = Infinity;
  function once(memo, key, make, read) {
    const old = memo.get(key);
    if (old && !old.again) { if (old.at !== undefined) met = Math.min(met, old.at); return old; }
    const known = make();
    known.at = reading.length;
    known.tries = (old?.tries || 0) + 1;
    memo.set(key, known);
    reading.push(key);
    const outer = met;
    met = Infinity;
    read(known);
    reading.pop();
    known.again = met < known.at && !known.from && known.tries < 4;
    met = Math.min(outer, met < known.at ? met : Infinity);
    known.at = undefined;
    return known;
  }

  const valueMemo = new Map();
  /** Does the visitor choose the value of this assignment? Read once for each kind. */
  const splitsExt = (r) => /(?:\bsplitext\s*\(.*\)|\.\s*rsplit\s*\(\s*["']\.["']\s*,\s*(?:maxsplit\s*=\s*)?1\s*\))$/s.test(plain.slice(r.vs, Math.min(r.ve, r.vs + 400)).trim());
  function valueChosen(r, name, kind, via, depth) {
    // `base, ext = name.rsplit(".", 1)`: the second is an extension, harmless behind other text.
    const ext = r.targets.length === 2 && r.targets[1] === name && r.targets[0] !== name;
    if (ext && inText && kind === "path" && splitsExt(r)) return false;
    const key = `${kind}:${inText}:${r.vs}`;
    const known = once(valueMemo, key, () => ({ from: false, via: new Ways() }), (k) => { k.from = chosen(...trim(r.vs, valueEnd(r)), kind, k.via, depth + 1); });
    if (known.from) via.take(known.via);
    return known.from;
  }
  const fixedMemo = new Map();
  const fixedHost = (r) => {
    if (!fixedMemo.has(r)) fixedMemo.set(r, !isAug(r) && HOST_FIXED.test((literalPieces(...trim(r.vs, r.ve)) || []).map((p) => p.text ?? "\u0001").join("")));
    return fixedMemo.get(r);
  };
  /** `url = normalize(url)`: a call this file can't read, given the same name. Known cleaners aside, what went in may come out. */
  function reworked(r, name, kind) {
    const v = code.slice(r.vs, Math.min(valueEnd(r), r.vs + 2000)).trim();
    const callee = /^(?:await\s+)?([A-Za-z_][\w.]*)\s*\(/.exec(v);
    if (!callee || !spend(v.length)) return false;
    const last = callee[1].slice(callee[1].lastIndexOf(".") + 1);
    if (CLEANS.test(last) || (/^quote$/.test(last) && !/\bsafe\s*=/.test(v))) return false;
    // `re.sub(r"[^a-z0-9_]", "", name)` leaves no slash, and no dot for a host.
    const kept = /^re\s*\.\s*sub\s*\(\s*r?["']\[\^((?:[^\]\\"']|\\[wd.-])+)\][+*]?["']\s*,\s*["'][\w-]?["']/.exec(plain.slice(r.vs, Math.min(r.ve, r.vs + 400)).trim())?.[1];
    if (kept && !/\//.test(kept) && (kind === "path" || !/[.:@]/.test(kept))) return false;
    return new RegExp(`(?<![\\w.])${name}(?!\\w|\\s*=(?!=))`).test(v);
  }

  const memo = new Map();
  function named(name, at, tail, kind, via, depth) {
    if (depth > MAX_DEPTH) { deep = true; return false; }
    const inDef = defAt(at);
    const found = lookup(name, inDef);
    if (!found) return false;
    const { param, def, recs: all } = found;
    // What the name can hold here: what was assigned before this, and after it only where a loop comes
    // round again. In another function, everything.
    const own = def === inDef;
    const settled = own ? settledBy(all, at) : -1;
    const loop = own ? lines().loopEnd(at) : -1;
    const end = !own ? all.length : firstAfter(all, Math.max(at, loop));
    // `parts = name.rsplit(".", 1)`, then `parts[1]` behind other text, with nothing else put in `parts`.
    if (settled !== -1 && end === settled + 1 && inText && kind === "path" && tail[0]?.last && all[settled].targets.length === 1 && splitsExt(all[settled])) return false;
    const key = `${kind}:${inText}:${name}:${def ? def.start : -1}:${settled}:${end}:${own && loop === -1 ? 1 : 0}`;
    const known = once(memo, key, () => ({ from: false, via: new Ways(), upload: false }), (k) => readName(k));
    if (known.upload && kind === "path" && tail[0]?.name === "filename" && follow(tail.slice(1), kind)) { via.add([name]); return true; }
    if (!known.from || !follow(tail, kind)) return false;
    via.take(known.via, name);
    return true;

    function readName(known) {
      if (param && settled === -1) {
        if (/\bUploadFile\b|\bFileStorage\b/.test(param.annotation)) known.upload = params.has(name);
        else if (isRouteParam(def, param, kind)) { known.from = true; known.via.add([]); }
        else if (!isRoute(def)) {
          const index = def.params.indexOf(param) - (/^(?:self|cls)$/.test(def.params[0]?.name) ? 1 : 0);
          for (const c of callers(def.name)) {
            if (!spend(c.close - c.open)) break;
            const args = argList([c.open + 1, c.close]);
            const a = args.find((x) => new RegExp(`^\\s*${name}\\s*=(?!=)`).test(code.slice(x.start, x.start + x.text.length))) || (args[index] && valueAt(args[index]) === args[index].start ? args[index] : null);
            if (a && chosen(valueAt(a), a.start + a.text.length, kind, known.via, depth + 1)) known.from = true;
          }
        }
      }
      let fixed = false;
      for (let k = Math.max(0, settled); k < end; k++) {
        const r = all[k];
        if (!spend(1)) break;
        if (own && loop === -1 && valueEnd(r) > at) continue; // the line this is read on
        fixed ||= kind === "host" && fixedHost(r);
        // `url += "&q=" + q` on an address with a fixed host can't change the host.
        if (isAug(r) && fixed) continue;
        if (kind === "path" && /^(?:self\.|flask\.)?request\.(?:files|FILES)\b(?!.*\.filename\b)/.test(code.slice(r.vs, Math.min(r.ve, r.vs + 200)).replace(/\s+/g, ""))) { known.upload = true; continue; }
        if (valueChosen(r, name, kind, known.via, depth)) known.from = true;
      }
      if (!known.from && !known.upload && settled !== -1 && reworked(all[settled], name, kind)) {
        const before = new Ways();
        if (named(name, all[settled].vs, [], kind, before, depth + 1)) { known.from = true; known.via.take(before, null, true); }
      }
    }
  }

  /** `Config = Annotated[AppConfig, Depends(load)]`, in this file. */
  const injectedType = (annotation) => {
    const list = table.get(/^\s*([A-Za-z_]\w*)\s*$/.exec(annotation)?.[1])?.get(null);
    return Boolean(list) && list.some((x) => spend(8) && /\bDepends\s*\(/.test(code.slice(x.vs, Math.min(x.ve, x.vs + 400))));
  };
  /** A class of the file's own that holds what the visitor sends: `class Settings(BaseModel)`, `Annotated[Params, Depends()]`. */
  const models = new Set([...code.matchAll(/(?<![\w.])class[ \t]+(\w+)[ \t]*\([^)\n]{0,200}\b(?:BaseModel|SQLModel|Schema)\b/g)].map((m) => m[1]));
  const bodyType = (annotation) => !/\b(?:Depends|Security)\s*\(\s*\w/.test(annotation) && [...annotation.matchAll(/\w+/g)].some((m) => models.has(m[0]) || (/\bDepends\s*\(\s*\)/.test(annotation) && /(?:Params|Query|Filters?|Form)$/.test(m[0])));
  const isRoute = (d) => Boolean(d) && d.params.some((p) => params.has(p.name)) && d.decorators.some((t) => /^\s*@[\w.]+\s*\.\s*(?:route|get|post|put|patch|delete|api_route|head|options|websocket)\s*\(/.test(t));
  /** A route's parameter that holds text a visitor sends. */
  function isRouteParam(def, p, kind) {
    if (!isRoute(def) || !params.has(p.name) || REAL_TYPE.test(p.annotation) || ((INJECTED.test(p.annotation) || injectedType(p.annotation)) && !bodyType(p.annotation)) || INJECTED.test(p.dflt)) return false;
    // In the route's path: without `:path` it is one piece, which holds no "/".
    for (const t of def.decorators) {
      const at = def.start;
      const text = plain.slice(Math.max(0, at - 4000), at);
      if (!spend(text.length + t.length)) return false;
      const inPath = new RegExp(`[{<](?:(\\w+):)?${p.name}(?::(\\w+))?[}>]`).exec(text.slice(text.lastIndexOf("@", text.length)));
      if (inPath) return kind === "host" ? !/^(?:int|float|uuid)$/.test(inPath[1] || inPath[2] || "") : inPath[1] === "path" || inPath[2] === "path";
    }
    return true;
  }

  const returnedMemo = new Map();
  function returned(fn, kind, via, depth) {
    const key = `${kind}:${fn.start}`;
    let known = returnedMemo.get(key);
    if (!known) {
      known = { from: false, via: new Ways() };
      returnedMemo.set(key, known);
      if (spend(fn.bodyEnd - fn.bodyStart)) {
        for (const m of code.slice(fn.bodyStart, fn.bodyEnd).matchAll(/(?<![\w.])return[ \t(]/g)) {
          const s = fn.bodyStart + m.index + 6;
          if (defAt(s) !== fn) continue;
          const end = logicalEnd(s, fn.bodyEnd);
          if (chosen(s, end, kind, known.via, depth + 1)) known.from = true;
        }
      }
    }
    if (known.from) via.take(known.via);
    return known.from;
  }
  function logicalEnd(s, max) {
    for (let i = s; i < max; i++) {
      if (code[i] === "(" || code[i] === "[" || code[i] === "{") { const p = pairOf(i); if (p === -1) return max; i = p; } else if (code[i] === "\n" && code[i - 1] !== "\\") return i;
    }
    return max;
  }

  /** The lines of the function before the call, and what they say about the value. */
  function checkOf(sink, way, kind) {
    const def = defAt(sink.at);
    const from = def ? def.bodyStart : 0;
    const to = Math.max(sink.at, sink.end);
    const names = new Set([...way].filter((n) => n !== "request" && n !== "self" && n !== "flask"));
    if (!spend(2 * (to - from))) return "some";
    // `parsed = urlparse(url)`, `full = os.path.realpath(path)`: read to check it.
    for (const r of own) {
      if (r.vs < from || r.ve > to || !spend(8)) continue;
      const v = code.slice(r.vs, Math.min(r.ve, r.vs + 400));
      if (/\b(?:urlparse|urlsplit|realpath|abspath|normpath|resolve|URL|HttpUrl)\b/.test(v) && [...names].some((n) => new RegExp(`(?<![\\w.])${n}(?!\\w)`).test(v))) for (const t of r.targets) names.add(t);
    }
    // Read line by line: a check counts when it can change what happens.
    const names20 = [...names].slice(0, 20).map((n) => looksChecked(n, kind, sink.pattern, sink.writes));
    for (let a = from; a < to;) {
      let z = code.indexOf("\n", a);
      if (z === -1 || z > to) z = to;
      if (!spend((names20.length + 1) * (z - a + 1))) return "some";
      const c = code.slice(a, z);
      const p = plain.slice(a, z);
      for (const say of names20) if ((say.code.test(c) || say.text.test(p) || knownList(say.list.exec(c)?.[1], a, kind === "path" && !sink.writes)) && stops(c, a, z)) return "some";
      a = z + 1;
    }
    return "none";
  }
  function looksChecked(n, kind, pattern, writes) {
    const v = String.raw`(?<![\w.])${n}(?!\w)`;
    return {
      code: new RegExp([
        String.raw`${CHECK_FN}[^,\n]{0,80}?${v}`,
        String.raw`${ADDRESS_CHECK}[^\n]{0,80}?${v}`,
        String.raw`${v}[^\n]{0,20}\.(?:hostname|netloc|host)\b[^\n]{0,20}(?:==|!=|\bin\b|\.endswith\s*\()`,
        ...(kind === "path" ? [String.raw`${v}[^\n]{0,20}\.(?:is_relative_to|relative_to)\s*\(`, String.raw`\bcommon(?:path|prefix)\s*\([^\n]{0,80}${v}`] : [String.raw`${v}\s*\.\s*(?:netloc|hostname)\s+or\b|\bnot\s+${v}\s*\.\s*(?:netloc|hostname)`]),
      ].join("|"), "i"),
      text: new RegExp([
        String.raw`${v}[^\n]{0,40}\s(?:not\s+)?in\s+${LIST}`,
        // `if url.startswith("/")` completes an address; turned around, or for a path or a redirect, it is a check.
        ...(pattern === "ssrf" ? [String.raw`\bnot\s+${v}\s*\.\s*startswith\s*\(\s*["']/["']`] : []),
        // Also `os.path.realpath(path).startswith(…)` and `str(path.resolve()).startswith(…)`.
        String.raw`${v}[\s)]*(?:\.\s*(?:resolve|absolute|as_posix)\s*\(\s*\)[\s)]*)?\.\s*startswith\s*\(\s*(?!\(?\s*["'](?:https?:?/{0,2}${pattern === "ssrf" ? "|/{1,2}|www\\." : ""})["'])`,
        // A pattern for the whole text, made of plain characters.
        String.raw`\bre\s*\.\s*(?:fullmatch\s*\(\s*r?(["'])\^?|match\s*\(\s*r?(["'])\^(?=[^"'\n]*(?:\$|\\Z)["']))(?:\[(?!\^)[^\]\n"']{1,60}\]|[\w+*{},-]|\\[wd.-]){1,60}(?:\$|\\Z)?["']\s*,[^\n]{0,40}${v}`,
        String.raw`${v}\s*\.\s*(?:isdigit|isdecimal|isnumeric|isalnum|isalpha|isidentifier)\s*\(`,
        ...(kind === "path" ? [
          String.raw`["'](?:\.\.|/|\\\\)["']\s+(?:not\s+)?in\s+${v}`,
          String.raw`\bin\s+[\w.(]{0,60}?${v}[\s)]*(?:\.\s*(?:resolve|absolute)\s*\(\s*\)[\s)]*)?\.\s*parents\b`,
          // Before a write it only asks whether the name is taken.
          ...(writes ? [] : [String.raw`${v}\s+(?:not\s+)?in\s+${LISTING.source.slice(4)}`]),
        ] : []),
      ].join("|"), "i"),
      list: new RegExp(String.raw`${v}\s+(?:not\s+)?in\s+([A-Za-z_]\w*)`),
    };
  }
  /** `REGIONS = ("eu", "us")`: one constant list with a text in it. */
  function knownList(name, at, reads) {
    if (!name) return false;
    // `files = os.listdir(UP)`
    if (reads && lookup(name, defAt(at))?.recs.some((r) => spend(8) && LISTING.test(code.slice(r.vs, Math.min(r.ve, r.vs + 200))))) return true;
    // `from config import REGIONS`: a constant of another file, which may be a list.
    if (!table.has(name)) return IMPORTED_LIST.test(name);
    const list = table.get(name).get(null);
    if (!list || list.length !== 1) return false;
    const text = plain.slice(list[0].vs, Math.min(list[0].ve, list[0].vs + 20_000)).trim();
    return spend(text.length >> 4) && /^(?:(?:frozen)?set\s*\(\s*)?[[({]\s*r?["'][^"'\n]+["']\s*[,:\])}]/.test(text) && !/^\(\s*["'][^"'\n]*["']\s*\)$/.test(text);
  }
  /** Not a call on a line of its own whose answer nobody reads, or a name nobody reads. */
  function stops(c, a, z) {
    const line = c.trim();
    const bare = BARE_CALL.exec(line)?.[1];
    if (bare && !/^(?:if|elif|while|return|assert|and|or|not|in)$/.test(bare) && !STOPS.test(bare.slice(bare.lastIndexOf(".") + 1))) {
      const before = code.slice(Math.max(0, a - 200), a).trimEnd();
      const after = code.slice(z, z + 200).trimStart();
      if (!/(?:[=(,[]|\b(?:and|or|not))$/.test(before) && !/^(?:[)\],]|and\b|or\b)/.test(after)) return false;
    }
    const kept = /^([A-Za-z_]\w*)\s*=(?!=)/.exec(line)?.[1];
    return !kept || !spend(400) || new RegExp(`(?<![\\w.])${kept}(?!\\w)`).test(plain.slice(z, z + 20_000).replace(/^[ \t]*(?:print|log|logger|logging)\b[^\n]*$/gm, ""));
  }

  /** Is `f` in `f.save(…)` a file the visitor sent? */
  function uploads(base, at) {
    if (/(?:^|\.)request\.(?:files|FILES)\b/.test(base)) return true;
    const found = lookup(base, defAt(at));
    return Boolean(found) && (/\bFileStorage\b/.test(found.param?.annotation || "") || found.recs.some((r) => spend(8) && UPLOAD.test(code.slice(r.vs, Math.min(r.ve, r.vs + 200)).trim())));
  }
  function looksLikePath(s, e) {
    const one = (x, y) => /\bos\.path\.join\s*\(|\.filename\b|\bPath\s*\(|[\w)\]]\s*\/\s*[\w(]|["'][^"'\n/]*\/[^"'\n]*["']|[\w)\]"']\s*\+\s*[\w("']/.test(plain.slice(x, Math.min(y, x + 400)));
    if (one(s, e)) return true;
    const name = /^\s*([A-Za-z_]\w*)\s*$/.exec(code.slice(s, e))?.[1];
    return Boolean(name) && (lookup(name, defAt(s))?.recs || []).some((r) => spend(400) && one(r.vs, r.ve));
  }

  const direct = [];
  const clients = new Map(); // name → a client that fetches
  for (const c of calls) {
    const made = resolve(c.name);
    if (!CLIENT.test(made)) continue;
    // The assignment this call stands in: one of the last that starts before it.
    const upTo = firstAfter(own, c.at + 1);
    const r = own.slice(Math.max(0, upTo - 8), upTo).findLast((x) => x.ve >= c.open);
    if (r) for (const t of r.targets) clients.set(t, true);
    // `requests.Session().get(url)`
    const next = /^\s*\.\s*(\w+)\s*\(/.exec(code.slice(c.close + 1, c.close + 200));
    const open = next ? c.close + next[0].length : -1;
    if (next && VERBS.test(next[1]) && pairOf(open) !== -1) direct.push({ name: `${c.name}().${next[1]}`, at: c.at, open, close: pairOf(open), fetches: true });
  }

  const hits = [];
  for (const c of [...calls, ...direct]) {
    const dot = c.name.lastIndexOf(".");
    const last = c.name.slice(dot + 1);
    const base = dot === -1 ? "" : c.name.slice(0, dot);
    const q = resolve(c.name);
    const client = c.fetches || clients.get(base);
    const kindOf = FETCH.test(q) || (client && CLIENT_CALL.test(last)) || /(?:^|\.)page\.goto$/.test(c.name) ? "ssrf"
      : REDIRECT.test(q) ? "open-redirect"
      : FILE.test(q) || (last === "save" && dot !== -1) || (dot !== -1 && FILE_METHOD.test(last)) ? "path-traversal" : null;
    if (!kindOf) continue;
    if (!spend(c.close - c.open + 1)) break;
    const args = argList([c.open + 1, c.close]);
    const named = (re) => args.find((a) => re.test(code.slice(a.start, a.start + a.text.length)));
    const positional = args.filter((a) => valueAt(a) === a.start);
    const kind = kindOf === "path-traversal" ? "path" : "host";
    let s;
    let e;
    if (kind === "path" && FILE_METHOD.test(last) && !FILE.test(q)) [s, e] = [c.at, c.at + code.slice(c.at, c.open).lastIndexOf(".")];
    else {
      const second = /^(?:request|stream|urlopen)$/.test(last) && kindOf === "ssrf" && !/^urllib/.test(q);
      const a = named(/^\s*(?:url|location|redirect_to|path|file|filename_or_fp|path_or_file)\s*=(?!=)/) || positional[second ? 1 : 0];
      if (!a) continue;
      [s, e] = [valueAt(a), a.start + a.text.length];
    }
    // `repo.save(item)` keeps an object; `upload.save(path)` and `image.save(folder / name)` write a file.
    if (last === "save" && !FILE.test(q) && !uploads(base, c.at) && !looksLikePath(s, e)) continue;
    const ways = new Ways();
    if (!chosen(s, e, kind, ways, 0)) continue;
    // `f.save(…)`, `open(path, "wb")`, `path.write_text(…)`
    const writes = /^(?:save|write\w*|copy\w*|move|rename|replace|mkdir|makedirs|touch)$/.test(last) || args.some((x) => /^\s*(?:mode\s*=\s*)?["'][rbt]*[wax+][rbtwax+]*["']\s*$/.test(plain.slice(x.start, x.start + x.text.length)));
    const sink = { pattern: kindOf, writes, at: c.at, open: c.open, close: c.close, from: s, to: e, end: c.close };
    const checked = ways.worst((way) => checkOf(sink, way, kind));
    hits.push({ pattern: kindOf, call: c.name, line: lineOf(c.at), tainted: true, confidence: checked === "none" ? "likely" : "potential", checked });
  }
  if (deep) onIncomplete?.(`a value went through more than ${MAX_DEPTH} steps, so it was not followed to its start`);
  if (work.left < 0) onIncomplete?.("following addresses and paths took more than the file's work budget, so some were not checked");
  return hits;
}
