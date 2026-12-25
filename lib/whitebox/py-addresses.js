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
 *   checked: "none"    no check seen: likely
 *   checked: "some"    a check this file can't judge: potential
 *   checked: "strong"  the parsed host against a fixed list, and no redirects followed: a note
 */
import { lexPy } from "./py-lex.js";

const VERB = "get|post|put|patch|delete|head|options";
const FETCH = new RegExp(`^(?:(?:requests|httpx)(?:\\.api)?\\.(?:${VERB}|request|stream)|urllib\\.request\\.(?:urlopen|Request|urlretrieve)|urllib2\\.urlopen|aiohttp\\.request)$`);
const CLIENT = /^(?:requests\.(?:sessions\.)?[Ss]ession|httpx\.(?:Async)?Client|aiohttp\.(?:client\.)?ClientSession|urllib3\.PoolManager)$/;
const CLIENT_CALL = new RegExp(`^(?:${VERB}|request|stream|urlopen|ws_connect)$`);
const REDIRECT = /^(?:flask\.(?:helpers\.)?redirect|werkzeug\.utils\.redirect|django\.shortcuts\.redirect|(?:fastapi|starlette)\.responses\.RedirectResponse|django\.http\.(?:response\.)?HttpResponse(?:Permanent)?Redirect)$/;
const FILE = /^(?:open|io\.open|codecs\.open|aiofiles\.open|os\.(?:open|remove|unlink|rmdir|removedirs|listdir|scandir|makedirs|mkdir)|shutil\.(?:rmtree|copy|copy2|copyfile|copytree|move)|flask\.(?:helpers\.)?send_file|(?:fastapi|starlette)\.responses\.FileResponse)$/;
const FILE_METHOD = /^(?:read_text|read_bytes|write_text|write_bytes|unlink|iterdir|rmdir)$/;
/** Calls that hand their first argument on. */
const SAME_FN = /^(?:str|bytes|urllib\.parse\.(?:unquote|unquote_plus|urlparse|urlsplit|urlunparse)|os\.path\.(?:abspath|realpath|normpath|expanduser|expandvars)|os\.fspath|pathlib\.(?:Pure)?(?:Posix)?Path|pydantic\.HttpUrl|yarl\.URL|httpx\.URL|urllib\.request\.Request|markupsafe\.escape)$/;
const JOIN_FN = /^os\.path\.join$/;
/** Methods that hand their object on. */
const SAME = /^(?:strip|lstrip|rstrip|lower|upper|replace|removeprefix|removesuffix|decode|encode|split|rsplit|partition|format|geturl|unicode_string|resolve|absolute|expanduser|as_posix|get|getlist|pop|copy|to_dict|dict|model_dump|first)$/;
const HARMLESS = { host: /^(?:path|query|scheme|fragment|port|params|username|password)$/, path: /^(?:name|stem|suffix|size|content_type|file|stream)$/ };
const SOURCE = /^(?:self\.|flask\.)?request\.(?:args|form|values|json|data|GET|POST|query_params|path_params|view_args|get_json)(?!\w)/;
const UPLOAD = /^(?:self\.|flask\.)?request\.(?:files|FILES)\b/;
const REAL_TYPE = /\b(?:int|float|bool|UUID[1-5]?|Decimal|date|datetime|time|Literal|Enum)\b/;
const HOST_FIXED = /^\s*[a-z][\w+.-]*:\/\/[^/?#\\]+[/?#]|^\s*(?:mailto|tel|sms):|^\s*[\w.-]+\/|^\s*\/[^/\\\u0001]|^\s*[?#]|\u0001[/?#]/i;
const MAX_PREFIX = 2048;
const MAX_DEPTH = 60;

const LIST = String.raw`(?:[A-Z][A-Z\d_]{2,60}|[\w.]{0,60}(?:allow|white|trust|safe|permit|block|deny|valid|known|host|domain|origin|private|internal)\w{0,60}|[({\[])`;
const CHECK_FN = String.raw`(?<![\w.])[\w.]{0,60}(?:valid|allow|safe|assert|check|verif|permit|block|private|trusted|whitelist|denylist|sanit)\w{0,60}\s*\(`;

/**
 * @param {object} f the file, as py-sinks.js has read it
 * @returns {{ pattern: string, call: string, line: number, tainted: boolean, confidence: string, checked: string }[]}
 */
export function pyAddressHits({ plain, code, defs, params, recs, calls, resolve, splitArgs, pairOf, lineOf, onIncomplete }) {
  const work = { left: 24 * code.length + (1 << 20) };
  const spend = (n) => { work.left -= n; return work.left >= 0; };
  const own = recs.filter((r) => !r.def);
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
    [s, e] = trim(s, e);
    while (code.startsWith("await ", s)) [s, e] = trim(s + 6, e);
    if (s >= e || depth > MAX_DEPTH || !spend(e - s + 1)) return false;
    if (code[s] === "(" && pairOf(s) === e - 1) return chosen(s + 1, e - 1, kind, via, depth + 1);
    const ops = topLevel(s, e);
    const has = (w) => ops.find((o) => o[0] === w);
    if (has("lambda") || has("for") || has(",")) return false;
    const iff = has("if");
    if (iff) {
      const els = ops.find((o) => o[0] === "else" && o[1] > iff[1]);
      return chosen(s, iff[1], kind, via, depth + 1) || Boolean(els && chosen(els[2], e, kind, via, depth + 1));
    }
    if (has("or") || has("and")) {
      let from = s;
      let any = false;
      for (const o of [...ops.filter((x) => x[0] === "or" || x[0] === "and"), ["end", e, e]]) { any = chosen(from, o[1], kind, via, depth + 1) || any; from = o[2]; }
      return any;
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
    if (SOURCE.test(flat)) return !/type=(?:int|float|bool)\b/.test(lexed.code.replace(/\s+/g, ""));
    const inner = /^(?:[\w.]*\.)?(?:unquote|quote_plus|str)\(([\w.]+)\)$/.exec(lexed.code.replace(/\s+/g, ""));
    const m = /^([A-Za-z_]\w*)((?:\.\w+|\[[^\][]*\]|\(\))*)$/.exec(flat);
    if (inner && !/quote_plus/.test(flat)) return chain(inner[1].split(".")[0], inner[1].split(".").slice(1).map((name) => ({ name })), at, kind, via, depth);
    if (!m) return false;
    const tail = [...m[2].matchAll(/\.(\w+)|\[\]|\(\)/g)].map((x) => (x[1] ? { name: x[1] } : x[0] === "()" ? { call: null } : { index: true }));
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
    for (const p of parts) {
      if (p.text !== undefined) text += p.text;
      else {
        if (field(p.at, p.to, kind, via, depth + 1)) return true;
        text += constant(plain.slice(p.at, p.to).trim(), p.at) ?? "\u0001";
      }
      if (kind === "host" && text.length <= MAX_PREFIX && HOST_FIXED.test(text)) return false;
    }
    return false;
  }

  /** `BASE + path`, `folder / name`, `"https://%s/x" % host`. */
  function joined(s, e, joins, kind, via, depth) {
    let text = "";
    let from = s;
    for (const o of [...joins, ["end", e, e]]) {
      const [a, b] = trim(from, o[1]);
      from = o[2];
      const parts = literalPieces(a, b);
      if (parts) {
        if (pieces(parts, kind, via, depth + 1, text)) return true;
        text += parts.map((p) => p.text ?? "\u0001").join("");
        // `"https://%s/x" % host`: settled when a host stands before the first %.
        if (o[0] === "%") text = text.split("%")[0];
      } else {
        if (chosen(a, b, kind, via, depth + 1) || (code[a] === "(" && tupleChosen(a, b, kind, via, depth))) return true;
        text += constant(plain.slice(a, b), a) ?? "\u0001";
      }
      if (kind === "host" && text.length <= MAX_PREFIX && HOST_FIXED.test(text)) return false;
    }
    return false;
  }
  const tupleChosen = (a, b, kind, via, depth) => pairOf(a) === b - 1 && splitArgs(code.slice(a + 1, b - 1), plain.slice(a + 1, b - 1), a + 1).slice(0, kind === "host" ? 1 : 20).some((x) => chosen(x.start, x.start + x.text.length, kind, via, depth + 1));

  /** A name, a member chain or a call. */
  function atom(s, e, kind, via, depth) {
    const lit = /^[rRbBuUfFtT]{0,2}["']/.test(plain.slice(s, s + 3));
    if (lit) {
      // `"https://{}/x".format(host)`
      const dot = code.lastIndexOf(".format(", e);
      const parts = dot > s ? literalPieces(s, dot) : null;
      if (!parts || pairOf(dot + 7) !== e - 1) return false;
      if (kind === "host" && HOST_FIXED.test(parts.map((p) => p.text ?? "\u0001").join("").split("{")[0])) return false;
      return splitArgs(code.slice(dot + 8, e - 1), plain.slice(dot + 8, e - 1), dot + 8).slice(0, kind === "host" ? 1 : 20).some((x) => chosen(valueAt(x), x.start + x.text.length, kind, via, depth + 1));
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
      tail.push(code[i] === "(" ? { call: [i + 1, close] } : { index: true });
      i = close + 1;
    }
    return m ? chain(m[0], tail, s, kind, via, depth) : chosen(s, group + 1, kind, via, depth + 1) && follow(tail, kind);
  }

  const valueAt = (a) => { const k = /^\s*[A-Za-z_]\w*\s*=(?!=)/.exec(code.slice(a.start, a.start + a.text.length)); return a.start + (k ? k[0].length : 0); };
  const argList = (range) => (range ? splitArgs(code.slice(...range), plain.slice(...range), range[0]) : []);

  function chain(head, tail, at, kind, via, depth) {
    if (depth > MAX_DEPTH || !spend(tail.length + 1)) return false;
    const shape = head + tail.map((t) => (t.name ? `.${t.name}` : t.index ? "[]" : "()")).join("");
    const src = SOURCE.exec(shape);
    if (src) {
      if (tail.some((t) => t.call && /\btype\s*=\s*(?:int|float|bool)\b/.test(code.slice(...t.call)))) return false;
      via.add(head);
      let n = 0;
      for (let len = head.length; len < src[0].length; n++) len += tail[n].name.length + 1;
      return follow(tail.slice(n), kind);
    }
    if (UPLOAD.test(shape)) { if (kind !== "path" || tail.at(-1)?.name !== "filename") return false; via.add(head); return true; }
    // A call: the dotted name up to the first bracket.
    const open = tail.findIndex((t) => !t.name);
    if (open !== -1 && "call" in tail[open]) {
      const names = tail.slice(0, open).map((t) => t.name);
      const q = resolve([head, ...names].join("."));
      const args = argList(tail[open].call);
      const arg = (x) => Boolean(x) && chosen(valueAt(x), x.start + x.text.length, kind, via, depth + 1);
      const rest = tail.slice(open + 1);
      if (SAME_FN.test(q)) return (kind === "path" && /Path$/.test(q) ? args.some(arg) : arg(args[0])) && follow(rest, kind);
      if (JOIN_FN.test(q)) return kind === "path" && args.some(arg) && follow(rest, kind);
      // `urljoin(base, x)`: an absolute x replaces the base.
      if (q === "urllib.parse.urljoin") return kind === "host" && (arg(args[1]) || arg(args[0])) && follow(rest, kind);
      if (!names.length) {
        const fn = defs.find((d) => d.name === head);
        return Boolean(fn) && spend(defs.length) && returned(fn, kind, via, depth) && follow(rest, kind);
      }
      if (names.at(-1) === "joinpath" && kind === "path") return args.some(arg) && follow(rest, kind);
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
      if ("call" in (tail[i + 1] || {})) { if (!SAME.test(t.name)) return false; i++; }
    }
    return true;
  }

  const memo = new Map();
  function named(name, at, tail, kind, via, depth) {
    const found = lookup(name, defAt(at));
    if (!found) return false;
    const key = `${kind}:${name}:${found.def ? found.def.start : -1}`;
    let known = memo.get(key);
    if (!known) {
      known = { from: false, via: new Set([name]), upload: false };
      memo.set(key, known); // a name that reads itself adds nothing
      const { param, def } = found;
      if (param) {
        if (/\bUploadFile\b|\bFileStorage\b/.test(param.annotation)) known.upload = params.has(name);
        else if (isRouteParam(def, param, kind)) known.from = true;
        else if (!isRoute(def)) {
          const index = def.params.indexOf(param) - (/^(?:self|cls)$/.test(def.params[0]?.name) ? 1 : 0);
          for (const c of callers(def.name)) {
            if (!spend(c.close - c.open)) break;
            const args = argList([c.open + 1, c.close]);
            const a = args.find((x) => new RegExp(`^\\s*${name}\\s*=(?!=)`).test(code.slice(x.start, x.start + x.text.length))) || (args[index] && valueAt(args[index]) === args[index].start ? args[index] : null);
            if (a && chosen(valueAt(a), a.start + a.text.length, kind, known.via, depth + 1)) { known.from = true; break; }
          }
        }
      }
      const fixed = kind === "host" && found.recs.some((r) => !isAug(r) && HOST_FIXED.test((literalPieces(...trim(r.vs, r.ve)) || []).map((p) => p.text ?? "\u0001").join("")));
      for (const r of found.recs) {
        if (known.from) break;
        // `url += "&q=" + q` on an address with a fixed host can't change the host.
        if (isAug(r) && fixed) continue;
        const [a, b] = trim(r.vs, r.ve);
        if (kind === "path" && UPLOAD.test(code.slice(a, b).replace(/\s+/g, ""))) { known.upload = true; continue; }
        known.from = chosen(a, b, kind, known.via, depth + 1);
      }
    }
    if (known.upload) { if (kind !== "path" || tail[0]?.name !== "filename") return false; } else if (!known.from) return false;
    for (const n of known.via) via.add(n);
    return known.upload ? follow(tail.slice(1), kind) : follow(tail, kind);
  }

  const isRoute = (d) => Boolean(d) && d.params.some((p) => params.has(p.name)) && d.decorators.some((t) => /^\s*@[\w.]+\s*\.\s*(?:route|get|post|put|patch|delete|api_route|head|options|websocket)\s*\(/.test(t));
  /** A route's parameter that holds text a visitor sends. */
  function isRouteParam(def, p, kind) {
    if (!isRoute(def) || !params.has(p.name) || REAL_TYPE.test(p.annotation) || /\bDepends\s*\(|\bCookie\s*\(|\bHeader\s*\(/.test(p.dflt)) return false;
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
      known = { from: false, via: new Set() };
      returnedMemo.set(key, known);
      if (spend(fn.bodyEnd - fn.bodyStart)) {
        for (const m of code.slice(fn.bodyStart, fn.bodyEnd).matchAll(/(?<![\w.])return[ \t(]/g)) {
          const s = fn.bodyStart + m.index + 6;
          if (defAt(s) !== fn) continue;
          const end = logicalEnd(s, fn.bodyEnd);
          if (chosen(s, end, kind, known.via, depth + 1)) { known.from = true; break; }
        }
      }
    }
    if (known.from) for (const n of known.via) via.add(n);
    return known.from;
  }
  function logicalEnd(s, max) {
    for (let i = s; i < max; i++) {
      if (code[i] === "(" || code[i] === "[" || code[i] === "{") { const p = pairOf(i); if (p === -1) return max; i = p; } else if (code[i] === "\n" && code[i - 1] !== "\\") return i;
    }
    return max;
  }

  /** The lines of the function before the call, and what they say about the value. */
  function checkOf(sink, via, kind) {
    const def = defAt(sink.at);
    const from = def ? def.bodyStart : 0;
    const to = Math.max(sink.at, sink.end);
    const names = new Set([...via].filter((n) => n !== "request" && n !== "self" && n !== "flask"));
    if (!spend(2 * (to - from))) return "some";
    // `parsed = urlparse(url)`, `full = os.path.realpath(path)`: read to check it.
    for (const r of own) {
      if (r.vs < from || r.ve > to || !spend(8)) continue;
      const v = code.slice(r.vs, Math.min(r.ve, r.vs + 400));
      if (/\b(?:urlparse|urlsplit|realpath|abspath|normpath|resolve|URL|HttpUrl)\b/.test(v) && [...names].some((n) => new RegExp(`(?<![\\w.])${n}(?!\\w)`).test(v))) for (const t of r.targets) names.add(t);
    }
    const text = plain.slice(from, to);
    for (const n of [...names].slice(0, 20)) {
      if (!spend(text.length)) return "some";
      const v = String.raw`(?<![\w.])${n}(?!\w)`;
      const re = new RegExp([
        String.raw`${CHECK_FN}[^\n]{0,80}?${v}`,
        String.raw`${v}[^\n]{0,40}\s(?:not\s+)?in\s+${LIST}`,
        String.raw`${v}[^\n]{0,20}\.(?:hostname|netloc|host)\b[^\n]{0,20}(?:==|!=|\bin\b|\.endswith\s*\()`,
        String.raw`${v}\s*\.\s*startswith\s*\(\s*(?!\(?\s*["']https?:?/{0,2}["'])`,
        ...(kind === "path" ? [String.raw`${v}[^\n]{0,20}\.(?:is_relative_to|relative_to)\s*\(`, String.raw`\bcommon(?:path|prefix)\s*\([^\n]{0,80}${v}`, String.raw`["'](?:\.\.|/|\\\\)["']\s+(?:not\s+)?in\s+${v}`] : [String.raw`${v}\s*\.\s*(?:netloc|hostname)\s+or\b|\bnot\s+${v}\s*\.\s*(?:netloc|hostname)`]),
      ].join("|"));
      if (re.test(text)) return "some";
    }
    return "none";
  }

  /**
   * `u = urlparse(x)`, `if u.hostname not in HOSTS: raise …` in the function's own block, HOSTS a list
   * of texts nothing changes, and a fetch of that same `x` that follows no redirect.
   */
  function strong(sink, q, clientText) {
    const def = defAt(sink.at);
    if (!def || !spend(2 * (def.bodyEnd - def.bodyStart))) return false;
    const args = code.slice(sink.open + 1, sink.close);
    const stays = /^requests\./.test(q) ? /\ballow_redirects\s*=\s*False\b/.test(args) : /^httpx\./.test(q) && !/\bfollow_redirects\s*=\s*(?!False\b)/.test(args + clientText);
    if (!stays) return false;
    const value = plain.slice(...trim(sink.from, sink.to)).replace(/\s+/g, "");
    const root = /^(?:str\()?([A-Za-z_]\w*)(?:\.\w+)*\)?$/.exec(value)?.[1];
    if (!root) return false;
    const at = lookup(root, def);
    if (!at || at.def !== def || at.recs.length + (at.param ? 1 : 0) !== 1 || new RegExp(`(?<![\\w.])${root}\\s*(?:\\.\\s*\\w+|\\[[^\\]\\n]*\\])\\s*=(?!=)`).test(code.slice(def.bodyStart, sink.at))) return false;
    const parsed = own.find((r) => r.vs > def.bodyStart && r.ve < sink.at && r.targets.length === 1 && /^(?:[\w.]*\.)?url(?:parse|split)\((.*)\)$/.exec(plain.slice(r.vs, r.ve).replace(/\s+/g, ""))?.[1] === value);
    if (!parsed || (table.get(parsed.targets[0])?.get(def) || []).length !== 1) return false;
    const body = code.slice(def.bodyStart, sink.at);
    const indent = /\n([ \t]+)\S/.exec(body)?.[1];
    if (!indent) return false;
    for (const m of body.matchAll(/\n([ \t]+)if[ \t]([^\n]{1,300}):[ \t]*(?:\n[ \t]+)?(?:raise|return|abort\()/g)) {
      if (m[1] !== indent || /\band\b/.test(m[2]) || def.bodyStart + m.index < parsed.vs) continue;
      for (const part of m[2].split(/\bor\b/)) {
        const c = new RegExp(`^\\s*${parsed.targets[0]}\\.hostname\\s+not\\s+in\\s+([A-Za-z_]\\w*)\\s*$`).exec(part);
        const list = c && table.get(c[1])?.get(null);
        if (!list || list.length !== 1 || lookup(c[1], def)?.def !== null) continue;
        const text = plain.slice(list[0].vs, Math.min(list[0].ve, list[0].vs + 20_000)).trim();
        if (!/^(?:frozenset\(|set\()?\s*[[({][\s"'\w.,:-]*[\])}]\s*\)?$/.test(text) || !/["']/.test(text)) continue;
        const uses = [...code.matchAll(new RegExp(`(?<![\\w.])${c[1]}(?!\\w)[ \\t]*([.\\[|]|[-+|&^]?=(?!=))?`, "g"))];
        if (uses.filter((u) => u[1]).length === 1) return true; // only its own `=`
      }
    }
    return false;
  }

  const clients = new Map(); // name → what made it, with its options
  for (const c of calls) {
    const made = resolve(c.name);
    if (!CLIENT.test(made)) continue;
    const r = own.find((x) => spend(1) && x.vs <= c.at && x.ve >= c.open);
    if (r) for (const t of r.targets) clients.set(t, { made, text: code.slice(c.open, c.close) });
  }

  const hits = [];
  for (const c of calls) {
    const dot = c.name.lastIndexOf(".");
    const last = c.name.slice(dot + 1);
    const base = dot === -1 ? "" : c.name.slice(0, dot);
    const q = resolve(c.name);
    const client = clients.get(base);
    const kindOf = FETCH.test(q) || (client !== undefined && CLIENT_CALL.test(last)) || /(?:^|\.)page\.goto$/.test(c.name) ? "ssrf"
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
    const via = new Set();
    if (!chosen(s, e, kind, via, 0)) continue;
    const sink = { at: c.at, open: c.open, close: c.close, from: s, to: e, end: c.close };
    const checked = kindOf === "ssrf" && strong(sink, client ? client.made : q, client ? client.text : "") ? "strong" : checkOf(sink, via, kind);
    hits.push({ pattern: kindOf, call: c.name, line: lineOf(c.at), tainted: true, confidence: checked === "none" ? "likely" : "potential", checked });
  }
  if (work.left < 0) onIncomplete?.("following addresses and paths took more than the file's work budget, so some were not checked");
  return hits;
}
