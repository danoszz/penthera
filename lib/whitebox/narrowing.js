/**
 * Narrowed values at a sink (E23, 2.6): request data that can no longer carry
 * code or shell syntax by the time it reaches eval or a shell command.
 *
 * A sink hit is dropped (kept as an info note, never silent) only when BOTH
 * of two separately written checks agree:
 *
 *   1. proof (this file's `narrower`): a structural reading on the lexed text.
 *      Every non-literal part of the sink's code argument is a narrowed name,
 *      and every mention of that name in the whole file is accounted for.
 *   2. veto (`lineVeto`): a plain line-by-line re-reading of the same proof
 *      with fixed whole-line templates, plus a file-wide list of things that
 *      make any proof void (a rebound `String`, a prototype patch, `with`).
 *
 * Narrowing kinds:
 *   choice   `const v = <cond> ? "a" : "b"`: one of fixed literals
 *   number   `const v = parseFloat(x)` (parseInt, Number, Math.floor/ceil/round/trunc/abs)
 *   set      after `if (!["ls", "cat"].includes(x)) { …; return; }` or
 *            `if (!/^(asc|desc)$/.test(x)) { …; return; }`: one of fixed words
 *   charset  after `if (!/^[a-zA-Z0-9 _.-]+$/.test(x)) { …; return; }` with no
 *            shell metacharacter in the class: shell sinks only, never eval
 *   alias    `const w = v;` of a narrowed v, after the narrowing
 *
 * Anything this cannot read (a cap, a multi-line guard, a name used in a way
 * not listed) keeps the finding: every failure here fails closed.
 */
import { bracketPairs } from "./js-lex.js";

const IDENT = /(?<![\w$.])[A-Za-z_$][\w$]*/g;
const STR_LIT = String.raw`'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"`;
const NUM_LIT = String.raw`-?\d+(?:\.\d+)?`;
const LIT = `(?:${STR_LIT}|${NUM_LIT})`;
// The statement and value caps. Past them nothing is narrowed (the finding stays).
const VALUE_MAX = 2000;
const BLOCK_MAX = 4000;
// Characters a shell gives meaning to. A charset guard narrows a shell sink only without them.
const SHELL_META = new Set([...";&|$`<>(){}[]*?!~#'\"\\\n\r\t\f\v^"]);
const NUMBER_CALL = /^(?:Number\s*\.\s*)?(?:parseFloat|parseInt)\s*\(|^Number\s*\(|^Math\s*\.\s*(?:floor|ceil|round|trunc|abs)\s*\(/;
const ZOD_PARSE = /^(?:([A-Za-z_$][\w$]*)\s*\.\s*)?z\s*\.\s*string\s*\(\s*\)\s*\.\s*regex\s*\(\s*\/((?:[^/\\\n[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+)\/\s*\)\s*\.\s*safeParse\s*\(\s*(?:String\s*\(\s*[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*\s*\)|[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\)$/;
const ZOD_GUARD = /(?<![\w$.])if\s*\(\s*!\s*([A-Za-z_$][\w$]*)\s*\.\s*success\s*\)/g;
const CONTROL_WORDS = new Set(["if", "for", "while", "switch", "catch", "with"]);
const BLOCK_WORDS = new Set(["try", "else", "finally", "do"]);

/**
 * The narrowing reader for one lexed file.
 * @param {string} src  comments blanked, strings kept (lexJs plain)
 * @param {string} code strings masked (lexJs code)
 * @returns {{ constantArg: (text: string, start: number, sink: "eval"|"shell") => boolean, narrowed: Map }}
 */
export function narrower(src, code, expr = code) {
  const pairOf = bracketPairs(code);
  // One work budget for the whole reading (checklist rows 15, 17). Past it nothing
  // more is narrowed: every sink keeps its finding, as before this file existed.
  const limit = 16 * code.length + (1 << 20);
  let work = 0;
  const spend = (n) => (work += n) <= limit;
  // The "{" that most tightly holds each position, from one sweep: blocks[inner[p]].
  const blocks = [];
  const inner = new Int32Array(code.length + 1).fill(-1);
  const opener = new Int32Array(code.length + 1).fill(-1); // ")" -> its "("
  {
    const stack = [];
    for (let i = 0; i < code.length; i++) {
      const c = code[i];
      inner[i] = stack.length ? stack[stack.length - 1] : -1;
      if (c === "{") {
        const close = pairOf(i);
        if (close !== -1 && code[close] === "}") { blocks.push({ open: i, close }); stack.push(blocks.length - 1); }
      } else if (c === "}" && stack.length && blocks[stack[stack.length - 1]].close === i) stack.pop();
      else if (c === "(") { const close = pairOf(i); if (close !== -1) opener[close] = i; }
    }
  }
  // The innermost block holding p (null: top level). At a block's own "{" this is its parent.
  const enclosing = (p) => (p >= 0 && p < code.length && inner[p] !== -1 ? blocks[inner[p]] : null);
  const blockHolds = (b, p) => b === null || (b.open < p && b.close > p);

  // Every mention of every name, once.
  const mentionsOf = new Map();
  // Read on expr, which keeps template `${…}` code: a mention there counts (PR 360).
  for (const m of src.matchAll(IDENT)) {
    if (expr[m.index] !== src[m.index]) continue; // inside a string
    let list = mentionsOf.get(m[0]);
    if (!list) mentionsOf.set(m[0], (list = []));
    list.push(m.index);
  }

  const narrowed = new Map(); // name -> { kind, from (position the narrowing holds from), decl }
  const accounted = new Map(); // name -> Set of mention positions explained

  const account = (name, pos) => { let s = accounted.get(name); if (!s) accounted.set(name, (s = new Set())); s.add(pos); };

  // `const NAME (: Type)? = VALUE` declarations, value read to the statement's end.
  const decls = [];
  for (const m of src.matchAll(/\b(const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*[A-Za-z_$][\w$.<>[\]|]*(?: [\w$.<>[\]|]+){0,20})?\s*=(?![=>])/g)) {
    if (code[m.index] !== src[m.index]) continue;
    const at = m.index + m[0].length;
    const end = statementEnd(code, at);
    if (!spend(end === -1 ? VALUE_MAX : end - at)) break;
    decls.push({ keyword: m[1], name: m[2], nameAt: m.index + m[0].indexOf(m[2], m[1].length), at, end, start: m.index });
  }
  const declsByName = new Map();
  for (const d of decls) { let l = declsByName.get(d.name); if (!l) declsByName.set(d.name, (l = [])); l.push(d); }
  // A const or let is visible only inside the block that declares it: mentions
  // outside that block are other bindings. Inside it, there must be no second
  // declaration of the name (a nested one would shadow it for part of the block).
  // Each name's declarations, found once (per guard it was mentions x guards, blind review D3).
  const declPos = new Map();
  const declsOf = (name) => {
    let l = declPos.get(name);
    if (!l) { l = (mentionsOf.get(name) || []).filter((p) => spend(260) && isDeclaration(src, code, p, name)); declPos.set(name, l); }
    return l;
  };
  const declsIn = (name, block) => declsOf(name).filter((p) => blockHolds(block, p)).length;
  const declCount = (name, at) => {
    const own = declsOf(name).filter((p) => p < at && blockHolds(enclosing(p), at));
    if (!own.length) return 0;
    return declsIn(name, enclosing(own[own.length - 1]));
  };

  // join, resolve and normalize destructured from node:path, each bound once in the file.
  // Only a real import (not text in a string), and every other mention of the local name a plain
  // call: a hoisted `function join`, a parameter or a second binding drops it (PR 360 review, C4).
  const pathFns = new Map(); // local name -> node:path name
  {
    // Each local name's imports, gathered first; its mentions are then read once (per import was
    // imports x mentions, 55 s at 4 MiB, review 3, item 1). Two imports of one name: not trusted.
    const imports = new Map(); // local -> { orig, ranges }
    for (const m of src.matchAll(/\bimport\s*\{([^{}]{0,400})\}\s*from\s*["'](?:node:)?path["']|\bconst\s*\{([^{}]{0,400})\}\s*=\s*require\s*\(\s*["'](?:node:)?path["']\s*\)/g)) {
      if (code[m.index] !== src[m.index]) continue;
      for (const part of (m[1] ?? m[2]).split(",")) {
        const [orig, local = orig] = part.split(/:|\bas\b/).map((x) => x.trim());
        if (!["join", "resolve", "normalize", "dirname", "sep"].includes(orig) || !/^[\w$]+$/.test(local) || local !== orig) continue;
        const e = imports.get(local) || { orig, ranges: [] };
        e.ranges.push([m.index, m.index + m[0].length]);
        imports.set(local, e);
      }
    }
    for (const [local, { orig, ranges }] of imports) {
      if (ranges.length !== 1) continue;
      const [a, b] = ranges[0];
      const all = mentionsOf.get(local) || [];
      if (!spend(all.length * 64)) break;
      let inside = 0, ok = true;
      for (const p of all) {
        if (p > a && p < b) { inside++; continue; }
        const isCall = /^\s*\(/.test(expr.slice(p + local.length, p + local.length + 20));
        if ((orig !== "sep" && !isCall) || /(?:\bfunction\s*|[.?]\s*)$/.test(expr.slice(Math.max(0, p - 12), p))
          || isDeclaration(src, code, p, local) || (!isCall && !spend(LIST_BACK)) || (!isCall && isBinding(p, local))) { ok = false; break; }
      }
      if (ok && inside === 1) pathFns.set(local, orig);
    }
  }
  // `path` is node:path, bound once in this file as a const and never rebound.
  const pathImport = [...src.matchAll(/\bconst\s+path\s*=\s*require\s*\(\s*["'](?:node:)?path["']\s*\)|\bimport\s+(?:\*\s+as\s+)?path\s+from\s*["'](?:node:)?path["']/g)].filter((m) => code[m.index] === src[m.index]);
  const pathBound = pathImport.length === 1
    && (mentionsOf.get("path") || []).filter((p) => isDeclaration(src, code, p, "path") || /^\s*=(?![=>])/.test(code.slice(p + 4, p + 12))).length <= 1
    // `catch (path)` or a `path` parameter is another value under that name (review 3, item 6).
    && !(mentionsOf.get("path") || []).some((p) => !/^\s*\./.test(expr.slice(p + 4, p + 10)) && spend(LIST_BACK) && isBinding(p, "path"));
  // A const declared once in the file whose value names no request object and holds no request
  // data: a folder like `const SITE = dirname(fileURLToPath(import.meta.url))` (PR 360 review, C2).
  // Memoized per name: asked once per sink, and a name used at every sink was sinks x mentions.
  const cleanMemo = new Map();
  const cleanConst = (name, taints) => {
    if (!cleanMemo.has(name)) cleanMemo.set(name, cleanConstOnce(name, taints));
    return cleanMemo.get(name);
  };
  const cleanConstOnce = (name, taints) => {
    const ds = declsByName.get(name) || [];
    if (ds.length !== 1 || ds[0].keyword !== "const" || ds[0].end === -1) return false;
    if ((mentionsOf.get(name) || []).filter((p) => isDeclaration(src, code, p, name)).length !== 1) return false;
    // A parameter or catch binding of the same name anywhere is another value there (review 3, item 4).
    if ((mentionsOf.get(name) || []).some((p) => spend(LIST_BACK) && isBinding(p, name))) return false;
    const value = expr.slice(ds[0].at, ds[0].end);
    for (const m of value.matchAll(IDENT)) if (REQUEST_WORDS.has(m[0])) return false;
    return !taints(value);
  };
  /**
   * A const `new Set([literals])` whose every mention in its block is `NAME.has(`: nothing can add to it.
   */
  const frozenSet = (name, at) => {
    if (declCount(name, at) !== 1) return false;
    const d = (declsByName.get(name) || []).filter((x) => x.start < at && blockHolds(enclosing(x.start), at)).pop();
    if (!d || d.keyword !== "const" || d.end === -1) return false;
    if (!setOfLiterals(src.slice(d.at, d.end).trim())) return false;
    const block = enclosing(d.start);
    for (const p of mentionsOf.get(name) || []) {
      if (!blockHolds(block, p) || p === d.nameAt) continue;
      if (!/^\s*\.\s*has\s*\(/.test(code.slice(p + name.length, p + name.length + 40))) return false;
    }
    return true;
  };

  // 1. choice and number, on `const` only.
  for (const d of decls) {
    if (d.keyword !== "const" || d.end === -1) continue;
    const value = src.slice(d.at, d.end).trim();
    const vcode = code.slice(d.at, d.end).trim();
    let kind = null;
    if (isChoice(value, vcode)) kind = "choice";
    else if (isNumberCall(value, vcode)) kind = "number";
    if (kind) narrowed.set(d.name, { kind, from: d.end, decl: d });
  }

  // 2. guards: `if (!<allowlist>.<test|includes>(NAME | String(NAME))) <block ending in return or throw>`.
  const guarded = [];
  for (const m of src.matchAll(/(?<![\w$.])if\s*\(\s*!\s*/g)) {
    if (code[m.index] !== src[m.index]) continue;
    if (!spend(VALUE_MAX + BLOCK_MAX)) break;
    const g = readGuard(src, code, m.index, m.index + m[0].length, pairOf);
    if (g) guarded.push(g);
  }
  for (const g of guarded) {
    const name = g.name;
    if (g.setName && !frozenSet(g.setName, g.start)) continue;
    if (g.kind === "prefix") {
      // `const R = path.resolve("/base", x)` (or path.join), then `if (!R.startsWith("/base/")) exit`.
      const d = (declsByName.get(name) || []).filter((x) => x.start < g.start && blockHolds(enclosing(x.start), g.start)).pop();
      if (!d || d.keyword !== "const" || d.end === -1 || declCount(name, g.start) !== 1 || !pathBound) continue;
      // path.resolve only: path.join("/base", "./") ends in "/" and passes startsWith("/base/") (blind review round 3, L1).
      const v = new RegExp(String.raw`^path\s*\.\s*resolve\s*\(\s*(${STR_LIT})\s*,`).exec(src.slice(d.at, d.end).trim());
      if (!v || !isNumberCallShape(code.slice(d.at, d.end).trim())) continue;
      let base = v[1].slice(1, -1);
      while (base.endsWith("/")) base = base.slice(0, -1);
      if (!base.startsWith("/") || base.includes("\\") || g.prefix !== base + "/") continue;
      const gb = enclosing(g.start);
      if (gb && isSwitchBlock(code, gb.open, opener)) continue;
      narrowed.set(name, { kind: "contained", from: g.end, decl: d, guard: g, scope: gb });
      account(name, g.argAt);
      continue;
    }
    if (declCount(name, g.start) !== 1) continue;
    const decl = (declsByName.get(name) || []).filter((d) => d.start < g.start && blockHolds(enclosing(d.start), g.start)).pop() || bindingDecl(src, code, mentionsOf.get(name) || [], name, g.start, enclosing);
    if (!decl) continue;
    // The guard and the declaration both hold the sink's region: checked per sink below via `from` and `scope`.
    if (decl.keyword === "var") continue;
    if (!spend((mentionsOf.get(name) || []).length * 64 + (g.start - decl.nameAt))) break;
    const writes = decl.keyword === "let" ? letWritesBefore(src, code, mentionsOf.get(name) || [], name, decl, g, enclosing, opener) : [];
    if (!writes) continue;
    // Not directly in a switch: a case label could jump past the guard.
    const gb = enclosing(g.start);
    if (gb && isSwitchBlock(code, gb.open, opener)) continue;
    if (!narrowed.has(name) || rank(g.kind) < rank(narrowed.get(name).kind)) {
      narrowed.set(name, { kind: g.kind, chars: g.chars, nonEmpty: g.nonEmpty, from: g.end, decl, guard: g, scope: enclosing(g.start) });
    }
    account(name, g.argAt);
    if (g.setName) for (const p of mentionsOf.get(g.setName) || []) account(g.setName, p);
    for (const w of writes) account(name, w);
  }

  // 2b. zod: `const P = z.string().regex(/^…$/).safeParse(x)`, then `if (!P.success) <exit>`;
  // `P.data` after it holds the narrowed string. Every mention of P must be one of those three.
  const zodGuards = new Map();
  if (src.includes("safeParse")) {
    for (const m of src.matchAll(ZOD_GUARD)) {
      if (code[m.index] !== src[m.index]) continue;
      let l = zodGuards.get(m[1]);
      if (!l) zodGuards.set(m[1], (l = []));
      l.push(m);
    }
  }
  for (const d of decls) {
    if (d.keyword !== "const" || d.end === -1 || !zodGuards.has(d.name)) continue;
    const z = ZOD_PARSE.exec(src.slice(d.at, d.end).trim());
    const kind = z && regexKind(z[2]);
    if (!kind || declCount(d.name, d.end) !== 1) continue;
    // The `z` (or `zod.z`) must be zod itself, imported in this file: a local object named z could say anything.
    if (!zodBound(src, z[1])) continue;
    for (const m of zodGuards.get(d.name)) {
      if (m.index < d.end) continue;
      if (!spend(BLOCK_MAX)) break;
      if (!startsStatement(code, m.index)) continue;
      const end = exitBlockEnd(code, m.index + m[0].length - 1, pairOf);
      if (end === -1) continue;
      const gb = enclosing(m.index);
      if (gb && isSwitchBlock(code, gb.open, opener)) continue;
      narrowed.set(d.name, { kind, chars: kind === "charset" ? charsetOf(z[2]) : null, from: end, decl: d, guard: { start: m.index, end }, scope: gb, zod: true });
      account(d.name, m.index + m[0].indexOf(d.name, 2));
      break;
    }
  }

  const baseBindings = new Map(); // base name -> rebound somewhere (read once per name)
  // 2d. A folder check with a non-literal base (PR 360): `const f = resolve(base, x)` (or
  // `normalize(join(base, x))`, node:path's), then `if (!f.startsWith(base + sep)) <exit>` or
  // `if (f !== base && !f.startsWith(base + sep)) <exit>`, base a const. `f` then stays inside the
  // folder, or (second form) is the folder itself.
  for (const m of src.matchAll(BASE_GUARD)) {
    if (code[m.index] !== src[m.index] || !startsStatement(code, m.index)) continue;
    if (!spend(BLOCK_MAX)) break;
    const open = code.indexOf("(", m.index);
    const close = pairOf(open);
    if (close === -1 || close + 1 !== m.index + m[0].length) continue;
    const F = m[3], B = m[4];
    if (m[1] !== undefined && !(m[1] === F && m[2] === B)) continue;
    const sepTok = m[5];
    if (sepTok !== undefined && !(sepTok === "sep" ? pathFns.get("sep") === "sep" : /^path\s*\.\s*sep$/.test(sepTok) && pathBound)) continue;
    const end = exitBlockEnd(code, close, pairOf);
    if (end === -1) continue;
    const gb = enclosing(m.index);
    if (gb && isSwitchBlock(code, gb.open, opener)) continue;
    const d = (declsByName.get(F) || []).filter((x) => x.start < m.index && blockHolds(enclosing(x.start), m.index)).pop();
    if (!d || d.keyword !== "const" || d.end === -1 || declCount(F, m.index) !== 1) continue;
    const value = src.slice(d.at, d.end).trim();
    const bEsc = escapeRegExp(B);
    const viaResolve = new RegExp(String.raw`^(?:path\s*\.\s*)?resolve\s*\(\s*${bEsc}\s*[,)]`).exec(value);
    const viaJoin = new RegExp(String.raw`^(?:path\s*\.\s*)?normalize\s*\(\s*(?:path\s*\.\s*)?join\s*\(\s*${bEsc}\s*,`).exec(value);
    const bound = (fn) => (value.startsWith("path") ? pathBound : pathFns.get(fn) === fn);
    if (!(viaResolve && bound("resolve")) && !(viaJoin && bound("normalize") && (/^(?:path\s*\.\s*)?normalize\s*\(\s*path/.test(value) ? pathBound : pathFns.get("join") === "join"))) continue;
    if (!isNumberCallShape(code.slice(d.at, d.end).trim())) continue;
    // The base: one const declaration visible here, never written.
    const bd = (declsByName.get(B) || []).filter((x) => x.start < m.index && blockHolds(enclosing(x.start), m.index)).pop();
    if (!bd || bd.keyword !== "const" || bd.end === -1 || declCount(B, m.index) !== 1) continue;
    // The base is one call to node:path's resolve, join, normalize or dirname (never "" or a value
    // from elsewhere), and no parameter, catch or pattern rebinds its name (PR 360 review 2, item 3).
    const bv = src.slice(bd.at, bd.end).trim();
    const bCall = /^(path\s*\.\s*)?(resolve|join|normalize|dirname)\s*\(/.exec(bv);
    if (!bCall || !(bCall[1] ? pathBound : pathFns.get(bCall[2]) === bCall[2]) || !isNumberCallShape(code.slice(bd.at, bd.end).trim())) continue;
    if (!baseBindings.has(B)) baseBindings.set(B, (mentionsOf.get(B) || []).some((p) => spend(LIST_BACK) && isBinding(p, B)));
    if (baseBindings.get(B) || work > limit) continue;
    narrowed.set(F, { kind: m[1] !== undefined ? "contained-or-root" : "contained", from: end, decl: d, guard: { start: m.index, end, base: B }, scope: gb, base: B, viaJoin: Boolean(viaJoin) && !viaResolve });
    for (const p of mentionsOf.get(F) || []) if (p > m.index && p < close) account(F, p);
  }

  // 2c. Regex captures (PR 360): `const M = /^\/api\/([a-z-]+)$/.exec(x)` or `x.match(/^…$/)`, an
  // anchored regex with no flags. `M[k]` is narrowed (for paths only) when group k is exactly one
  // non-empty character class with no ".", "/", "\" or "%". Every other use of M is checked when
  // a sink reads it (captureAccounted).
  for (const d of decls) {
    if (d.keyword !== "const" || d.end === -1) continue;
    const value = src.slice(d.at, d.end).trim();
    const vcode = code.slice(d.at, d.end).trim();
    // `/re/.exec(x)` only: `o.match(/re/)` can be any object's method (PR 360 review, C5).
    const m = CAPTURE_EXEC.exec(value);
    if (!m || !isNumberCallShape(vcode)) continue;
    const groups = safeCaptureGroups(m[1]);
    if (!groups || !groups.size || declCount(d.name, d.end) !== 1) continue;
    narrowed.set(d.name, { kind: "capture", groups, from: d.end, decl: d });
  }

  // 3. aliases: `const A = NAME;` after NAME's narrowing, in its scope. Repeated so chains resolve.
  for (let round = 0; round < 4; round++) {
    let added = false;
    for (const d of decls) {
      if (d.keyword !== "const" || d.end === -1 || narrowed.has(d.name)) continue;
      const value = src.slice(d.at, d.end).trim().replace(/(?<=[\w$)])\sas\s[A-Za-z_$][\w$]*$/, "");
      const inner = /^(?:String\s*\(\s*([A-Za-z_$][\w$]*)\s*\)|([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*\.\s*data)$/.exec(value);
      const from = inner && (inner[1] || inner[2] || inner[3]);
      if (!from) {
        // `const p = "/var/data/" + name`: literals joined to names that hold fixed values is
        // again one of fixed values (set). Every name in it must be narrowed that way already.
        const cat = concatOfFixed(src, code, d, narrowed, enclosing, blockHolds);
        if (cat) {
          for (const u of cat) account(u.name, u.pos);
          narrowed.set(d.name, { kind: "set", from: d.end, decl: d, scope: narrowed.get(cat[0].name).scope, viaMany: [...new Set(cat.map((u) => u.name))] });
          added = true;
        }
        continue;
      }
      const n = from && narrowed.get(from);
      // A regex match array, or a path checked against a folder, is never aliased: an alias would
      // leave behind the base and the join rule that the sink must check (review 3, item 2).
      // (The literal-base form, `path.resolve("/base", x)`, has neither and may be aliased.)
      if (n && (n.kind === "capture" || n.kind === "contained-or-root" || n.base !== undefined || n.viaJoin)) continue;
      // A zod result is read only as `.data`; anything else is read only whole.
      if (n && Boolean(inner[3]) !== Boolean(n.zod)) continue;
      if (!n || d.start < n.from || (n.scope !== undefined && !blockHolds(n.scope, d.start))) continue;
      if (!blockHolds(enclosing(n.decl.start), d.start)) continue;
      const at = src.indexOf(from, d.at);
      account(from, at);
      narrowed.set(d.name, { kind: n.kind, chars: n.chars, nonEmpty: n.nonEmpty, from: d.end, decl: d, scope: n.scope, via: from });
      added = true;
    }
    if (!added) break;
  }

  /**
   * Is the sink's code argument (`text`, starting at `start` in the file) a
   * constant once narrowed names are read as their fixed values? `sink` says
   * which kinds count: "eval" takes choice, number and set; "shell" also charset.
   * Returns the narrowed names it used ([] for a plain constant), or null.
   */
  const constantArg = (text, start, sink, sinkAt, taints = null) => {
    if (!narrowed.size || work > limit || !spend(text.length)) return null;
    const okKinds = SINK_KINDS[sink];
    let rest = "";
    let last = 0;
    const used = [];
    let skipTo = -1;
    for (const m of text.matchAll(IDENT)) {
      if (m.index < skipTo) continue;
      const n = narrowed.get(m[0]);
      if (!n || expr[start + m.index] !== src[start + m.index]) continue;
      if (n.kind === "capture") {
        // Only `M[k]` for a safe group k, only at a path, after the match, in its block, same function.
        const idx = /^\s*\[\s*(\d+)\s*\]/.exec(text.slice(m.index + m[0].length, m.index + m[0].length + 40));
        if (!isPathSink(sink) || !idx || !n.groups.has(Number(idx[1])) || sinkAt < n.from) return null;
        const declBlock = enclosing(n.decl.start);
        if (!blockHolds(declBlock, sinkAt) || !sameFunction(declBlock, sinkAt)) return null;
        used.push({ name: m[0], pos: start + m.index, end: m.index + m[0].length + idx[0].length });
        rest += text.slice(last, m.index) + "0";
        last = m.index + m[0].length + idx[0].length;
        skipTo = last;
        continue;
      }
      if (!okKinds.has(n.kind) || n.zod) return null;
      if (sinkAt < n.from) return null;
      const declBlock = enclosing(n.decl.start);
      if (!blockHolds(declBlock, sinkAt)) return null;
      if (n.scope !== undefined && !blockHolds(n.scope, sinkAt)) return null;
      // No function between the narrowing and the sink: a function declaration is
      // hoisted and can run before the guard (blind review B4).
      if (!sameFunction(n.scope !== undefined ? n.scope : declBlock, sinkAt)) return null;
      // A character class narrows a shell command only as a later argument (the program
      // is a literal), and only without blanks, "-", ".", "/" or "\\": else the value
      // picks the program, its options or a path (blind review B5).
      if (n.kind === "charset" && sink === "shell" && !(shellArgumentChars(n.chars) && /^\s*(?:'[^'\s\\][^'\\]*'|"[^"\s\\][^"\\]*"|`[^`\s\\$][^`\\$]*`)\s*\+/.test(text))) return null;
      // SQL: only inside quotes the class can't close: "… = '" + v + "'" (no quote or backslash in the class).
      // A path: no dot, slash or backslash, so no "..", no absolute path.
      if (n.kind === "charset" && isPathSink(sink) && !(pathChars(n.chars) && n.nonEmpty)) return null;
      // A folder check with a non-literal base: the base must hold no request data at the sink,
      // and a value that may be the base itself is used whole (`${f}.html` next to the folder is
      // outside it).
      if (n.base !== undefined && (!taints || taints(n.base) || !cleanConst(n.base, taints))) return null;
      // A checked path is used whole: `join(f, "../..")` or `f + "/.."` leaves the folder (review 2, item 5).
      if ((n.kind === "contained" || n.kind === "contained-or-root") && text.trim() !== m[0]) return null;
      // normalize(join(base, "/")) is the folder with a trailing "/", and passes the check: not for rm (item 2).
      if (n.viaJoin && sink === "path-rm") return null;
      used.push({ name: m[0], pos: start + m.index, end: m.index + m[0].length });
      rest += text.slice(last, m.index) + "0";
      last = m.index + m[0].length;
    }
    rest += text.slice(last);
    if (!onlyConstantTokens(rest)) {
      // A path may also join narrowed values to untraced folders (`join(SITE, "api", \`${m[1]}.mjs\`)`):
      // each narrowed use must be a direct operand (of "+", a template "${}", or node:path's join,
      // resolve or normalize, read by hand below), and what is left carries no request data.
      // The rest is read with strings blanked (expr): `"api"` in a literal is not the name `api`.
      let restExpr = "", at = 0;
      for (const u of used) { restExpr += expr.slice(start + at, u.pos) + "0"; at = u.end; }
      restExpr += expr.slice(start + at, start + text.length);
      const isPathCallee = (name) => ["join", "resolve", "normalize"].includes(pathFns.get(name)) || (pathBound && /^path\.(?:join|resolve|normalize)$/.test(name));
      if (!isPathSink(sink) || !taints || !used.length || taints(restExpr)
        || !pathArgOk(text, used.map((u) => [u.pos - start, u.end]), (name) => cleanConst(name, taints), isPathCallee)) return null;
    }
    // Every mention of each used name, in the whole file, is explained.
    for (const u of used) account(u.name, u.pos);
    for (const u of used) if (!allAccounted(u.name, new Set())) return null;
    if (work > limit) return null;
    return used.map((u) => u.name);
  };

  // Each mention of a narrowed name is its declaration, the guard's argument,
  // an alias's value, a sink argument (accounted when read), or for a guarded
  // `let`, a plain write before the guard. Anything else, before or after the
  // guard (a parameter of the same name, a call that could change it, a
  // property read, an alias taken before the guard), voids the narrowing.
  // Every mention of a match array M in its block: its declaration, a sink's `M[k]` (accounted),
  // a read `M[k]` not written to, or a truthiness test (`M &&`, `!M`, `if (M)`). A call it is passed
  // to, a write `M[k] = …` or anything else could change what M[k] holds: void.
  /**
   * Is the mention at p a binding of a new value under that name: an arrow parameter (`name =>`,
   * `(a, name) =>`), a function, method or catch parameter, or inside "[" or "{" (a pattern; an
   * object or array literal reads as one too, which only keeps a finding)? Bounded; unread is yes.
   */
  function isBinding(p, name) {
    if (/^\s*=>/.test(expr.slice(p + name.length, p + name.length + 20))) return true;
    let depth = 0;
    for (let k = p - 1; k >= 0 && p - k < LIST_BACK; k--) {
      const c = expr[k];
      if (c === ")" || c === "]" || c === "}") depth++;
      else if (c === "(" || c === "[" || c === "{") {
        if (depth > 0) { depth--; continue; }
        if (c === "{" && expr[k - 1] === "$") return false; // a template field
        // A block's "{" (a function body, if, else, try…): the mention sits in a statement there.
        if (c === "{") return isObjectLiteral(code, k);
        if (c !== "(") return true;
        const close = pairOf(k);
        if (close === -1) return true;
        const head = expr.slice(Math.max(0, k - 40), k).trimEnd();
        let w = head.length;
        while (w > 0 && /[\w$]/.test(head[w - 1])) w--;
        const word = head.slice(w);
        const after = expr.slice(close + 1, close + 40).trimStart();
        // `catch (…)`, `function name(…)`, `(…) =>`, or `name(…) {` (a method) unless the word is
        // if, for, while, switch or with.
        if (word === "catch" || word === "function" || /\bfunction\s+$/.test(head.slice(0, w))) return true;
        if (after.startsWith("=>")) return true;
        if (after.startsWith("{")) return !CONTROL_WORDS.has(word);
        return false;
      } else if (depth === 0 && c === ";") return false; // a statement's end: no bracket around it
      // No stop at a line break: `[x,\n m[1],\n] = …` and `(\n file\n) =>` span lines (review 3).
    }
    return p - LIST_BACK >= 0;
  }

  // Read once per name: every sink use `M[k]` passes the read rule too, so the answer doesn't
  // depend on which sink asks (once per sink was sinks x mentions).
  const captureMemo = new Map();
  const captureAccounted = (name, n) => {
    if (!captureMemo.has(name)) captureMemo.set(name, captureAccountedOnce(name, n));
    return captureMemo.get(name);
  };
  const captureAccountedOnce = (name, n) => {
    const ok = new Set();
    const scope = enclosing(n.decl.start);
    if (declsIn(name, scope) !== 1) return false;
    // `...m` (a spread or a rest target, `[...m[1]] = …`) is not a mention to the name pattern: void.
    if (spend(expr.length) && new RegExp(String.raw`\.\.\.\s*${escapeRegExp(name)}(?![\w$])`).test(expr)) return false;
    for (const p of mentionsOf.get(name) || []) {
      if (!blockHolds(scope, p) || p === n.decl.nameAt || ok.has(p)) continue;
      if (!spend(64 + LIST_BACK)) return false;
      // Read on src, which keeps a template field's "${" and "}" (expr blanks them).
      const after = src.slice(p + name.length, p + name.length + 60);
      const before = src.slice(Math.max(0, p - 40), p);
      if (indexRead(after, before) && !/\bdelete\s*$/.test(before) && !insideListLiteral(expr, p, code)) continue;
      if (/^\s*(?:&&(?!=)|\|\|(?!=)|\?(?![.?=]))/.test(after)) continue;
      if (/!\s*$/.test(before) && !/!=\s*$/.test(before)) continue;
      if (/^\s*\)/.test(after) && ifTestBefore(before)) continue;
      return false;
    }
    return true;
  };

  // No block from the sink up to `scope` is a function body (control flow and object literals are fine).
  const sameFunction = (scope, at) => {
    for (let b = enclosing(at); b && b !== scope; b = enclosing(b.open)) {
      if (!isControlBlock(code, b.open, opener) && !isObjectLiteral(code, b.open)) return false;
    }
    return true;
  };

  const allAccounted = (name, seen) => {
    if (seen.has(name)) return true;
    seen.add(name);
    const n = narrowed.get(name);
    if (!n) return false;
    if (n.kind === "capture") return captureAccounted(name, n);
    if (n.kind === "contained" || n.kind === "contained-or-root") {
      if (!containedMemo.has(name)) containedMemo.set(name, containedAccounted(name, n));
      return containedMemo.get(name);
    }
    const ok = accounted.get(name) || new Set();
    const scope = enclosing(n.decl.start);
    if (!spend((mentionsOf.get(name) || []).length)) return false;
    // A second declaration in the same block shadows part of it: void.
    if (declsIn(name, scope) !== 1) return false;
    for (const p of mentionsOf.get(name) || []) {
      if (!blockHolds(scope, p)) continue;
      if (ok.has(p) || p === n.decl.nameAt) continue;
      return false;
    }
    if (n.via && !allAccounted(n.via, seen)) return false;
    if (n.viaMany) for (const v of n.viaMany) if (!allAccounted(v, seen)) return false;
    return true;
  };
  // A path from resolve() or normalize() in a const can't change, but a parameter, a catch binding
  // or a pattern of the same name is a different value (review 2, item 1): every mention in its
  // block is checked, once per name.
  const containedMemo = new Map();
  const containedAccounted = (name, n) => {
    const scope = enclosing(n.decl.start);
    if (declsIn(name, scope) !== 1) return false;
    for (const p of mentionsOf.get(name) || []) {
      if (!blockHolds(scope, p) || p === n.decl.nameAt) continue;
      if (!spend(64 + LIST_BACK) || isBinding(p, name)) return false;
    }
    return true;
  };

  return { constantArg, narrowed };
}

/**
 * The names in a declaration's value, if the value is literals and `+` joining names that
 * hold fixed values (set, choice, number) narrowed before it and in scope; else null.
 */
function concatOfFixed(src, code, d, narrowed, enclosing, blockHolds) {
  if (d.end === -1) return null;
  const text = src.slice(d.at, d.end);
  if (!text.includes("+")) return null;
  let rest = "", last = 0;
  const used = [];
  for (const m of text.matchAll(IDENT)) {
    if (code[d.at + m.index] !== src[d.at + m.index]) continue;
    const n = narrowed.get(m[0]);
    if (!n || !["set", "choice", "number"].includes(n.kind) || n.zod || d.start < n.from) return null;
    if (!blockHolds(enclosing(n.decl.start), d.start) || (n.scope !== undefined && !blockHolds(n.scope, d.start))) return null;
    used.push({ name: m[0], pos: d.at + m.index });
    rest += text.slice(last, m.index) + "0";
    last = m.index + m[0].length;
  }
  rest += text.slice(last);
  return used.length && onlyConstantTokens(rest) ? used : null;
}

// `if (f !== base && !f.startsWith(base + sep))` or `if (!f.startsWith(base + "/"))`: groups 1, 2 the
// optional `f !== base`, 3 the checked name, 4 the base, 5 a separator name (sep, path.sep).
const BASE_GUARD = /(?<![\w$.])if\s*\(\s*(?:([A-Za-z_$][\w$]*)\s*!==\s*([A-Za-z_$][\w$]*)\s*&&\s*)?!\s*([A-Za-z_$][\w$]*)\s*\.\s*startsWith\s*\(\s*([A-Za-z_$][\w$]*)\s*\+\s*(?:(sep|path\s*\.\s*sep)|"\/"|'\/')\s*\)\s*\)/g;

// `/re/.exec(x)` and `x.match(/re/)`, no flags (the "/" is right before ".exec" or ")").
const CAPTURE_EXEC = /^\/((?:[^/\\\n[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+)\/\s*\.\s*exec\s*\(/;
// Names of request objects: a const whose value names one is not a clean folder.
const REQUEST_WORDS = new Set(["req", "request", "ctx", "event", "params", "query", "body", "headers", "cookies", "searchParams", "formData"]);

/**
 * The capture groups of an anchored regex source (`^…$`, the "$" not escaped) that are exactly
 * one non-empty character class a path can't use to leave its folder: no ".", "/", "\" or "%".
 * Returns a Set of their numbers (named groups count, as in JavaScript), or null if the source is
 * not anchored or can't be read. Read by hand: escapes and classes skipped, groups paired.
 */
export function safeCaptureGroups(source) {
  if (!source.startsWith("^") || !source.endsWith("$")) return null;
  let bs = 0;
  for (let k = source.length - 2; k >= 0 && source[k] === "\\"; k--) bs++;
  if (bs % 2) return null; // "\$" at the end: not an anchor
  const out = new Set();
  const stack = [];
  let count = 0;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === "\\") { i++; continue; }
    if (c === "[") {
      i++;
      while (i < source.length && source[i] !== "]") { if (source[i] === "\\") i++; i++; }
      continue;
    }
    if (c === "(") {
      let bodyStart = i + 1;
      let capturing = source[i + 1] !== "?";
      if (source.startsWith("?<", i + 1) && source[i + 3] !== "=" && source[i + 3] !== "!") {
        const close = source.indexOf(">", i);
        if (close === -1) return null;
        capturing = true;
        bodyStart = close + 1;
      }
      stack.push({ capturing, bodyStart, n: capturing ? ++count : 0 });
      continue;
    }
    if (c === ")") {
      const g = stack.pop();
      if (!g) return null;
      if (!g.capturing) continue;
      const cls = /^\[([^\]^][^\]]*)\](?:\+|\{[1-9]\d*(?:,\d*)?\})$/.exec(source.slice(g.bodyStart, i));
      const chars = cls && classChars(cls[1]);
      if (chars && pathChars(chars)) out.add(g.n);
    }
  }
  return stack.length ? null : out;
}

/**
 * The whole argument is built only from string literals, numbers, templates, `+`, node:path's
 * join/resolve/normalize calls, clean consts and the narrowed uses (ranges in `text`), each use a
 * whole operand (of "+", a template "${…}", or a path call's argument). Any other call, member,
 * tag, bracket or operator rejects it: `decodeURIComponent(m[1])`, `join(a, m[1]).replaceAll(…)`,
 * `req["query"]` (PR 360 review, C2, C3). Read by hand, one pass.
 */
function pathArgOk(text, ranges, isOkIdent, isPathCallee) {
  const stack = [];
  const sorted = [...ranges].sort((a, b) => a[0] - b[0]);
  let r = 0;
  const isId = (c) => c !== undefined && /[\w$]/.test(c);
  const prevSig = (i) => { let k = i - 1; while (k >= 0 && /\s/.test(text[k])) k--; return k; };
  for (let i = 0; i < text.length; i++) {
    const top = stack[stack.length - 1];
    if (top?.tpl) {
      const c = text[i];
      if (c === "\\") { i++; continue; }
      if (c === "`") { stack.pop(); continue; }
      if (c === "$" && text[i + 1] === "{") { stack.push({ expr: true }); i++; }
      continue;
    }
    if (r < sorted.length && i === sorted[r][0]) {
      const pk = prevSig(i);
      let nk = sorted[r][1];
      while (nk < text.length && /\s/.test(text[nk])) nk++;
      const prev = pk >= 0 ? text[pk] : "";
      const next = nk < text.length ? text[nk] : "";
      const prevOk = prev === "" || prev === "+" || (prev === "," && top?.call) || (prev === "(" && top?.call) || (prev === "{" && top?.expr);
      const nextOk = next === "" || next === "+" || (next === "," && top?.call) || (next === ")" && top?.call) || (next === "}" && top?.expr);
      if (!prevOk || !nextOk) return false;
      i = sorted[r][1] - 1;
      r++;
      continue;
    }
    const c = text[i];
    if (/\s/.test(c) || c === "+" && text[i + 1] !== "+" && text[i + 1] !== "=") continue;
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== c) { if (text[j] === "\\") j++; j++; }
      i = j;
      continue;
    }
    if (c === "`") {
      const pk = prevSig(i);
      if (pk >= 0 && (isId(text[pk]) || text[pk] === ")" || text[pk] === "]")) return false; // a tag
      stack.push({ tpl: true });
      continue;
    }
    if (/[0-9]/.test(c) && !isId(text[i - 1])) { while (i + 1 < text.length && /[0-9.]/.test(text[i + 1])) i++; continue; }
    if (/[A-Za-z_$]/.test(c) && !isId(text[i - 1])) {
      let j = i;
      while (j < text.length && isId(text[j])) j++;
      let name = text.slice(i, j);
      // `path.join` and the like: a dot only as part of a path callee.
      let k = j;
      while (k < text.length && /\s/.test(text[k])) k++;
      if (text[k] === ".") {
        k++;
        while (k < text.length && /\s/.test(text[k])) k++;
        let e = k;
        while (e < text.length && isId(text[e])) e++;
        name += "." + text.slice(k, e);
        j = e;
        k = e;
        while (k < text.length && /\s/.test(text[k])) k++;
      }
      if (text[k] === "(") {
        if (!isPathCallee(name)) return false;
        stack.push({ call: true });
        i = k;
        continue;
      }
      if (name.includes(".") || !isOkIdent(name)) return false;
      i = j - 1;
      continue;
    }
    if (c === "," && top?.call) continue;
    if (c === ")" && top?.call) { stack.pop(); continue; }
    if (c === "}" && top?.expr) { stack.pop(); continue; }
    return false;
  }
  return r === sorted.length && stack.length === 0;
}

/** Does `before` end in `if (` or `while (`, with an optional "!": the name is the whole test. */
function ifTestBefore(before) {
  let t = before.trimEnd();
  if (t.endsWith("!")) t = t.slice(0, -1).trimEnd();
  if (!t.endsWith("(")) return false;
  t = t.slice(0, -1).trimEnd();
  return /(?:^|[^\w$.])(?:if|while)$/.test(t);
}

/**
 * After a name, `[digits]` read and nothing else: what follows is one of ) , ; + . (a member),
 * a comparison, && || ?? ? (none of them as an assignment), a template's "}" or the line end, and
 * what comes before is not "[", "{", ":", "..." or ++/-- (patterns, spreads, updates). `&&=`,
 * `[m[1]] = …`, `({a: m[1]} = …)` and `for (m[1] of …)` are writes (PR 360 review, C1).
 */
function indexRead(after, before = "") {
  const m = /^\s*\[\s*\d+\s*\]/.exec(after);
  if (!m) return false;
  const rest = after.slice(m[0].length).trimStart();
  const b = before.trimEnd();
  // A whole template field `${m[1]}` first: its "{" is not an object pattern's.
  if (b.endsWith("${")) return rest.startsWith("}");
  // A grouping paren, `(m[1]) = …`, `[(m[1])] = …`, `for ((m[1]) of …)`: a write target may hide in
  // one, so only a call's paren (after a name, ")" or "]") counts as a read (review 4).
  if (b.endsWith("(")) {
    const bb = b.slice(0, -1).trimEnd();
    let w = bb.length;
    while (w > 0 && /[\w$]/.test(bb[w - 1])) w--;
    const word = bb.slice(w);
    // A call is `name(` (not a keyword such as if or else) or `](`; `) (`, `if (m) (m[1]) = …`, is not.
    if (!(word && !GROUP_WORDS.has(word)) && !bb.endsWith("]")) return false;
  }
  if (rest.startsWith("}")) return false;
  if (/(?:[[{:]|\.\.\.|\+\+|--)$/.test(b)) return false;
  return rest === "" || /^(?:[),;\n]|\+(?![+=])|\.\s*[A-Za-z_$]|[=!]==?|&&(?!=)|\|\|(?!=)|\?\?(?!=)|\?(?![?.=]))/.test(rest);
}

// Words before a "(" that make it a grouping (or a control head), not a call.
const GROUP_WORDS = new Set(["if", "else", "do", "return", "typeof", "void", "delete", "in", "of", "case", "await", "yield", "throw", "new", "instanceof", "while", "for", "switch", "with", "catch", "default"]);

/** Is position p directly inside a "[" or "{" (an array or object literal, or a pattern)? Bounded; unread means yes. */
function insideListLiteral(text, p, code = text) {
  let depth = 0;
  for (let k = p - 1; k >= 0 && p - k < LIST_BACK; k--) {
    const c = text[k];
    if (c === ")" || c === "]" || c === "}") depth++;
    else if (c === "(" || c === "[" || c === "{") {
      if (depth > 0) { depth--; continue; }
      if (c === "(") return false;
      if (c === "{") return text[k - 1] !== "$" && isObjectLiteral(code, k);
      return true;
    } else if (depth === 0 && c === ";") return false;
    // No stop at a line break: a pattern may span lines (review 3).
  }
  return p >= LIST_BACK;
}
// How far back insideListLiteral reads (and what each read is charged): past it, "yes" (fail closed).
const LIST_BACK = 400;


/** Shell-argument-safe: no blank, "-", ".", "/" or backslash (with SHELL_META already out). */
function shellArgumentChars(chars) {
  if (!chars) return false;
  for (const c of chars) if (/\s/.test(c) || c === "-" || c === "." || c === "/" || c === "\\") return false;
  return true;
}

/** The characters of a `^[class]+$` regex source, or null. */
export function charsetOf(source) {
  const cls = /^\^\[([^\]^][^\]]*)\](?:\+|\*|\{\d+(?:,\d*)?\})\$$/.exec(source);
  return cls ? classChars(cls[1]) : null;
}

/** Is `z` (or `prefix.z`) zod, imported in this file under that name? */
function zodBound(src, rawPrefix) {
  const mod = String.raw`["'](?:zod|zod/v[34])["']`;
  const prefix = rawPrefix && escapeRegExp(rawPrefix);
  if (prefix) {
    return new RegExp(String.raw`\bconst\s+${prefix}\s*=\s*require\s*\(\s*${mod}\s*\)|\bimport\s+\*\s+as\s+${prefix}\s+from\s*${mod}`).test(src);
  }
  return new RegExp(String.raw`\bimport\s*\{\s*z\s*\}\s*from\s*${mod}|\bconst\s*\{\s*z\s*\}\s*=\s*require\s*\(\s*${mod}\s*\)|\bimport\s+(?:\*\s+as\s+)?z\s+from\s*${mod}`).test(src);
}

// Which narrowings count at which sink.
const SINK_KINDS = {
  eval: new Set(["choice", "number", "set"]),
  // No character class at a shell: a prefix like "cd /x && ", "sudo " or "$(" lets one plain
  // word pick the program (blind review round 3, H2).
  shell: new Set(["choice", "number", "set"]),
  // SQL: fixed values and numbers only. Classes inside quotes and pg's escape calls were
  // dropped after two reviews found quoting cases they got wrong (round 3 and its fixes).
  sql: new Set(["choice", "number", "set"]),
  path: new Set(["choice", "number", "set", "charset", "contained", "contained-or-root", "capture"]),
  // Calls that remove or overwrite (rm, unlink, rmdir, truncate…): a guard that lets the base
  // folder itself through (`f !== base && …`) does not narrow them.
  "path-rm": new Set(["choice", "number", "set", "charset", "contained", "capture"]),
};
const isPathSink = (sink) => sink === "path" || sink === "path-rm";

function pathChars(chars) {
  if (!chars) return false;
  for (const c of chars) if (c === "." || c === "/" || c === "\\" || c === "%") return false;
  return true;
}

/**
 * A string as a literal piece of a RegExp source: every metacharacter and the backslash escaped.
 * Every pattern built from a name read in the scanned file goes through this (CodeQL, PR 360).
 */
export function escapeRegExp(text) {
  return String(text).replace(/[\\^$.*+?()[\]{}|/-]/g, "\\$&");
}

const rank = (k) => ({ set: 0, choice: 0, number: 0, charset: 1, textclass: 2 })[k] ?? 3;

/** Where the statement that starts at `at` ends (its ";" at depth 0), or -1: past VALUE_MAX, or a line break first. */
function statementEnd(code, at) {
  let depth = 0;
  for (let i = at; i < code.length && i - at <= VALUE_MAX; i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (--depth < 0) return i; }
    else if (c === ";" && depth === 0) return i;
    // A line break is not an end: the next line may go on with `+`, `||`, `?` or `.`
    // (no automatic semicolon there, blind review round 1, B1). Unterminated: not read.
    else if (c === "\n" && depth === 0) return -1;
  }
  return -1;
}

/** Only literals, numbers, `+`, parentheses and `String`, after narrowed names became `0`? Templates may hold `${0}`. */
function onlyConstantTokens(text) {
  const t = text
    .replace(new RegExp(STR_LIT, "g"), " ")
    .replace(/`(?:[^`$\\]|\\.|\$\{\s*0\s*\}|\$(?!\{))*`/g, " ")
    .replace(/(?<![\w$.])String(?=\s*\()/g, " ")
    .replace(/(?<![\w$.])\d+(?:\.\d+)?/g, " ")
    .replace(/[()+\s]/g, "");
  return t === "";
}

/** `<cond> ? LIT : LIT`, with no other top-level `?`, comma or assignment in the condition. */
const CHOICE_TAIL = new RegExp(String.raw`\?\s*(?:${LIT})\s*:\s*(?:${LIT})$`, "y");
function isChoice(value, vcode) {
  // The ternary's "?": the first top-level "?" that is not `?.` or `??` (strings are masked in vcode).
  let q = -1, d = 0;
  for (let i = 0; i < vcode.length; i++) {
    const c = vcode[i];
    if (c === "(" || c === "[" || c === "{") d++;
    else if (c === ")" || c === "]" || c === "}") d--;
    else if (c === "?" && d === 0) {
      if (vcode[i + 1] === "." || vcode[i + 1] === "?") { i++; continue; }
      q = i; break;
    }
  }
  if (q === -1) return false;
  CHOICE_TAIL.lastIndex = q;
  if (!CHOICE_TAIL.test(value)) return false;
  const cond = vcode.slice(0, q);
  if (!cond.trim()) return false;
  let depth = 0;
  for (let i = 0; i < cond.length; i++) {
    const c = cond[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (--depth < 0) return false; }
    else if (depth === 0) {
      if (c === "?" && cond[i + 1] !== "." && cond[i + 1] !== "?" && cond[i - 1] !== "?") return false;
      if (c === ",") return false;
      if (c === "=" && cond[i + 1] !== "=" && cond[i - 1] !== "=" && cond[i - 1] !== "!" && cond[i - 1] !== "<" && cond[i - 1] !== ">" && cond[i + 1] !== ">") return false;
    }
  }
  return depth === 0;
}

const ONE_LITERAL = new RegExp(String.raw`^\s*(?:${STR_LIT})\s*$`);
/** `new Set([ "a", "b" ])`: string literals only, read by hand (split on commas, each part one literal). */
function setOfLiterals(value) {
  const m = /^new\s+Set\s*\(\s*\[/.exec(value);
  if (!m || !value.endsWith("])")) return false;
  const inner = value.slice(m[0].length, -2).trimEnd();
  const parts = inner.split(",");
  if (parts.length && !parts[parts.length - 1].trim()) parts.pop();
  return parts.length > 0 && parts.every((p) => ONE_LITERAL.test(p) && !p.includes(","));
}

/** The whole value is one call: `name(…)` with its ")" last (shape only). */
function isNumberCallShape(vcode) {
  const open = vcode.indexOf("(");
  if (open === -1) return false;
  let depth = 0;
  for (let i = open; i < vcode.length; i++) {
    const c = vcode[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (--depth === 0) return i === vcode.length - 1; }
  }
  return false;
}

/** The whole value is one call to a function that always returns a number. */
function isNumberCall(value, vcode) {
  const m = NUMBER_CALL.exec(value);
  if (!m) return false;
  const open = m[0].length - 1;
  let depth = 0;
  for (let i = open; i < vcode.length; i++) {
    const c = vcode[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (--depth === 0) return i === vcode.length - 1; }
  }
  return false;
}

/** Is the mention at p a declaration of name: `const|let|var name`, or inside `const [ … ]` / `const { … }` before its "="? */
function isDeclaration(src, code, p, name) {
  const before = code.slice(Math.max(0, p - 200), p);
  const trimmed = before.trimEnd();
  if (trimmed.length < before.length && /(?<![\w$.])(?:const|let|var)$/.test(trimmed)) return true;
  return Boolean(destructuringKeyword(before)) && /^\s*[,\]}:]/.test(code.slice(p + name.length, p + name.length + 50));
}

/** In `before` (text up to a name): the `const|let|var [`/`{` the name sits in, with no "=", ";" or line end after it. Linear. */
function destructuringKeyword(before) {
  const cut = Math.max(before.lastIndexOf("="), before.lastIndexOf(";"), before.lastIndexOf("\n"));
  const tail = before.slice(cut + 1);
  let last = null;
  for (const m of tail.matchAll(/(?<![\w$.])(const|let|var)\s*[[{]/g)) last = m;
  return last;
}

/** A declaration found by destructuring: `const [data] = …`, `const { data } = …`. */
function bindingDecl(src, code, mentions, name, until, enclosing) {
  for (const p of [...mentions].reverse()) {
    if (p >= until) continue;
    if (!isDeclaration(src, code, p, name)) continue;
    const b = enclosing(p);
    if (b && !(b.open < until && b.close > until)) continue;
    const before = code.slice(Math.max(0, p - 200), p);
    const plainKw = /(?<![\w$.])(const|let|var)$/.exec(before.trimEnd());
    const kw = plainKw || destructuringKeyword(before);
    if (!kw) return null;
    const cut = plainKw ? 0 : Math.max(before.lastIndexOf("="), before.lastIndexOf(";"), before.lastIndexOf("\n")) + 1;
    return { keyword: kw[1], name, nameAt: p, start: p - before.length + cut + kw.index, end: p };
  }
  return null;
}

/** Is the mention at p written to (`=`, `+=`, `++`, a destructuring or for-of target)? */
function isWriteAt(src, code, p, name) {
  const after = code.slice(p + name.length, p + name.length + 8);
  if (/^\s*(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?![=>])/.test(after)) return true;
  if (/^\s*(?:\+\+|--)/.test(after) || /(?:\+\+|--)\s*$/.test(code.slice(Math.max(0, p - 4), p))) return true;
  if (/^\s+(?:of|in)\b/.test(code.slice(p + name.length, p + name.length + 6))) return true;
  // Inside [ ] or { } that is assigned to.
  const lead = code.slice(Math.max(0, p - 40), p).trim();
  if (/[[{,:]$|\.\.\.$/.test(lead)) {
    const tail = code.slice(p, p + 400);
    if (/^[^;\n]*?[\]}]\s*=(?![=>])/.test(tail)) return true;
  }
  return false;
}

/**
 * A guarded `let`: every write is a plain `name = …` statement before the
 * guard, in the guard's block or in try, catch, if, else or switch blocks
 * inside it (no function between), and nothing writes it after the guard.
 */
function letWritesBefore(src, code, mentions, name, decl, g, enclosing, opener) {
  const guardBlock = enclosing(g.start);
  // No function, class or object between the declaration and the guard: a
  // closure there could write the name after the guard has run.
  const between = code.slice(decl.nameAt, g.start);
  if (/=>|\bfunction\b|\bclass\b|\bget\b|\bset\b/.test(between)) return null;
  for (let i = between.indexOf("{"); i !== -1; i = between.indexOf("{", i + 1)) {
    if (!isControlBlock(code, decl.nameAt + i, opener)) return null;
  }
  const writes = [];
  for (const p of mentions) {
    if (p === decl.nameAt) continue;
    if (!isWriteAt(src, code, p, name)) continue;
    if (p > g.start) return null;
    if (p < decl.nameAt) return null;
    // A plain write at a statement start.
    const lead = code.slice(Math.max(0, p - 40), p);
    if (!(lead.trimEnd() === "" || /[;{}:\n]$/.test(lead.trimEnd())) || !/^\s*=(?![=>])/.test(code.slice(p + name.length, p + name.length + 4))) return null;
    // Every block between the write and the guard's block is control flow, not a function.
    for (let b = enclosing(p); b && b !== guardBlock; b = enclosing(b.open)) {
      if (!isControlBlock(code, b.open, opener)) return null;
    }
    if (guardBlock && !(guardBlock.open < p && guardBlock.close > p)) return null;
    writes.push(p);
  }
  return writes;
}

/** Is the "{" at i an object literal: after "(", ",", "=", ":", "[", "?", "{" or `return`? Anything else counts as a function. */
function isObjectLiteral(code, i) {
  let k = i - 1;
  while (k >= 0 && i - k < 400 && /\s/.test(code[k])) k--;
  const c = code[k];
  // After "...": a rest or spread pattern, `...{ 0: x }` (review 4).
  if (c === "(" || c === "," || c === "[" || c === "?" || c === "{" || c === ".") return true;
  if (c === "=" && code[k - 1] !== "=" && code[k - 1] !== ">" && code[k + 1] !== ">") return code[k - 1] !== "=";
  if (c === ":") return !/\b(?:case\b[^;{}]{0,200}|default\s*)$/.test(code.slice(Math.max(0, k - 220), k)) && !/\)\s*$/.test(code.slice(Math.max(0, k - 400), k));
  return /(?<![\w$])return$/.test(code.slice(Math.max(0, k - 6), k + 1));
}

/** Is the "{" at i a switch's body? */
function isSwitchBlock(code, i, opener) {
  let k = i - 1;
  while (k >= 0 && i - k < 400 && /\s/.test(code[k])) k--;
  if (code[k] !== ")") return false;
  k = opener[k];
  // An unreadable head counts as a switch: the guard then narrows nothing.
  if (k === -1) return true;
  return /\bswitch\s*$/.test(code.slice(Math.max(0, k - 10), k));
}

/** Is the "{" at i a try, catch, finally, else, do, if, for, while or switch block (not a function or object)? */
function isControlBlock(code, i, opener) {
  let k = i - 1;
  while (k >= 0 && i - k < 400 && /\s/.test(code[k])) k--;
  if (code[k] === ")") {
    k = opener[k];
    if (k === -1) return false;
    k--;
    while (k >= 0 && /\s/.test(code[k])) k--;
  } else if (code[k] === ":") {
    // `case 'x': {` or `default: {`
    return /\b(?:case\b[^;{}]{0,200}|default\s*)$/.test(code.slice(Math.max(0, k - 220), k));
  }
  let e = k + 1;
  while (k >= 0 && e - k < 20 && /[\w$]/.test(code[k])) k--;
  const word = code.slice(k + 1, e);
  return CONTROL_WORDS.has(word) || BLOCK_WORDS.has(word);
}

/**
 * Read `if (!X.test(NAME))` or `if (!X.includes(NAME))` at `ifAt`, where X is
 * a regex literal with no flags or an array literal of string literals, then
 * a block whose last top-level statement is `return` or `throw`.
 */
function readGuard(src, code, ifAt, at, pairOf) {
  const open = code.indexOf("(", ifAt);
  const close = pairOf(open);
  if (close === -1 || close - open > VALUE_MAX) return null;
  // The guard must start a statement of its own: not the body of a braceless if,
  // else, while, for, do or label, which runs only sometimes (blind review B2, B3).
  if (!startsStatement(code, ifAt)) return null;
  const testText = src.slice(at, close).trim();
  let kind = null;
  let rest = null;
  const re = /^\/((?:[^/\\\n[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+)\/\s*\.\s*test\s*\(/.exec(testText);
  let chars = null;
  let nonEmpty = false;
  if (re) {
    kind = regexKind(re[1]);
    if (kind === "charset" || kind === "textclass") chars = charsetOf(re[1]);
    // `+` or `{n,…}` with n ≥ 1: the value can't be empty (an empty name is the folder itself).
    nonEmpty = /\]\+\$$|\]\{[1-9]\d*(?:,\d*)?\}\$$/.test(re[1]);
    rest = testText.slice(re[0].length);
  } else {
    const arr = new RegExp(String.raw`^\[\s*(${STR_LIT})(?:\s*,\s*(?:${STR_LIT}))*(?:\s*,)?\s*\]\s*\.\s*includes\s*\(`).exec(testText);
    if (arr) { kind = "set"; rest = testText.slice(arr[0].length); }
  }
  // `if (!ALLOWED.has(x))`, ALLOWED a const `new Set([...literals])` (checked by the caller).
  let setName = null;
  let prefix = null;
  if (!kind) {
    const has = /^([A-Za-z_$][\w$]*)\s*\.\s*has\s*\(/.exec(testText);
    if (has) { kind = "set"; setName = has[1]; rest = testText.slice(has[0].length); }
  }
  // `if (!resolved.startsWith("/base/"))`: the caller checks how `resolved` was made.
  if (!kind) {
    const sw = new RegExp(String.raw`^([A-Za-z_$][\w$]*)\s*\.\s*startsWith\s*\(\s*(${STR_LIT})\s*\)$`).exec(testText);
    if (sw) {
      const end = exitBlockEnd(code, close, pairOf);
      if (end === -1) return null;
      return { name: sw[1], kind: "prefix", prefix: sw[2].slice(1, -1), start: ifAt, end, argAt: at + src.slice(at, close).indexOf(sw[1]) };
    }
  }
  if (!kind) return null;
  const arg = /^\s*(?:String\s*\(\s*([A-Za-z_$][\w$]*)\s*\)|([A-Za-z_$][\w$]*))\s*\)$/.exec(rest);
  if (!arg) return null;
  const name = arg[1] || arg[2];
  const argAt = src.indexOf(name, close - rest.length);
  const end = exitBlockEnd(code, close, pairOf);
  if (end === -1) return null;
  return { name, kind, chars, nonEmpty, setName, prefix, start: ifAt, end, argAt };
}

/** After the `)` of an if at `close`: the end of its block (or single statement) if that ends in return or throw, else -1. */
function exitBlockEnd(code, close, pairOf) {
  let k = close + 1;
  while (k < code.length && /\s/.test(code[k])) k++;
  let body, end;
  if (code[k] === "{") {
    const c = pairOf(k);
    if (c === -1 || c - k > BLOCK_MAX) return -1;
    body = code.slice(k + 1, c);
    end = c + 1;
  } else {
    const e = statementEnd(code, k);
    if (e === -1) return -1;
    body = code.slice(k, e);
    end = e;
  }
  // An `else` after the block would run instead of it: then the code after is not guarded.
  if (/^\s*else\b/.test(code.slice(end, end + 12))) return -1;
  return endsInExit(body) ? end : -1;
}

/** Does a statement start at i: the code before it, past blanks, ends in ";", "{" or "}" (or nothing)? */
function startsStatement(code, i) {
  let k = i - 1;
  while (k >= 0 && isWhiteCh(code.charCodeAt(k))) k--;
  return k < 0 || code[k] === ";" || code[k] === "{" || code[k] === "}";
}
const isWhiteCh = (c) => c === 32 || (c >= 9 && c <= 13) || c === 0xa0 || c === 0xfeff || c === 0x2028 || c === 0x2029 || (c >= 0x2000 && c <= 0x200a) || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0x1680;

/** The block's last top-level statement is `return …` or `throw …`. */
function endsInExit(body) {
  const stmts = [];
  let depth = 0, from = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === ";" && depth === 0) { stmts.push(body.slice(from, i)); from = i + 1; }
  }
  stmts.push(body.slice(from));
  const last = stmts.map((s) => s.trim()).filter(Boolean).pop() || "";
  return /^(?:return|throw)\b/.test(last) && depth === 0;
}

/**
 * The narrowing a guard regex gives, from its source: "set" for `^(a|b)$`,
 * "charset" for `^[class]+$` with no shell metacharacter, else null. Flags
 * are not allowed (the caller's pattern stops at the closing "/" and anything
 * after it but `.test` fails), so `m`, `g` and `y` never narrow.
 */
export function regexKind(source) {
  // Words, and words with escaped dots (`api\.example\.com`): each still one fixed string.
  if (/^\^\((?:\?:)?(?:[\w-]|\\\.)+(?:\|(?:[\w-]|\\\.)+)*\)\$$|^\^(?:[\w-]|\\\.)+\$$/.test(source)) return "set";
  const cls = /^\^\[([^\]^][^\]]*)\](?:\+|\*|\{\d+(?:,\d*)?\})\$$/.exec(source);
  if (!cls) return null;
  const chars = classChars(cls[1]);
  if (!chars) return null;
  if ([...chars].every((c) => !SHELL_META.has(c))) return "charset";
  // No quote, backslash or line break: safe inside a SQL string literal only (sink "sql", quoted).
  if ([...chars].every((c) => !TEXT_META.has(c))) return "textclass";
  return null;
}
// Also the drivers' placeholder marks: `?`, `:name`, `$1`, `%s`, `@p` are filled in inside
// quotes by some of them (Sequelize CVE-2023-25813, blind review round 3, M2).
const TEXT_META = new Set([..."'\"`\\\n\r\t\f\v\0?:$%@"]);

/** The characters a character class allows, or null if it holds an escape class, a range of symbols or a negation. */
function classChars(body) {
  const out = new Set();
  const items = [];
  for (let i = 0; i < body.length; i++) {
    if (body[i] === "\\") {
      const n = body[i + 1];
      if (n === undefined || /[A-Za-z0-9]/.test(n)) return null; // \d \w \s \n \u…: not a single literal character
      items.push(n);
      i++;
    } else items.push(body[i]);
  }
  for (let i = 0; i < items.length; i++) {
    if (items[i + 1] === "-" && items[i + 2] !== undefined && !(i + 1 === items.length - 1)) {
      const a = items[i], b = items[i + 2];
      const ok = (/[a-z]/.test(a) && /[a-z]/.test(b)) || (/[A-Z]/.test(a) && /[A-Z]/.test(b)) || (/[0-9]/.test(a) && /[0-9]/.test(b));
      if (!ok || a > b) return null;
      for (let c = a.charCodeAt(0); c <= b.charCodeAt(0); c++) out.add(String.fromCharCode(c));
      i += 2;
    } else out.add(items[i]);
  }
  return out;
}

// ---------------------------------------------------------------------------
// The veto: a separate, line-based reading. It does not share code with the
// proof above. A drop needs the proof to pass and this to find nothing.

// Bindings or patches that change what String, a number or a regex test does.
const FILE_VOIDS = [
  // A built-in named but not called or read as a namespace: destructured, imported,
  // passed, patched through global.X (blind review B6). Read on the masked code.
  // `{ Math })`, a vm context passed as the last argument, is the one bare use allowed.
  /(?<![\w$.])(?:String|Number|parseFloat|parseInt|RegExp|Set)\b(?!\s*[(.])|(?<![\w$.])Math\b(?!\s*[(.]|\s*\}\s*\))|\.\s*(?:String|Number|parseFloat|parseInt|Math|RegExp|Set|floor|ceil|round|trunc|abs|includes|test|has|startsWith|safeParse|exec|match|join|resolve|normalize)\s*=(?!=)/,
  /\b(?:const|let|var|function|class)\s+(?:String|Number|parseFloat|parseInt|Math|RegExp|Array|Set|Object|eval|Function|globalThis|includes|test)\b/,
  /(?<![\w$.])(?:String|Number|parseFloat|parseInt|Math|RegExp|Array|globalThis)\s*=(?!=)/,
  /\bdefineProperty\b|\bsetPrototypeOf\b|Symbol\s*\.\s*(?:toPrimitive|replace|match)|\bwith\s*\(/,
];

/**
 * The line-based veto for one file. The returned function gives a reason to
 * keep the finding, or null. Lines are split once; each name's re-reading is
 * kept for the file; past its own budget every answer is a veto.
 * @param {string} plain   the file, comments blanked
 * @param {RegExp} source  request data (the shared table)
 * @returns {(narrowed: Map, names: string[], sinkLine: string) => string | null}
 */
export function lineVetoer(plain, source, code = plain) {
  // A non-ASCII letter in code (strings and comments aside) voids too: `ªif` read as `if` hid a
  // hoisted function (blind review round 3, L2).
  const voided = FILE_VOIDS.slice(1).some((re) => re.test(plain)) || FILE_VOIDS[0].test(code) || /[^\x00-\x7f]/.test(code);
  const sourceOnLine = new Map();
  // Whitespace runs folded to one space: no pattern below can trade a long run between two \s*.
  const lines = plain.split("\n").map((l) => l.replace(/\s+/g, " ").trim());
  const cache = new Map();
  // Charged by characters, not lines: one long line is as costly as many (blind review round 3, H4).
  const budget = { left: 32 * plain.length + 2000000, pass: plain.length + lines.length, codeLines: code.split("\n") };
  return (narrowed, names, sinkLine) => {
    if (voided) return "the file rebinds or patches a built-in the narrowing relies on";
    // sinkLine() gives { key, text() }: each line is read once, however many sinks it holds.
    const line = sinkLine();
    if (!sourceOnLine.has(line.key)) sourceOnLine.set(line.key, source.test(line.text()));
    if (sourceOnLine.get(line.key)) return "request data appears in the sink's line itself";
    for (const name of names) {
      if (!cache.has(name)) cache.set(name, vetoChain(lines, narrowed, name, narrowed.get(name), 0, budget));
      const v = cache.get(name);
      if (v) return v;
    }
    return null;
  };
}

/**
 * The line veto for a match array: one plain line `const M = /^…$/.exec(…);` (or `….match(/^…$/);`)
 * whose capturing groups are all `([letters digits _ -]+)`, re-read with a fixed pattern; and no
 * other line uses M except as `M[k]` (not written), `M &&`, `!M` or `if (M)`.
 */
function vetoCapture(lines, codeLines, name, budget) {
  budget.left -= 2 * budget.pass;
  if (budget.left < 0) return "the veto ran out of its work budget";
  const esc = escapeRegExp(name);
  const decl = new RegExp(String.raw`^\s*const\s+${esc}\s*=\s*(?:/(\^(?:[^/\\]|\\.)*\$)/\.exec\(.*\)|[\w$.]+\.match\(/(\^(?:[^/\\]|\\.)*\$)/\))\s*;\s*$`);
  const declAt = lines.flatMap((l, i) => (decl.test(l) ? [i] : []));
  if (declAt.length !== 1) return `the match \`${name}\` is not one plain line`;
  const [, a, b] = decl.exec(lines[declAt[0]]);
  const body = a ?? b;
  const groups = body.match(/\((?!\?:)[^()]*\)/g) || [];
  if (!groups.length || /\((?!\?:)[^()]*\(/.test(body)) return `the match \`${name}\` has nested groups`;
  // Each group: "([" letters, digits, "_" or "-" (also as "\-") "]+" or "]{n,…}" ")".
  const plainGroup = (g) => {
    const m = /^\(\[([^\]]*)\](?:\+|\{[1-9]\d*(?:,\d*)?\})\)$/.exec(g);
    return Boolean(m) && /^[A-Za-z0-9_-]+$/.test(m[1].split("\\-").join("-"));
  };
  if (!groups.every(plainGroup)) return `a group of the match \`${name}\` is not a plain class`;
  const use = new RegExp(String.raw`(?<![\w$.])${esc}(?![\w$])`, "g");
  const allowed = new RegExp(String.raw`(?<![\w$.])(?<![[{:]\s{0,4})(?<!\.\.\.\s{0,4}|\+\+\s{0,4}|--\s{0,4})${esc}\s*\[\s*\d+\s*\](?=\s*(?:[),;]|\+(?![+=])|\.\s*[A-Za-z_$]|[=!]==?|&&(?!=)|\|\|(?!=)|\?\?(?!=)|\?(?![?.=])|$))|(?<![\w$.])${esc}\s*(?:&&(?!=)|\|\|(?!=))|!\s*${esc}(?![\w$])|\bif\s*\(\s*!?\s*${esc}\s*\)`, "g");
  // A grouping paren around a use: `(m[1]) = …` (review 4).
  const grouped = new RegExp(String.raw`(?:^|[^\w$\]\s]|\b(?:if|else|do|return|typeof|void|delete|in|of|case|await|yield|throw|new|instanceof|while|for|switch|with|catch|default))\s*\(\s*${esc}\s*\[\s*\d+\s*\]\s*\)`);
  // A use inside `[ … ] =` or `{ … } =` is a destructuring write, whatever follows it.
  const pattern = new RegExp(String.raw`[[{][^\]}]*(?<![\w$.])${esc}\s*\[[^\]}]*[\]}]\s*=(?![=>])`);
  // Uses are read on the masked lines: a word inside a string is not a use.
  for (const [i, l] of codeLines.entries()) {
    if (i === declAt[0] || !l.includes(name)) continue;
    if (pattern.test(l)) return `\`${name}\` is written by destructuring`;
    if (grouped.test(l)) return `\`${name}\` is used in a grouping paren`;
    if (use.test(l.replace(allowed, " "))) { use.lastIndex = 0; return `\`${name}\` is used another way`; }
    use.lastIndex = 0;
  }
  return null;
}

function vetoChain(lines, narrowed, name, n, depth, budget) {
  if (!n) return `\`${name}\` is not narrowed`;
  if (n.kind === "capture") return vetoCapture(lines, budget.codeLines, name, budget);
  if (depth > 5) return "the narrowing chain is too long to re-read";
  const esc = escapeRegExp(name);
  // Each pass over the lines is charged; out of budget, the answer is a veto.
  let broke = false;
  const has = (re) => { budget.left -= budget.pass; if (budget.left < 0) { broke = true; return false; } return lines.some((l) => re.test(l)); };
  const why = (reason) => (broke ? "the veto ran out of its work budget" : reason);
  // How many lines declare the name: exactly one.
  budget.left -= budget.pass;
  if (budget.left < 0) return "the veto ran out of its work budget";
  const nameRe = new RegExp(String.raw`(?<![\w$.])${esc}(?![\w$])`, "g");
  const declLines = lines.filter((l) => {
    const head = l.split("=")[0];
    const kw = /\b(?:const|let|var)\b/.exec(head);
    if (!kw) return false;
    nameRe.lastIndex = kw.index;
    return nameRe.test(head);
  }).length;
  budget.left -= budget.pass;
  if (budget.left < 0) return "the veto ran out of its work budget";
  if (declLines !== 1) return `\`${name}\` is declared on ${declLines} lines`;
  if (n.viaMany) {
    budget.left -= budget.pass;
    const line = new RegExp(String.raw`^\s*const\s+${esc}\s*=\s*(?:"[^"\\]*"|'[^'\\]*'|[A-Za-z_$][\w$]*|String\([A-Za-z_$][\w$]*\))(?:\s*\+\s*(?:"[^"\\]*"|'[^'\\]*'|[A-Za-z_$][\w$]*|String\([A-Za-z_$][\w$]*\)))+\s*;\s*$`);
    if (budget.left < 0 || !lines.some((l) => line.test(l))) return why(`the joined value \`${name}\` is not one plain line`);
    for (const v of n.viaMany) { const r = vetoChain(lines, narrowed, v, narrowed.get(v), depth + 1, budget); if (r) return r; }
    return null;
  }
  if (n.via) {
    const viaEsc = escapeRegExp(n.via);
    const value = narrowed.get(n.via)?.zod ? String.raw`${viaEsc}\.data` : String.raw`(?:String\(\s*${viaEsc}\s*\)|${viaEsc})`;
    if (!has(new RegExp(String.raw`^\s*const\s+${esc}\s*(?::[^=]+)?=\s*${value}\s*(?:as\s+\w+\s*)?;\s*$`))) return why(`the alias \`${name}\` is not one plain line`);
    return vetoChain(lines, narrowed, n.via, narrowed.get(n.via), depth + 1, budget);
  }
  if (n.kind === "choice") {
    const re = new RegExp(String.raw`^\s*const\s+${esc}\s*(?::[^=]+)?=.*\?\s*(?:"[^"\\]*"|'[^'\\]*'|-?\d+(?:\.\d+)?)\s*:\s*(?:"[^"\\]*"|'[^'\\]*'|-?\d+(?:\.\d+)?)\s*;\s*$`);
    return has(re) ? null : why(`the choice for \`${name}\` is not one plain line`);
  }
  if (n.kind === "number") {
    const re = new RegExp(String.raw`^\s*const\s+${esc}\s*(?::[^=]+)?=\s*(?:Number\.)?(?:parseFloat|parseInt|Number|Math\.(?:floor|ceil|round|trunc|abs))\(.*\)\s*;\s*$`);
    return has(re) ? null : why(`the number for \`${name}\` is not one plain line`);
  }
  if (n.zod) {
    const parse = new RegExp(String.raw`^\s*const\s+${esc}\s*=\s*(?:\w+\.)?z\.string\(\)\.regex\(/\^[^/]*\$/\)\.safeParse\(\s*(?:String\(\s*[\w$.]+\s*\)|[\w$.]+)\s*\)\s*;?\s*$`);
    if (!has(parse)) return why(`the zod check for \`${name}\` is not one plain line`);
    const zg = new RegExp(String.raw`^\s*if\s*\(\s*!\s*${esc}\.success\s*\)\s*(.*)$`);
    const line = lines.find((l) => zg.test(l));
    if (!line || !lineExits(zg.exec(line)[1])) return `the zod guard on \`${name}\` is not one plain line ending in return or throw`;
    return null;
  }
  // set and charset: the guard on one line, negated, ending in return or throw.
  if (n.base !== undefined) {
    // One plain line each: `const f = resolve(base, …);` (or normalize(join(base, …))), the
    // guard with its exit, and `const base = …;`. No other line writes f or base.
    const bEsc = escapeRegExp(n.base);
    const declRe = new RegExp(String.raw`^\s*const\s+${esc}\s*=\s*(?:path\.)?(?:resolve\(\s*${bEsc}\s*[,)]|normalize\(\s*(?:path\.)?join\(\s*${bEsc}\s*,).*\)\s*;\s*$`);
    if (!has(declRe)) return why(`the path \`${name}\` is not one plain line`);
    const root = n.kind === "contained-or-root" ? String.raw`${esc}\s*!==\s*${bEsc}\s*&&\s*` : "";
    const g = new RegExp(String.raw`^\s*if\s*\(\s*${root}!\s*${esc}\.startsWith\(\s*${bEsc}\s*\+\s*(?:sep|path\.sep|"/"|'/')\s*\)\s*\)\s*(.*)$`);
    const line = lines.find((l) => g.test(l));
    if (!line || !lineExits(g.exec(line)[1])) return why(`the folder check on \`${name}\` is not one plain line ending in return or throw`);
    budget.left -= 2 * budget.pass;
    if (budget.left < 0) return "the veto ran out of its work budget";
    if (lines.filter((l) => new RegExp(String.raw`^\s*const\s+${bEsc}\s*=`).test(l)).length !== 1) return `the base \`${n.base}\` is not one const line`;
    const write = new RegExp(String.raw`(?<![\w$.])(?:${esc}|${bEsc})\s*(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?![=>])`);
    if (lines.filter((l) => write.test(l)).length !== 2) return `\`${name}\` or \`${n.base}\` is written again`;
    return null;
  }
  if (n.kind === "contained") {
    const decl = new RegExp(String.raw`^\s*const\s+${esc}\s*=\s*path\.(?:resolve|join)\(\s*(["'])/[^"'\\]*\1\s*,[^;]*\)\s*;\s*$`);
    if (!has(decl)) return why(`the path \`${name}\` is not one plain line`);
    const pg = new RegExp(String.raw`^\s*if\s*\(\s*!\s*${esc}\.startsWith\(\s*(["'])/[^"'\\]*/\1\s*\)\s*\)\s*(.*)$`);
    const line = lines.find((l) => pg.test(l));
    return line && lineExits(pg.exec(line)[2]) ? null : why(`the prefix check on \`${name}\` is not one plain line ending in return or throw`);
  }
  const setName = n.guard?.setName;
  if (setName) {
    const se = escapeRegExp(setName);
    if (!has(new RegExp(String.raw`^\s*const\s+${se}\s*=\s*new Set\(\[(?:\s*(?:"[^"\\]*"|'[^'\\]*')\s*,?)+\s*\]\)\s*;\s*$`))) return why(`the set \`${setName}\` is not one plain line of literals`);
    const other = new RegExp(String.raw`(?<![\w$.])${se}(?![\w$])(?!\s*\.\s*has\s*\()`);
    budget.left -= budget.pass;
    if (lines.filter((l) => other.test(l)).length !== 1) return why(`the set \`${setName}\` is used another way`);
  }
  const guard = new RegExp(String.raw`^\s*if\s*\(\s*!\s*(?:/\^[^/]*\$/|\[[^\]]*\]|[A-Za-z_$][\w$]*)\s*\.\s*(?:test|includes|has)\s*\(\s*(?:String\(\s*)?${esc}\s*\)?\s*\)\s*\)\s*(.*)$`);
  budget.left -= 2 * budget.pass;
  if (budget.left < 0) return "the veto ran out of its work budget";
  const gi = lines.findIndex((l) => guard.test(l) && lineExits(guard.exec(l)[1]));
  if (gi === -1) return `the guard on \`${name}\` is not one plain line ending in return or throw`;
  // After the guard line, no line writes the name.
  const write = new RegExp(String.raw`(?<![\w$.])${esc}\s*(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)?=(?![=>])|(?<![\w$.])${esc}\s*(?:\+\+|--)|(?:\+\+|--)\s*${esc}(?![\w$])`);
  for (let i = gi + 1; i < lines.length; i++) if (write.test(lines[i])) return `\`${name}\` is written after its guard`;
  return null;
}

/** The rest of a guard line: `{ …; return …; }` or `return …;`, whose last statement (nested brackets folded) exits. */
function lineExits(rest) {
  let t = rest.trim();
  if (t.startsWith("{")) {
    if (!t.endsWith("}")) return false;
    t = t.slice(1, -1);
  }
  for (let i = 0; i < 20; i++) {
    const u = t.replace(/\([^()]*\)|\{[^{}]*\}|\[[^[\]]*\]|"[^"]*"|'[^']*'/g, "_");
    if (u === t) break;
    t = u;
  }
  if (/[{}]/.test(t)) return false;
  const last = t.split(";").map((x) => x.trim()).filter(Boolean).pop() || "";
  return /^(?:return|throw)\b/.test(last);
}
