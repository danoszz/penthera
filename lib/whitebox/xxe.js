/**
 * XML parsers set up to load external entities (XXE, CWE-611), for
 * `penthera --repo`. One rule, `xml-external-entities`, read in three
 * languages:
 *
 *   JavaScript, TypeScript  libxmljs or libxmljs2 with `noent: true` (or
 *                           `replaceEntities: true`): the parser substitutes
 *                           entities, external ones included
 *   Python                  lxml with `resolve_entities=True`; an lxml parse of
 *                           request data with the default parser (a possible
 *                           match: lxml before 5.0 loads external entities by
 *                           default, `iterparse` and ETCompatXMLParser before 6.1);
 *                           xml.sax with the external-entities feature turned on
 *   Java                    a DocumentBuilderFactory, SAXParserFactory or
 *                           XMLReader from XMLReaderFactory that is
 *                           never given the disallow-doctype-decl feature (or
 *                           both external-entity features off, or an empty
 *                           ACCESS_EXTERNAL_DTD): the JDK default loads them
 *
 * Java also: an XMLInputFactory (StAX) without SUPPORT_DTD or
 * IS_SUPPORTING_EXTERNAL_ENTITIES set to false.
 *
 * Not reported: xml.etree and minidom (they never load external entities), a
 * default xml.sax parser (not since Python 3.7.1), defusedxml, and xmldom,
 * xml2js and fast-xml-parser in JavaScript, which do not resolve them.
 *
 * Severity: high when request or upload data reaches the parser (the shared
 * source tables in sink-names.js: per call in JavaScript and Python, per file
 * in Java), else medium. A default lxml parse is medium when lxml 5.0 made it safe. Lexed source only: a setting in a comment or a string
 * is not code. Precision first: a Java factory passed to a helper may be
 * hardened there, so it says nothing.
 *
 * Work per file is bounded: every pattern is linear, brackets are paired in
 * one pass, and the argument text read for taint is charged to a budget of
 * WORK_FACTOR times the file's length. Past it a finding stays and is treated
 * as reached by request data (high). When calls are left unread, the file is
 * named and the run is incomplete.
 */
import { join, relative, resolve, sep } from "node:path";
import { readRepoFile, isRefused } from "../fs-safe.js";
import { lexJs, bracketPairs } from "./js-lex.js";
import { nextAt, positionsOf } from "./spans.js";
import { lexPy, oneLineBreak } from "./py-lex.js";
import { walkFiles, lineIndex, CODE_FILE, COMMON_SKIP, WALK_MAX_FILES } from "./walk.js";
import { blankComments } from "./crypto-inventory.js";
import { taintedNames } from "./code-sinks.js";
import { escapeRegExp } from "./narrowing.js";
import { mentions } from "../linear-text.js";
import { REQUEST_SOURCE, PY_REQUEST_SOURCE, JAVA_REQUEST_SOURCE } from "./sink-names.js";

export const XXE_RULE = "xml-external-entities";
/** Rule id to finding category, for explain_finding. */
export const XXE_RULES = { [XXE_RULE]: "xxe" };
export const XXE_MAX_BYTES = 4 * 1024 * 1024;
const WORK_FACTOR = 16;
const SKIP = new Set([...COMMON_SKIP, "test", "tests", "__tests__", "fixtures", "__fixtures__", "__mocks__", "testdata", "e2e", "target", ".gradle", ".venv", "venv", "site-packages", "__pycache__"]);
const TEST_FILE = /\.(?:test|spec)\.[^.]+$|^test_.*\.py$|_test\.py$|^conftest\.py$|(?:Test|Tests|IT)\.java$/;
const PY_FILE = /\.py$/;
const JAVA_FILE = /\.java$/;
// Cheap first filters: a file without these words has nothing to report.
const JS_HINT = /libxmljs/;
const PY_HINT = /lxml|setFeature/;
const JAVA_HINT = /ParserFactory|XMLReaderFactory|DocumentBuilderFactory|XMLInputFactory/;

const JS_SOURCE = new RegExp(REQUEST_SOURCE);
const PY_SOURCE = new RegExp(PY_REQUEST_SOURCE);
const JAVA_SOURCE = new RegExp(JAVA_REQUEST_SOURCE);

class Budget {
  constructor(len) { this.left = WORK_FACTOR * len + 64 * 1024; }
  /** Charge `n` characters; false once spent. */
  charge(n) { this.left -= n; return this.left >= 0; }
}

/**
 * Hits in one file: [{ line, what, tainted, confidence }]. `name` picks the
 * language; `onIncomplete(reason)` is told when part of the file was not read.
 * Exported for tests.
 */
export function xxeSightings(source, name, { onIncomplete = null } = {}) {
  // A byte-order mark is no code: with it, an import on the first line does not start its line.
  const text = source.startsWith("\uFEFF") ? source.slice(1) : source;
  if (CODE_FILE.test(name)) return JS_HINT.test(text) ? jsSightings(text) : [];
  if (PY_FILE.test(name)) return PY_HINT.test(text) ? pySightings(oneLineBreak(text), onIncomplete) : [];
  if (JAVA_FILE.test(name)) return JAVA_HINT.test(text) ? javaSightings(oneLineBreak(text)) : [];
  return [];
}

// ── JavaScript ─────────────────────────────────────────────────────────────

const LIBXML_IMPORT = /(?:\brequire\s*\(\s*|\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)["'`](?:libxmljs2?)["'`]/;
// `noent: true`, `"noent": true`, `replaceEntities: 1`, `noent: !0`.
const JS_ENTITY_OPTION = /(?:(?<![\w$.])(noent|replaceEntities)|(["'])(noent|replaceEntities)\2)[ \t]*:[ \t]*(?:true\b|1\b|!0\b)/g;
// `options.noent = true`
const JS_ENTITY_SET = /\.[ \t]*(noent|replaceEntities)[ \t]*=[ \t]*(?:true\b|1\b|!0\b)/g;
const JS_PARSE_CALL = /(?<![\w$])(?:parseXml|parseXmlString|parseXmlAsync|parseXmlStringAsync|parseHtml|parseHtmlString|parseHtmlAsync|fromXml)[ \t]*(?:\?\.[ \t]*)?\(/g;

function jsSightings(text) {
  const { plain, code } = lexJs(text);
  if (!LIBXML_IMPORT.test(plain)) return [];
  const lineAt = lineIndex(plain);
  const options = [];
  for (const m of plain.matchAll(JS_ENTITY_OPTION)) {
    // The key starts in code (a quoted key: its opening quote is a delimiter, kept in `code`),
    // and the value after the colon is code too, so a string that spells the option is not one.
    const valueAt = m.index + m[0].length - 1;
    if (code[m.index] !== plain[m.index] || code[valueAt] !== plain[valueAt]) continue;
    options.push({ index: m.index, what: `${m[1] || m[3]}: ${m[0].split(":").pop().trim()}` });
  }
  for (const m of code.matchAll(JS_ENTITY_SET)) options.push({ index: m.index, what: `${m[1]} = ${m[0].split("=").pop().trim()}` });
  if (!options.length) return [];
  const tainted = jsCallsTainted(plain, code);
  return options.map((o) => ({ line: lineAt(o.index), what: `libxmljs ${o.what}`, tainted, confidence: "likely" }));
}

/** Does request data reach any libxmljs parse call in the file? Over budget: yes. */
function jsCallsTainted(plain, code) {
  const names = taintedNames(plain, code);
  const pairOf = bracketPairs(code);
  const budget = new Budget(code.length);
  for (const m of code.matchAll(JS_PARSE_CALL)) {
    const open = m.index + m[0].length - 1;
    const close = pairOf(open);
    // An unclosed call reads to the end of the file: a superset, never a miss.
    const args = plain.slice(open + 1, close === -1 ? plain.length : close);
    if (!budget.charge(args.length)) return true;
    if (JS_SOURCE.test(args) || mentions(args, names)) return true;
  }
  return false;
}

// ── Python ─────────────────────────────────────────────────────────────────

const PY_RESOLVE_TRUE = /(?<![\w.])resolve_entities[ \t]*=[ \t]*(?:True|1)\b/g;
// False, or lxml 5.0's `"internal"`: entities defined in the document only, never a file or URL.
const PY_RESOLVE_OFF = /(?<![\w.])resolve_entities[ \t]*=[ \t]*(?:(?:False|0|None)\b|b?(["'])internal\1)/g;
// An import from lxml that starts its line. lxmlImports reads more spellings; these stay beside it.
const PY_LXML_IMPORT = /^[ \t]*(?:from[ \t]+lxml\b|import[ \t]+lxml\b)/m;
const PY_FROM_LXML_MODULE = /^[ \t]*from[ \t]+lxml[ \t]+import[ \t]+(?:\(([^)]{1,2000})|([^(\n]{1,2000}))/gm;
const PY_IMPORT_LXML_ETREE = /^[ \t]*import[ \t]+lxml\.(etree|objectify)(?:[ \t]+as[ \t]+([A-Za-z_]\w*))?/gm;
const PY_FROM_LXML_ETREE = /^[ \t]*from[ \t]+lxml\.(?:etree|objectify)[ \t]+import[ \t]+(?:\(([^)]{1,2000})|([^(\n]{1,2000}))/gm;
// `from lxml import etree`, `from lxml.etree import (parse, …)`, `from lxml.html import …`, with
// blanks around the dots and a backslash before a line break ("\n" or "\r\n").
const PY_FROM_LXML = /^from[\s\\]+lxml((?:[\s\\]*\.[\s\\]*[A-Za-z_]\w*)*)[\s\\]+import\b/;
const PY_PARSE_FUNCS = new Set(["fromstring", "XML", "parse", "iterparse", "fromstringlist", "XMLID"]);
const FEATURE_HEAD = 200;
const PY_SET_FEATURE = /(?<![\w])setFeature[ \t]*\(/g;
const PY_EXTERNAL_FEATURE = /feature_external_(?:ges|pes)\b|external-(?:general|parameter)-entities/;
const PY_ASSIGN = /^[ \t]*([A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*)*)[ \t]*(?::[^=\n]{1,200})?=(?!=)/gm;
// `file: UploadFile`, `req: Request` (FastAPI, Starlette).
const PY_UPLOAD_PARAM = /(?<![\w.])([A-Za-z_]\w*)[ \t]*:[ \t]*(?:[A-Za-z_]\w*\.)?(?:UploadFile|Request)\b/g;
const PY_PARSER_ASSIGN = /^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*(?:[A-Za-z_][\w.]*\.)?(ETCompat)?XMLParser[ \t]*\(/gm;

/** `a as b, c` → [["a", "b"], ["c", "c"]]. */
function importNames(list) {
  return list.split(",").map((p) => p.trim().split(/\s/).filter(Boolean)).filter((t) => /^[A-Za-z_]\w*$/.test(t[0]) && (t.length === 1 || (t.length === 3 && t[1] === "as"))).map((t) => [t[0], t[2] || t[0]]);
}

/**
 * What the file imports from lxml: `any`, the module names, the parse functions
 * by local name, and which of those are iterparse. Read per logical line and to
 * its end, so a long comment inside the brackets hides no name. And read per
 * physical line, since a bracket left open above takes the import into its own
 * logical line. The line patterns above add what they find: this reader never
 * finds less. `cut`: the brackets took more than the file's work budget.
 * Only text with "lxml" in it is copied (a file can be four million blank lines).
 */
function lxmlImports(code) {
  const found = { any: PY_LXML_IMPORT.test(code), cut: false, modules: new Set(), funcs: new Set(), iterparse: new Set(["iterparse"]) };
  const addModule = ([a, b]) => { if (a === "etree" || a === "objectify") found.modules.add(b); };
  const addFunc = ([a, b]) => { if (PY_PARSE_FUNCS.has(a)) { found.funcs.add(b); if (a === "iterparse") found.iterparse.add(b); } };
  for (const m of code.matchAll(PY_FROM_LXML_MODULE)) importNames(m[1] || m[2]).forEach(addModule);
  for (const m of code.matchAll(PY_IMPORT_LXML_ETREE)) found.modules.add(m[2] || `lxml.${m[1]}`);
  for (const m of code.matchAll(PY_FROM_LXML_ETREE)) importNames(m[1] || m[2]).forEach(addFunc);

  const read = (line) => {
    // `if x: from lxml import etree`: the import may follow a colon.
    const at = /(?:^|:)[ \t\f]*(?=(?:from|import)\b)/.exec(line);
    if (!at) return;
    const stmt = line.slice(at.index + at[0].length);
    const from = PY_FROM_LXML.exec(stmt);
    if (from) {
      found.any = true;
      const sub = from[1].replace(/[\s\\]/g, "");
      const names = importNames(stmt.slice(from[0].length).replace(/[()\\]/g, " "));
      if (!sub) names.forEach(addModule);
      else if (sub === ".etree" || sub === ".objectify") names.forEach(addFunc);
    } else if (stmt.startsWith("import")) {
      for (const part of stmt.slice(6).replace(/[()\\]/g, " ").split(",")) {
        // `lxml . etree` is `lxml.etree`.
        const t = part.split(".").map((w) => w.trim()).join(".").split(/\s/).filter(Boolean);
        if (!/^lxml(?:\.|$)/.test(t[0] || "")) continue;
        found.any = true;
        if (/^lxml\.(?:etree|objectify)$/.test(t[0])) found.modules.add(t[1] === "as" && /^[A-Za-z_]\w*$/.test(t[2] || "") ? t[2] : t[0]);
      }
    }
  };
  // One walk over both kinds of line. A logical line ends where logicalLines (py-lex.js) ends it;
  // that keeps a list of every line, too much memory here. `at`: the next "lxml" not yet passed.
  const n = code.length;
  let closes = null;
  let left = WORK_FACTOR * n;
  let depth = 0;
  let start = 0, at = code.indexOf("lxml");
  let physStart = 0, physAt = at;
  let fresh = true; // the physical line starts a logical one, which is read whole
  for (let i = 0; i <= n && (at !== -1 || physAt !== -1); i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if ((c === ")" || c === "]" || c === "}") && depth > 0) depth--;
    const lineEnd = i === n || c === "\n";
    if (!lineEnd && c !== ";") continue;
    if (lineEnd && physAt !== -1 && physAt < i) {
      const line = fresh ? "" : code.slice(physStart, i);
      if (/^[ \t\f]*(?:from|import)\b/.test(line)) {
        closes ??= positionsOf(code, ")");
        const end = Math.max(i, line.includes("(") ? nextAt(closes, physStart) : -1);
        if ((left -= end - physStart) < 0) found.cut = true;
        read(left < 0 ? line : code.slice(physStart, end));
      }
      physAt = code.indexOf("lxml", i);
    }
    const goesOn = c === "\n" && code[code[i - 1] === "\r" ? i - 2 : i - 1] === "\\";
    if (i === n || (depth === 0 && !goesOn)) {
      if (at !== -1 && at < i) { read(code.slice(start, i)); at = code.indexOf("lxml", i); }
      start = i + 1;
    }
    if (lineEnd) { physStart = i + 1; fresh = start === physStart; }
  }
  return found;
}

function pySightings(text, onIncomplete) {
  const lexed = lexPy(text);
  // A string that never closes would blank the code after it: read strings as code (a superset).
  const code = lexed.unterminated ? lexed.plain : lexed.code;
  const expr = lexed.unterminated ? lexed.plain : lexed.expr;
  const plain = lexed.plain;
  const lineAt = lineIndex(plain);
  const pairOf = bracketPairs(code);
  const budget = new Budget(code.length);
  const argsOf = (open) => {
    const close = pairOf(open);
    return { from: open + 1, to: close === -1 ? code.length : close };
  };
  const lxml = lxmlImports(code);
  if (lxml.cut) onIncomplete?.("its lxml import lists took more than the file's work budget to read, so some names were not read");
  const names = pyTaintedNames(code, expr);
  const taints = (s) => PY_SOURCE.test(s) || mentions(s, names);
  const hits = [];

  if (lxml.any) {
    // resolve_entities=True anywhere in code: the keyword is lxml's alone.
    // Whether request data reaches it is asked once for the file, below (anyParseTainted).
    for (const m of code.matchAll(PY_RESOLVE_TRUE)) hits.push({ index: m.index, what: "lxml resolve_entities=True", tainted: null, confidence: "likely" });
    // Default parsers: an lxml parse of request data, with no parser= that turns entities off.
    const { modules, funcs, iterparse } = lxml;
    // Parsers built in this file, by name: "off" (resolve_entities=False or "internal"), "on" (=True,
    // already a hit above), "default", or "compat" (ETCompatXMLParser, unsafe by default until 6.1).
    const parsers = new Map();
    // Read with its strings, at a place that is code: `"resolve_entities=False"` in a string is no setting.
    const isOff = (from, to) => {
      for (const o of plain.slice(from, to).matchAll(PY_RESOLVE_OFF)) if (code[from + o.index] === "r") return true;
      return false;
    };
    const parserKind = (from, to, compat) => (isOff(from, to) ? "off" : /(?<![\w.])resolve_entities[ \t]*=[ \t]*(?:True|1)\b/.test(code.slice(from, to)) ? "on" : compat ? "compat" : "default");
    for (const m of code.matchAll(PY_PARSER_ASSIGN)) {
      const call = argsOf(m.index + m[0].length - 1);
      // Over budget the parser is unread: "default", so a parse of request data with it still reports.
      parsers.set(m[1], budget.charge(call.to - call.from) ? parserKind(call.from, call.to, m[2]) : "default");
    }
    // The kind of the parser in code[a, b): built there, or a name from this file; undefined when it comes from elsewhere.
    const kindOf = (a, b) => {
      const arg = code.slice(a, b);
      const inline = /(ETCompat)?XMLParser\s*\(/.exec(arg);
      if (inline) return parserKind(a, b, inline[1]);
      const name = /^\s*([A-Za-z_]\w*)\s*$/.exec(arg);
      return name ? parsers.get(name[1]) : undefined;
    };
    // `etree.set_default_parser(p)` with a parser that is not lxml's default: the parses below use that one.
    // (iterparse builds its own parser and is not affected.)
    let ownDefault = false;
    for (const m of code.matchAll(/(?<!\w)set_default_parser[ \t]*\(/g)) {
      const { from, to } = argsOf(m.index + m[0].length - 1);
      if (budget.charge(to - from) && !/^\s*(?:None\s*)?$/.test(code.slice(from, to)) && !["default", "compat"].includes(kindOf(from, to))) ownDefault = true;
    }
    const callee = new RegExp(String.raw`(?<![\w.])(?:(${[...modules].map(escapeRegExp).join("|") || "(?!)"})[ \t]*\.[ \t]*(${[...PY_PARSE_FUNCS].join("|")})|(${[...funcs].map(escapeRegExp).join("|") || "(?!)"}))[ \t]*\(`, "g");
    let cut = false;
    for (const m of code.matchAll(callee)) {
      const { from, to } = argsOf(m.index + m[0].length - 1);
      if (!budget.charge(to - from)) { cut = true; break; }
      const args = expr.slice(from, to);
      if (!taints(args)) continue;
      // The parser: parser=…, or the second positional argument (fromstring(text, parser)).
      const parts = topLevelParts(code, from, to);
      const kw = parts.find(([a, b]) => /^\s*parser\s*=/.test(code.slice(a, b)));
      const positional = parts.filter(([a, b]) => !/^\s*[A-Za-z_]\w*\s*=(?!=)/.test(code.slice(a, b)));
      let old = false; // unsafe by default until lxml 6.1, not 5.0
      if (iterparse.has(m[2] || m[3])) {
        // Its second argument is the events; the setting is its own keyword.
        if (isOff(from, to)) continue;
        old = true;
      } else {
        const at = kw ? [kw[0] + /^\s*parser\s*=/.exec(code.slice(kw[0], kw[1]))[0].length, kw[1]] : positional[1];
        if (at && !/^\s*None\s*$/.test(code.slice(...at))) {
          const kind = kindOf(...at);
          // A parser from elsewhere may turn entities off: say nothing. "on" is already a hit.
          if (kind !== "default" && kind !== "compat") continue;
          old = kind === "compat";
        } else if (ownDefault) continue;
      }
      hits.push({ index: m.index, what: `lxml ${m[2] || m[3]}() of request data with the default parser (lxml before ${old ? "6.1" : "5.0"} loads external entities)`, tainted: true, confidence: "potential", fallback: true, ...(old ? {} : { fixedByDefault: true }) });
    }
    if (cut) {
      for (const h of hits) if (h.tainted === null) h.tainted = true;
      onIncomplete?.("its XML parser calls took more than the file's work budget to read, so the rest of the calls were not checked");
    }
  }

  // xml.sax: setFeature(feature_external_ges, True)
  // The first argument is read in a short window; only a call that names the feature has its
  // whole argument list read, charged to the budget. Over budget it counts as turned on.
  for (const m of code.matchAll(PY_SET_FEATURE)) {
    const open = m.index + m[0].length - 1;
    // Skip blank space (a blanked comment) before the first argument; the skips of different
    // calls never overlap, so this stays linear.
    let h = open + 1;
    while (h < plain.length && /\s/.test(plain[h])) h++;
    const head = plain.slice(h, h + FEATURE_HEAD);
    const comma = head.indexOf(",");
    if (!PY_EXTERNAL_FEATURE.test(comma === -1 ? head : head.slice(0, comma))) continue;
    const { from, to } = argsOf(open);
    if (budget.charge(to - from)) {
      const parts = plain.slice(from, to).split(",");
      if (parts.length < 2 || !PY_EXTERNAL_FEATURE.test(parts[0])) continue;
      if (!/^\s*(?:True|1)\s*$/.test(parts.slice(1).join(","))) continue;
    }
    hits.push({ index: m.index, what: "xml.sax external entities feature turned on", tainted: null, confidence: "likely" });
  }

  if (!hits.length) return [];
  // An explicit setting is reached by request data when any parse in the file takes request
  // data: an lxml parse function or a .parse/.parseString/.feed call.
  let fileTainted = null;
  const anyParseTainted = () => {
    if (fileTainted !== null) return fileTainted;
    fileTainted = false;
    const PARSE_ANY = /(?<![\w])(?:fromstring|XML|parse|iterparse|parseString|feed|fromstringlist)[ \t]*\(/g;
    for (const m of code.matchAll(PARSE_ANY)) {
      const { from, to } = argsOf(m.index + m[0].length - 1);
      if (!budget.charge(to - from)) { fileTainted = true; break; }
      if (taints(expr.slice(from, to))) { fileTainted = true; break; }
    }
    return fileTainted;
  };
  // The default-parser hit is only a possible match; an explicit setting on the same line wins.
  const explicitLines = new Set(hits.filter((h) => !h.fallback).map((h) => lineAt(h.index)));
  return hits
    .filter((h) => !(h.fallback && explicitLines.has(lineAt(h.index))))
    .map((h) => ({ line: lineAt(h.index), what: h.what, tainted: h.tainted ?? anyParseTainted(), confidence: h.confidence, ...(h.fixedByDefault ? { fixedByDefault: true } : {}) }));
}

/**
 * Names that hold request data in a Python file: one pass in file order over
 * plain assignments (`data = request.get_data()`, `f = request.files["x"]`,
 * `a, b = x, request.json`), plus parameters typed UploadFile. A name used
 * before its assignment, attributes and calls into other functions are not
 * followed (docs/commands/scan.md, limits).
 */
function pyTaintedNames(code, expr) {
  const names = new Set();
  for (const m of code.matchAll(PY_UPLOAD_PARAM)) names.add(m[1]);
  for (const m of code.matchAll(PY_ASSIGN)) {
    const lineEnd = code.indexOf("\n", m.index + m[0].length);
    const rhs = expr.slice(m.index + m[0].length, lineEnd === -1 ? code.length : lineEnd);
    if (PY_SOURCE.test(rhs) || mentions(rhs, names)) for (const n of m[1].split(",")) names.add(n.trim());
  }
  return names;
}

/** Top-level comma-separated parts of code[from, to), as [start, end) ranges. */
function topLevelParts(code, from, to) {
  const out = [];
  let depth = 0, start = from;
  for (let i = from; i < to; i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if ((c === ")" || c === "]" || c === "}") && depth > 0) depth--;
    else if (c === "," && depth === 0) { out.push([start, i]); start = i + 1; }
  }
  if (code.slice(start, to).trim()) out.push([start, to]);
  return out;
}

// ── Java ───────────────────────────────────────────────────────────────────

const JAVA_FACTORY = /\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|XMLReaderFactory)\s*\.\s*(?:createXMLReader|newInstance|newDefaultInstance|newNSInstance|newDefaultNSInstance|newFactory|newDefaultFactory)\s*\(/g;
// receiver.setFeature(args) / receiver.setAttribute(args), with an optional `this.`; one line of arguments.
// Arguments may wrap over lines (google-java-format wraps a long setFeature), within 400 characters,
// with a few calls inside (`Boolean.valueOf(false)`, `e.getKey(), e.getValue()`).
const JAVA_CONFIG_CALL = /(?<![\w$.])(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\.\s*(setFeature|setAttribute|setProperty)\s*\(([^()]{0,400}(?:\([^()]{0,100}\)[^()]{0,100}){0,3})\)/g;
// Any call with its argument list (no nested parentheses), for "handed to a helper".
const JAVA_CALL_ARGS = /(?<![\w$])([A-Za-z_$][\w$]*)\s*\(([^()]{0,400})\)/g;
// Calls that take a factory without configuring it: logging, printing, null checks, collections.
const NOT_A_HARDENER = new Set(["debug", "info", "warn", "warning", "error", "trace", "fine", "finer", "finest", "severe", "log", "println", "print", "printf", "format", "requireNonNull", "checkNotNull", "valueOf", "toString", "equals", "hashCode", "assertNotNull", "add", "put", "append", "of", "asList", "set",
  // keywords followed by parentheses: synchronized (dbf), return (dbf), if (dbf != null)
  "synchronized", "return", "if", "while", "switch", "for", "catch", "assert", "throw", "new"]);
// reader = spf.newSAXParser().getXMLReader(); parser = spf.newSAXParser(); reader = parser.getXMLReader()
const JAVA_DERIVED = /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\.\s*(?:newSAXParser\s*\(\s*\)\s*\.\s*getXMLReader|newSAXParser|getXMLReader)\s*\(\s*\)/g;
// `(?<![\w$])`, not `\b`: a `\b` also matches after every `$` of one long name, which was quadratic.
const JAVA_STRING_CONST = /(?<![\w$])([A-Za-z_$][\w$]*)\s*=\s*"([^"\n]{0,300})"/g;
const DISALLOW = "disallow-doctype-decl";
const GENERAL = "external-general-entities";
const PARAMETER = "external-parameter-entities";
// StAX: either property off stops external entities.
const STAX_OFF = /(?:^|\.)(?:SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES)$|^javax\.xml\.stream\.(?:supportDTD|isSupportingExternalEntities)$/;

/**
 * Java text blocks (`"""` then a line break, up to the next unescaped `"""`) as two empty strings
 * around blanked content, same length, line breaks kept: the comment blanker reads only one-line
 * strings, so a `/*` in a text block (`allowed: /api/*`) opened a comment that blanked the rest of
 * the file. A small lexer skips comments, strings and char literals first, so a `"""` in a comment
 * or a string opens nothing; an opener with no close leaves the text as it is. One pass.
 */
function blankTextBlocks(text) {
  if (!text.includes('"""')) return text;
  const parts = [];
  let last = 0;
  let i = 0;
  const n = text.length;
  const lineEnd = (k) => { const e = text.indexOf("\n", k); return e === -1 ? n : e; };
  while (i < n) {
    const c = text[i];
    if (c === "/" && text[i + 1] === "/") { i = lineEnd(i); continue; }
    if (c === "/" && text[i + 1] === "*") { const e = text.indexOf("*/", i + 2); i = e === -1 ? n : e + 2; continue; }
    if (c === '"' && text.startsWith('"""', i) && /^[ \t\f]*\r?\n/.test(text.slice(i + 3, i + 3 + 64))) {
      let k = text.indexOf('"""', i + 3);
      for (;;) {
        if (k === -1) break;
        let b = 0;
        while (text[k - 1 - b] === "\\") b++;
        if (b % 2 === 0) break;
        k = text.indexOf('"""', k + 1);
      }
      if (k === -1) break; // no close: leave the rest as it is
      parts.push(text.slice(last, i), '"" ', text.slice(i + 3, k).replace(/[^\n]/g, " "), ' ""');
      last = i = k + 3;
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && text[j] !== c && text[j] !== "\n") j += text[j] === "\\" ? 2 : 1;
      i = j + 1;
      continue;
    }
    i++;
  }
  parts.push(text.slice(last));
  return parts.join("");
}

const truthOf = (v) => v
  .replace(/^(?:java\.lang\.)?Boolean\s*\.\s*(TRUE|FALSE)$/, (_, b) => b.toLowerCase())
  .replace(/^(?:java\.lang\.)?Boolean\s*\.\s*valueOf\s*\(\s*"?(true|false)"?\s*\)$/, "$1");

const H_DTD_EMPTY = 1, H_STAX_OFF = 2, H_DISALLOW = 4, H_GENERAL = 8, H_PARAMETER = 16;
/** The hardening one configuration call does, as a bit (0 for none). */
function hardeningBit(kind, feature, value) {
  // An empty ACCESS_EXTERNAL_DTD (setAttribute on a DocumentBuilderFactory, setProperty on a parser or StAX).
  if ((kind === "setAttribute" || kind === "setProperty") && feature.endsWith("ACCESS_EXTERNAL_DTD") && value === '""') return H_DTD_EMPTY;
  if (kind === "setProperty" && STAX_OFF.test(feature) && value === "false") return H_STAX_OFF;
  if (kind !== "setFeature") return 0;
  if (feature.includes(DISALLOW) && value === "true") return H_DISALLOW;
  if (feature.includes(GENERAL) && value === "false") return H_GENERAL;
  if (feature.includes(PARAMETER) && value === "false") return H_PARAMETER;
  return 0;
}

function javaSightings(source) {
  const text = blankTextBlocks(source);
  // Comments blanked, strings kept; and a copy with string contents blanked too.
  const plain = blankComments(text, "go");
  const code = blankComments(text, "go", { strings: true });
  const lineAt = lineIndex(plain);
  // String constants defined in the file, by name: FEATURE = "http://apache.org/xml/features/disallow-doctype-decl".
  // One name can hold several in turn (OWASP's own snippet reuses FEATURE), so each keeps its place.
  const consts = new Map();
  for (const m of plain.matchAll(JAVA_STRING_CONST)) {
    if (code[m.index] !== plain[m.index]) continue;
    if (!consts.has(m[1])) consts.set(m[1], []);
    consts.get(m[1]).push({ at: m.index, value: m[2] });
  }
  /** What `name` holds at `at`: the last value set before it, else the first in the file (a constant declared below). */
  const constAt = (name, at) => {
    const all = consts.get(name);
    if (!all) return null;
    let lo = 0, hi = all.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (all[mid].at < at) lo = mid + 1; else hi = mid; }
    return all[Math.max(0, lo - 1)].value;
  };
  // The feature or attribute a call names: a string literal, a constant from this file, or a name that says it.
  const featureOf = (arg, at) => {
    const a = arg.trim();
    const lit = /^"([^"]*)"$/.exec(a);
    if (lit) return lit[1];
    // `PREFIX + "disallow-doctype-decl"`
    if (a.includes("+")) return a.split("+").map((part) => featureOf(part, at)).join("");
    const last = a.split(".").pop().trim();
    const held = constAt(last, at);
    if (held !== null) return held;
    if (/DISALLOW_?DOCTYPE/i.test(last)) return DISALLOW;
    if (/EXTERNAL_?GENERAL_?ENTIT/i.test(last)) return GENERAL;
    if (/EXTERNAL_?PARAMETER_?ENTIT/i.test(last)) return PARAMETER;
    if (/^ACCESS_EXTERNAL_DTD$/.test(last)) return "ACCESS_EXTERNAL_DTD";
    if (/^(?:SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES)$/.test(last)) return last;
    return "";
  };
  // Every setFeature/setAttribute call in the file, by receiver name, in one pass: a lookup per
  // factory, never a scan per factory (one regex per name was quadratic in the factories).
  // Each call is reduced at once to the hardening it does, as bits per receiver.
  const own = new Map();
  const namesDisallow = plain.includes(DISALLOW);
  for (const m of plain.matchAll(JAVA_CONFIG_CALL)) {
    if (code[m.index] !== plain[m.index]) continue;
    const comma = m[3].lastIndexOf(",");
    if (comma === -1) continue;
    const name = m[3].slice(0, comma);
    const feature = featureOf(name, m.index);
    // A feature from a loop or a map (`setFeature(e.getKey(), e.getValue())`) in a file that names the
    // DOCTYPE feature: that is most likely the one it sets, so it counts as hardened.
    // A constant with another name (`XMLConstants.FEATURE_SECURE_PROCESSING`) is not that one.
    const bit = !feature && !/(?:^|[.\s])[A-Z][A-Z0-9_]*\s*$/.test(name) && m[2] === "setFeature" && namesDisallow ? H_DISALLOW : hardeningBit(m[2], feature, truthOf(m[3].slice(comma + 1).trim()));
    if (bit) own.set(m[1], (own.get(m[1]) || 0) | bit);
  }
  // Objects made from a factory (its SAXParser, that parser's XMLReader): hardening them counts for it.
  // The bits flow from a derived object up to the factory it came from. Each name gains at most
  // five bits, and is queued only when it gains one, so this is linear in the edges; hardened()
  // is then a lookup. (Walking the graph per factory was quadratic.)
  const parents = new Map();
  for (const m of code.matchAll(JAVA_DERIVED)) {
    if (!parents.has(m[1])) parents.set(m[1], new Set());
    parents.get(m[1]).add(m[2]);
  }
  const bits = new Map(own);
  const queue = [...own.keys()];
  while (queue.length) {
    const name = queue.pop();
    const b = bits.get(name);
    for (const p of parents.get(name) || []) {
      const pb = bits.get(p) || 0;
      if ((pb | b) !== pb) { bits.set(p, pb | b); queue.push(p); }
    }
  }
  const hardened = (v, kind) => {
    const b = bits.get(v) || 0;
    if (b & H_DTD_EMPTY) return true;
    if (kind === "XMLInputFactory") return Boolean(b & H_STAX_OFF);
    if (b & H_DISALLOW) return true;
    return Boolean(b & H_GENERAL) && Boolean(b & H_PARAMETER);
  };
  // Names handed to a call (`XmlUtil.harden(dbf)`): such a factory may be hardened there, so it says
  // nothing. Logging, printing and null checks do not configure it.
  const passed = new Set();
  for (const m of code.matchAll(JAVA_CALL_ARGS)) {
    if (NOT_A_HARDENER.has(m[1])) continue;
    for (const a of m[2].split(",")) {
      const n = /^\s*(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*$/.exec(a);
      if (n) passed.add(n[1]);
    }
  }
  // Per file: a servlet or controller in this file reads request or upload data.
  const tainted = JAVA_SOURCE.test(code);
  const hits = [];
  for (const m of code.matchAll(JAVA_FACTORY)) {
    const after = code.slice(m.index + m[0].length, m.index + m[0].length + 200);
    // Used at once (`newInstance().newDocumentBuilder()`): never configured, whatever the result is named.
    const chained = /^\s*\)\s*\.\s*(?:newDocumentBuilder|newSAXParser|createXMLStreamReader|createXMLEventReader|parse)\s*\(/.test(after);
    if (!chained) {
      const v = assignedName(code, m.index);
      // Not stored (returned, passed on): the caller may configure it.
      if (!v || hardened(v, m[1]) || passed.has(v)) continue;
    }
    hits.push({ line: lineAt(m.index), what: m[1] === "XMLInputFactory" ? "XMLInputFactory with DTDs and external entities on" : `${m[1]} without the ${DISALLOW} feature`, tainted, confidence: "likely" });
  }
  return hits;
}

/**
 * The name a factory call at `at` is assigned to (`dbf = `, `this.dbf = `, after a cast), or null.
 * Read back past a package (`javax.xml.parsers.`) and any whitespace, so a blanked comment between
 * `=` and the call does not push the name out of the window. Each step reads characters once.
 */
function assignedName(code, at) {
  let j = at;
  for (let step = 0; step < 9; step++) {
    let k = j;
    while (k > 0 && /\s/.test(code[k - 1])) k--;
    if (step < 8 && code[k - 1] === ".") {
      let p = k - 1;
      while (p > 0 && /\s/.test(code[p - 1])) p--;
      let q = p;
      while (q > 0 && q > p - 64 && /[\w$]/.test(code[q - 1])) q--;
      if (q < p && /[a-z_$]/.test(code[q])) { j = q; continue; }
    }
    j = k;
    break;
  }
  const m = /(?<![\w$])(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*=\s*(?:\(\s*[\w$.]+\s*\)\s*)?$/.exec(code.slice(Math.max(0, j - 200), j));
  return m && !/^(?:return|new|throw)$/.test(m[1]) ? m[1] : null;
}

// ── The scan ───────────────────────────────────────────────────────────────

/**
 * Findings for a repository: one per file, with every line counted.
 * @param {string} repoPath
 * @param {{ refused?: object[], ignoredDirs?: Set<string> }} [opts] - files that could not be read go to
 *   `refused` (the scan is incomplete); `ignoredDirs` (absolute, from gitIgnored) are not entered
 */
export function scanXxe(repoPath, { refused = [], ignoredDirs = null } = {}) {
  const root = resolve(repoPath);
  const wants = (name) => !TEST_FILE.test(name) && (CODE_FILE.test(name) || PY_FILE.test(name) || JAVA_FILE.test(name));
  const skipDirs = ignoredDirs ? new Set([...ignoredDirs].map((d) => resolve(d))) : null;
  const { files, truncated } = walkFiles(root, { wants, skip: SKIP, ignoredDirs: skipDirs });
  if (truncated) refused.push({ path: join(root, "(repository)"), reason: `it has more than ${WALK_MAX_FILES} files, so the XML parser check stopped reading` });
  const findings = [];
  for (const full of files) {
    const rel = relative(root, full).split(sep).join("/");
    const name = rel.split("/").pop();
    let text;
    try {
      text = readRepoFile(full, { root, label: rel, maxBytes: XXE_MAX_BYTES });
    } catch (e) {
      if (isRefused(e)) { refused.push(e); continue; }
      if (e.code === "ENOENT") continue;
      refused.push({ path: full, reason: `it could not be read (${e.code || e.message})` });
      continue;
    }
    const onIncomplete = (reason) => refused.push({ path: full, reason, message: `${rel} was not fully checked: ${reason}`, partial: true });
    const hits = xxeSightings(text, name, { onIncomplete }).sort((a, b) => a.line - b.line);
    if (!hits.length) continue;
    // Reached by request data, and not safe by default since lxml 5.0 (which version runs is not read).
    const reached = hits.filter((h) => h.tainted && !h.fixedByDefault);
    const sure = hits.filter((h) => h.confidence !== "potential");
    const top = reached.find((h) => h.confidence !== "potential") || reached[0] || sure[0] || hits[0];
    const lines = [...new Set(hits.map((h) => h.line))];
    const more = lines.length > 1 ? ` (${lines.length} places: lines ${lines.slice(0, 8).join(", ")}${lines.length > 8 ? ", …" : ""})` : "";
    const kinds = [...new Set(hits.map((h) => h.what))].slice(0, 4).join("; ");
    const finding = {
      severity: reached.length ? "high" : "medium",
      title: `XML parser loads external entities in ${rel}`,
      description: `\`${rel}\` line ${top.line}${more} sets up an XML parser that loads external entities: ${kinds}. A document with a DOCTYPE can then make the server read local files (\`file:///etc/passwd\`) or call internal addresses.${top.tainted ? " Request or upload data reaches the parser in this file." : " Penthera saw no request data reach it in this file; it matters as soon as the XML comes from outside."}`,
      remediation: "Turn external entities and DTDs off: in Java, factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true); in lxml, XMLParser(resolve_entities=False, no_network=True) or defusedxml; in libxmljs, drop noent. Then re-scan.",
      url: rel,
      file: rel,
      line: top.line,
      templateId: XXE_RULE,
      category: "xxe",
      source: "static-analysis",
      confidence: top.confidence,
    };
    if (top.tainted) finding.tainted = true;
    findings.push(finding);
  }
  return findings;
}
