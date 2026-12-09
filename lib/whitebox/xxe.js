/**
 * XML parsers set up to load external entities (XXE, CWE-611), for
 * `penthera --repo`. One rule, `xml-external-entities`, read in three
 * languages:
 *
 *   JavaScript, TypeScript  libxmljs or libxmljs2 with `noent: true` (or
 *                           `replaceEntities: true`): the parser substitutes
 *                           entities, external ones included
 *   Python                  lxml with `resolve_entities=True`; an lxml parse of
 *                           request data with the default parser (lxml before
 *                           5.0 resolves entities by default, a possible match);
 *                           xml.sax with the external-entities feature turned on
 *   Java                    a DocumentBuilderFactory or SAXParserFactory that is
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
 * in Java), else medium. Lexed source only: a setting in a comment or a string
 * is not code. Precision first: a Java factory passed to a helper may be
 * hardened there, so it says nothing.
 *
 * Work per file is bounded: every pattern is linear, brackets are paired in
 * one pass, and the argument text read for taint is charged to a budget of
 * WORK_FACTOR times the file's length. Past it the finding stays and is
 * treated as reached by request data (high), never dropped.
 */
import { join, relative, resolve, sep } from "node:path";
import { readRepoFile, isRefused } from "../fs-safe.js";
import { lexJs, bracketPairs } from "./js-lex.js";
import { lexPy } from "./py-lex.js";
import { walkFiles, lineIndex, CODE_FILE, COMMON_SKIP, WALK_MAX_FILES } from "./walk.js";
import { blankComments } from "./crypto-inventory.js";
import { taintedNames } from "./code-sinks.js";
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
const JAVA_HINT = /ParserFactory|DocumentBuilderFactory|XMLInputFactory/;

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
 * language. Exported for tests.
 */
export function xxeSightings(text, name) {
  if (CODE_FILE.test(name)) return JS_HINT.test(text) ? jsSightings(text) : [];
  if (PY_FILE.test(name)) return PY_HINT.test(text) ? pySightings(text) : [];
  if (JAVA_FILE.test(name)) return JAVA_HINT.test(text) ? javaSightings(text) : [];
  return [];
}

// ── JavaScript ─────────────────────────────────────────────────────────────

const LIBXML_IMPORT = /(?:\brequire\s*\(\s*|\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)["'`](?:libxmljs2?)["'`]/;
// `noent: true`, `"noent": true`, `replaceEntities: 1`, `noent: !0`.
const JS_ENTITY_OPTION = /(?:(?<![\w$.])(noent|replaceEntities)|(["'])(noent|replaceEntities)\2)[ \t]*:[ \t]*(?:true\b|1\b|!0\b)/g;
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

const PY_LXML_IMPORT = /^[ \t]*(?:from[ \t]+lxml\b|import[ \t]+lxml\b)/m;
const PY_RESOLVE_TRUE = /(?<![\w.])resolve_entities[ \t]*=[ \t]*(?:True|1)\b/g;
const PY_RESOLVE_FALSE = /(?<![\w.])resolve_entities[ \t]*=[ \t]*(?:False|0|None)\b/;
// lxml module aliases and imported functions.
const PY_FROM_LXML_MODULE = /^[ \t]*from[ \t]+lxml[ \t]+import[ \t]+\(?([^)\n]{1,2000})/gm;
const PY_IMPORT_LXML_ETREE = /^[ \t]*import[ \t]+lxml\.(etree|objectify)(?:[ \t]+as[ \t]+([A-Za-z_]\w*))?/gm;
const PY_FROM_LXML_ETREE = /^[ \t]*from[ \t]+lxml\.(?:etree|objectify)[ \t]+import[ \t]+\(?([^)\n]{1,2000})/gm;
const PY_PARSE_FUNCS = new Set(["fromstring", "XML", "parse", "iterparse", "fromstringlist", "XMLID"]);
const PY_SET_FEATURE = /(?<![\w])setFeature[ \t]*\(/g;
const PY_EXTERNAL_FEATURE = /feature_external_(?:ges|pes)\b|external-(?:general|parameter)-entities/;
const PY_ASSIGN = /^[ \t]*([A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*)*)[ \t]*(?::[^=\n]{1,200})?=(?!=)/gm;
const PY_UPLOAD_PARAM = /(?<![\w.])([A-Za-z_]\w*)[ \t]*:[ \t]*(?:fastapi\.)?UploadFile\b/g;
const PY_PARSER_ASSIGN = /^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*(?:[A-Za-z_][\w.]*\.)?XMLParser[ \t]*\(/gm;

/** `a as b, c` → [["a", "b"], ["c", "c"]]. */
function importNames(list) {
  return list.split(",").map((p) => p.trim().split(/\s/).filter(Boolean)).filter((t) => /^[A-Za-z_]\w*$/.test(t[0]) && (t.length === 1 || (t.length === 3 && t[1] === "as"))).map((t) => [t[0], t[2] || t[0]]);
}

function pySightings(text) {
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
  const hasLxml = PY_LXML_IMPORT.test(code);
  const names = pyTaintedNames(code, expr);
  const taints = (s) => PY_SOURCE.test(s) || mentions(s, names);
  const hits = [];

  if (hasLxml) {
    // resolve_entities=True anywhere in code: the keyword is lxml's alone.
    for (const m of code.matchAll(PY_RESOLVE_TRUE)) {
      const open = code.lastIndexOf("(", m.index);
      const call = open === -1 ? null : argsOf(open);
      const args = call && call.to >= m.index ? expr.slice(call.from, call.to) : "";
      // The parser is reached by request data if the call that builds it, or any lxml parse in the file, is.
      hits.push({ index: m.index, what: "lxml resolve_entities=True", tainted: null, own: args, confidence: "likely" });
    }
    // Default parsers: an lxml parse of request data, with no parser= that turns entities off.
    const modules = new Set();
    const funcs = new Set();
    for (const m of code.matchAll(PY_FROM_LXML_MODULE)) for (const [a, b] of importNames(m[1])) if (a === "etree" || a === "objectify") modules.add(b);
    for (const m of code.matchAll(PY_IMPORT_LXML_ETREE)) modules.add(m[2] || `lxml.${m[1]}`);
    for (const m of code.matchAll(PY_FROM_LXML_ETREE)) for (const [a, b] of importNames(m[1])) if (PY_PARSE_FUNCS.has(a)) funcs.add(b);
    // Parsers built in this file, by name: "off" (resolve_entities=False), "on" (=True, already a
    // hit above) or "default".
    const parsers = new Map();
    const parserKind = (args) => (PY_RESOLVE_FALSE.test(args) ? "off" : /(?<![\w.])resolve_entities[ \t]*=[ \t]*(?:True|1)\b/.test(args) ? "on" : "default");
    for (const m of code.matchAll(PY_PARSER_ASSIGN)) {
      const call = argsOf(m.index + m[0].length - 1);
      parsers.set(m[1], parserKind(code.slice(call.from, call.to)));
    }
    const callee = new RegExp(String.raw`(?<![\w.])(?:(${[...modules].map((s) => s.replace(/\./g, "\\.")).join("|") || "(?!)"})[ \t]*\.[ \t]*(${[...PY_PARSE_FUNCS].join("|")})|(${[...funcs].join("|") || "(?!)"}))[ \t]*\(`, "g");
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
      const arg = kw ? code.slice(kw[0], kw[1]).replace(/^\s*parser\s*=/, "") : positional[1] ? code.slice(...positional[1]) : null;
      if (arg !== null && !/^\s*None\s*$/.test(arg)) {
        const name = /^\s*([A-Za-z_]\w*)\s*$/.exec(arg);
        const inline = /XMLParser\s*\(/.test(arg) ? parserKind(arg) : null;
        const kind = inline ?? (name ? parsers.get(name[1]) : undefined);
        // A parser from elsewhere may turn entities off: say nothing. "on" is already a hit.
        if (kind !== "default") continue;
      }
      hits.push({ index: m.index, what: `lxml ${m[2] || m[3]}() of request data with the default parser`, tainted: true, confidence: "potential", fallback: true });
    }
    if (cut) for (const h of hits) if (h.tainted === null) h.tainted = true;
  }

  // xml.sax: setFeature(feature_external_ges, True)
  for (const m of code.matchAll(PY_SET_FEATURE)) {
    const { from, to } = argsOf(m.index + m[0].length - 1);
    const args = plain.slice(from, to);
    const parts = args.split(",");
    if (parts.length < 2 || !PY_EXTERNAL_FEATURE.test(parts[0])) continue;
    if (!/^\s*(?:True|1)\s*$/.test(parts.slice(1).join(","))) continue;
    hits.push({ index: m.index, what: "xml.sax external entities feature turned on", tainted: null, own: "", confidence: "likely" });
  }

  if (!hits.length) return [];
  // An explicit setting is reached by request data when the call that sets it, or any parse in the
  // file, takes request data: an lxml parse function or a .parse/.parseString/.feed call.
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
    .map((h) => ({ line: lineAt(h.index), what: h.what, tainted: h.tainted ?? (taints(h.own) || anyParseTainted()), confidence: h.confidence }));
}

/**
 * Names that hold request data in a Python file: one pass in file order over
 * plain assignments (`data = request.get_data()`, `f = request.files["x"]`,
 * `a, b = x, request.json`), plus parameters typed UploadFile. A name used
 * before its assignment, attributes and calls into other functions are not
 * followed (docs/xxe.md, limits).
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

const JAVA_FACTORY = /\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\s*\.\s*(?:newInstance|newDefaultInstance|newNSInstance|newDefaultNSInstance|newFactory|newDefaultFactory)\s*\(/g;
// receiver.setFeature(args) / receiver.setAttribute(args), with an optional `this.`; one line of arguments.
const JAVA_CONFIG_CALL = /(?<![\w$.])(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\.\s*(setFeature|setAttribute|setProperty)\s*\(([^()\n]{0,400})\)/g;
const JAVA_PASSED = /[(,]\s*(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*(?=[,)])/g;
const JAVA_STRING_CONST = /\b([A-Za-z_$][\w$]*)\s*=\s*"([^"\n]{0,300})"/g;
const DISALLOW = "disallow-doctype-decl";
const GENERAL = "external-general-entities";
const PARAMETER = "external-parameter-entities";
// StAX: either property off stops external entities.
const STAX_OFF = /(?:^|\.)(?:SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES)$|^javax\.xml\.stream\.(?:supportDTD|isSupportingExternalEntities)$/;

function javaSightings(text) {
  // Comments blanked, strings kept; and a copy with string contents blanked too.
  const plain = blankComments(text, "go");
  const code = blankComments(text, "go", { strings: true });
  const lineAt = lineIndex(plain);
  // String constants defined in the file, by name: FEATURE = "http://apache.org/xml/features/disallow-doctype-decl".
  const consts = new Map();
  for (const m of plain.matchAll(JAVA_STRING_CONST)) if (code[m.index] === plain[m.index]) consts.set(m[1], m[2]);
  // The feature or attribute a call names: a string literal, a constant from this file, or a name that says it.
  const featureOf = (arg) => {
    const a = arg.trim();
    const lit = /^"([^"]*)"$/.exec(a);
    if (lit) return lit[1];
    const last = a.split(".").pop();
    if (consts.has(last)) return consts.get(last);
    if (/DISALLOW_?DOCTYPE/i.test(last)) return DISALLOW;
    if (/EXTERNAL_?GENERAL_?ENTIT/i.test(last)) return GENERAL;
    if (/EXTERNAL_?PARAMETER_?ENTIT/i.test(last)) return PARAMETER;
    if (/^ACCESS_EXTERNAL_DTD$/.test(last)) return "ACCESS_EXTERNAL_DTD";
    if (/^(?:SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES)$/.test(last)) return last;
    return "";
  };
  // Every setFeature/setAttribute call in the file, by receiver name, in one pass: a lookup per
  // factory, never a scan per factory (one regex per name was quadratic in the factories).
  const calls = new Map();
  for (const m of plain.matchAll(JAVA_CONFIG_CALL)) {
    if (code[m.index] !== plain[m.index]) continue;
    const comma = m[3].lastIndexOf(",");
    if (comma === -1) continue;
    if (!calls.has(m[1])) calls.set(m[1], []);
    calls.get(m[1]).push({ kind: m[2], feature: featureOf(m[3].slice(0, comma)), value: m[3].slice(comma + 1).trim() });
  }
  const hardened = (v, kind) => {
    const list = calls.get(v) || [];
    if (kind === "XMLInputFactory") return list.some((c) => c.kind === "setProperty" && STAX_OFF.test(c.feature) && /^(?:false|Boolean\.FALSE|java\.lang\.Boolean\.FALSE)$/.test(c.value));
    const on = (f, val) => list.some((c) => c.kind === "setFeature" && c.feature.includes(f) && c.value === val);
    if (on(DISALLOW, "true")) return true;
    if (on(GENERAL, "false") && on(PARAMETER, "false")) return true;
    return list.some((c) => c.kind === "setAttribute" && c.feature.endsWith("ACCESS_EXTERNAL_DTD") && c.value === '""');
  };
  // Names handed to a call (`XmlUtil.harden(dbf)`): such a factory may be hardened there, so it says nothing.
  const passed = new Set();
  for (const m of code.matchAll(JAVA_PASSED)) passed.add(m[1]);
  // Per file: a servlet or controller in this file reads request or upload data.
  const tainted = JAVA_SOURCE.test(code);
  const hits = [];
  for (const m of code.matchAll(JAVA_FACTORY)) {
    const before = code.slice(Math.max(0, m.index - 200), m.index);
    // `dbf = `, `this.dbf = `, a cast, and a package before the class name (`javax.xml.parsers.`).
    const assigned = /(?:(?<![\w$])(?:this\s*\.\s*)?([A-Za-z_$][\w$]*))\s*=\s*(?:\(\s*[\w$.]+\s*\)\s*)?(?:[a-z_$][\w$]*\s*\.\s*){0,8}$/.exec(before);
    const after = code.slice(m.index + m[0].length, m.index + m[0].length + 200);
    const chained = /^\s*\)\s*\.\s*(?:newDocumentBuilder|newSAXParser|createXMLStreamReader|createXMLEventReader)\s*\(/.test(after);
    if (assigned) {
      const v = assigned[1];
      if (hardened(v, m[1]) || passed.has(v)) continue;
    } else if (!chained) continue;
    hits.push({ line: lineAt(m.index), what: m[1] === "XMLInputFactory" ? "XMLInputFactory with DTDs and external entities on" : `${m[1]} without the ${DISALLOW} feature`, tainted, confidence: "likely" });
  }
  return hits;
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
    const hits = xxeSightings(text, name).sort((a, b) => a.line - b.line);
    if (!hits.length) continue;
    const reached = hits.filter((h) => h.tainted);
    const sure = hits.filter((h) => h.confidence !== "potential");
    const top = reached.find((h) => h.confidence !== "potential") || reached[0] || sure[0] || hits[0];
    const lines = [...new Set(hits.map((h) => h.line))];
    const more = lines.length > 1 ? ` (${lines.length} places: lines ${lines.slice(0, 8).join(", ")}${lines.length > 8 ? ", …" : ""})` : "";
    const kinds = [...new Set(hits.map((h) => h.what))].slice(0, 4).join("; ");
    const finding = {
      severity: top.tainted ? "high" : "medium",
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
