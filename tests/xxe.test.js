/**
 * xml-external-entities: XML parsers set up to load external entities (XXE,
 * CWE-611), in JavaScript (libxmljs), Python (lxml, xml.sax) and Java
 * (DocumentBuilderFactory, SAXParserFactory). High when request or upload
 * data reaches the parser, else medium. Ordinary XML code stays quiet.
 */
import { cpuMs } from "./fixtures/cpu-time.js";
import { describe, it, expect, afterAll } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { scanRepo } from "../src/scan-repo.js";
import { xxeSightings, scanXxe, XXE_RULE, XXE_RULES } from "../lib/whitebox/xxe.js";
import { TOOL_BY_NAME } from "../src/mcp/tools.js";
import { plainWords } from "../src/report/plain.js";
import { buildBrief } from "../src/report/brief.js";

const temps = [];
afterAll(() => { for (const d of temps) rmSync(d, { recursive: true, force: true }); });
function repo(files) {
  const dir = mkdtempSync(join(tmpdir(), "penthera-xxe-"));
  temps.push(dir);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}
const see = (text, name) => xxeSightings(text, name);
const lines = (text, name) => see(text, name).map((h) => h.line);
const reached = (text, name) => see(text, name).map((h) => h.tainted);

describe("JavaScript: libxmljs", () => {
  const ROUTE = `import libxmljs from "libxmljs";
export async function POST(req) {
  const body = await req.text();
  const doc = libxmljs.parseXml(body, { noent: true });
  return Response.json({ root: doc.root().name() });
}
`;
  it("reports noent: true, high when the request body reaches the parse", () => {
    expect(see(ROUTE, "route.ts")).toEqual([{ line: 4, what: "libxmljs noent: true", tainted: true, confidence: "likely" }]);
  });

  it("reads require, libxmljs2, quoted keys, replaceEntities, 1 and !0", () => {
    expect(lines(`const lx = require("libxmljs2");\nconst d = lx.parseXmlString(x, { "noent": true });\n`, "a.js")).toEqual([2]);
    expect(lines(`const lx = require('libxmljs');\nconst opts = {\n  replaceEntities: 1,\n};\nlx.parseXml(s, opts);\n`, "a.cjs")).toEqual([3]);
    expect(lines(`import * as lx from "libxmljs";\nlx.parseXml(s, { noent: !0 })\n`, "a.mjs")).toEqual([2]);
  });

  it("is medium when no request data reaches a parse call in the file", () => {
    expect(reached(`import lx from "libxmljs";\nexport const read = (path) => lx.parseXml(fs.readFileSync(path, "utf8"), { noent: true });\n`, "a.js")).toEqual([false]);
  });

  it("follows request data through names (taintedNames) and uploads", () => {
    expect(reached(`const lx = require("libxmljs");\napp.post("/u", (req, res) => {\n  const xml = req.file.buffer.toString();\n  const doc = lx.parseXml(xml, { noent: true });\n});\n`, "server.js")).toEqual([true]);
    expect(reached(`const lx = require("libxmljs");\napp.post("/u", (req, res) => {\n  const { body } = req;\n  lx.parseXml(body.xml, { noent: true });\n});\n`, "server.js")).toEqual([true]);
  });

  it("stays quiet on ordinary libxmljs code and on settings that are not code", () => {
    for (const src of [
      `import lx from "libxmljs";\nlx.parseXml(body);\n`,
      `import lx from "libxmljs";\nlx.parseXml(body, { noent: false, nonet: true });\n`,
      `import lx from "libxmljs";\n// lx.parseXml(body, { noent: true })\nlx.parseXml(body);\n`,
      `import lx from "libxmljs";\nconst help = "pass { noent: true } to expand entities";\n`,
      `import lx from "libxmljs";\nconst o = { noentity: true, xnoent: true };\n`,
      // noent without libxmljs is some other library's option
      `const o = { noent: true };\n`,
      `import { DOMParser } from "@xmldom/xmldom";\nnew DOMParser().parseFromString(req.body, "text/xml");\n`,
      `import { parseStringPromise } from "xml2js";\nawait parseStringPromise(req.body, { explicitArray: false });\n`,
      `import { XMLParser } from "fast-xml-parser";\nnew XMLParser({ processEntities: true }).parse(req.body);\n`,
    ]) expect(see(src, "a.ts"), src).toEqual([]);
  });
});

describe("Python: lxml and xml.sax", () => {
  const FLASK = `from flask import Flask, request
from lxml import etree

app = Flask(__name__)

@app.post("/import")
def upload():
    data = request.files["doc"].read()
    parser = etree.XMLParser(resolve_entities=True)
    tree = etree.fromstring(data, parser)
    return tree.tag
`;
  it("reports resolve_entities=True, high when request data reaches a parse", () => {
    expect(see(FLASK, "app.py")).toEqual([{ line: 9, what: "lxml resolve_entities=True", tainted: true, confidence: "likely" }]);
  });

  it("reports resolve_entities=True as medium when nothing from the request reaches a parse", () => {
    expect(see(`from lxml import etree\nP = etree.XMLParser(resolve_entities=True)\ndef load(path):\n    return etree.parse(path, P)\n`, "a.py")).toEqual([{ line: 2, what: "lxml resolve_entities=True", tainted: false, confidence: "likely" }]);
  });

  it("a parse of request data with the default parser is a possible match (lxml before 5.0)", () => {
    const hits = see(`from lxml import etree\nfrom flask import request\ndef x():\n    return etree.fromstring(request.data)\n`, "a.py");
    expect(hits).toEqual([{ line: 4, what: "lxml fromstring() of request data with the default parser (lxml before 5.0 loads external entities)", tainted: true, confidence: "potential", fixedByDefault: true }]);
  });

  it("reads lxml aliases and imported functions", () => {
    expect(lines(`import lxml.etree as LET\ndef x(request):\n    body = request.body\n    return LET.XML(body)\n`, "views.py")).toEqual([4]);
    expect(lines(`from lxml.etree import fromstring as fs\ndef x():\n    return fs(request.get_data())\n`, "a.py")).toEqual([3]);
    expect(lines(`from lxml import objectify\nfrom fastapi import UploadFile\nasync def up(f: UploadFile):\n    raw = await f.read()\n    return objectify.fromstring(raw)\n`, "a.py")).toEqual([5]);
  });

  it("stays quiet on a hardened parser, a parser from elsewhere, and on data not from the request", () => {
    for (const src of [
      `from lxml import etree\nP = etree.XMLParser(resolve_entities=False, no_network=True)\ndef x():\n    return etree.fromstring(request.data, P)\n`,
      `from lxml import etree\ndef x():\n    return etree.fromstring(request.data, parser=etree.XMLParser(resolve_entities=False))\n`,
      `from lxml import etree\nfrom app.xml import SAFE_PARSER\ndef x():\n    return etree.fromstring(request.data, SAFE_PARSER)\n`,
      `from lxml import etree\ndef x(path):\n    return etree.parse(path)\n`,
      `from lxml import etree\ntree = etree.fromstring(open("feed.xml", "rb").read())\n`,
      `from lxml import etree\n# etree.XMLParser(resolve_entities=True)\nhelp = "resolve_entities=True expands entities"\n`,
      `import xml.etree.ElementTree as ET\ndef x():\n    return ET.fromstring(request.data)\n`,
      `import xml.etree.ElementTree as etree\ndef x():\n    return etree.fromstring(request.data)\n`,
      `from xml.dom import minidom\ndef x():\n    return minidom.parseString(request.data)\n`,
      `import defusedxml.ElementTree as ET\ndef x():\n    return ET.fromstring(request.data)\n`,
      `import xml.sax\np = xml.sax.make_parser()\np.parse(request.stream)\n`,
      `import xml.sax\nfrom xml.sax.handler import feature_external_ges\np = xml.sax.make_parser()\np.setFeature(feature_external_ges, False)\n`,
      // resolve_entities without lxml imported is not lxml's
      `P = XMLParser(resolve_entities=True)\n`,
    ]) expect(see(src, "a.py"), src).toEqual([]);
  });

  it("reports xml.sax with the external-entities feature turned on", () => {
    expect(lines(`import xml.sax\nfrom xml.sax.handler import feature_external_ges\np = xml.sax.make_parser()\np.setFeature(feature_external_ges, True)\n`, "a.py")).toEqual([4]);
    expect(lines(`import xml.sax\np = xml.sax.make_parser()\np.setFeature("http://xml.org/sax/features/external-general-entities", True)\n`, "a.py")).toEqual([3]);
    expect(lines(`import xml.sax.handler as h\np.setFeature(h.feature_external_pes, 1)\n`, "a.py")).toEqual([2]);
  });

  it("a comment between setFeature( and the feature does not hide it", () => {
    expect(see(`import xml.sax\np = xml.sax.make_parser()\np.setFeature(  # ${"x".repeat(220)}\n    feature_external_ges, True)\n`, "a.py").length).toBe(1);
  });

  it("an unclosed string does not hide a setting after it", () => {
    expect(lines(`from lxml import etree\nx = "never closed\nP = etree.XMLParser(resolve_entities=True)\n`, "a.py")).toEqual([3]);
  });
});

describe("Java: parser factories", () => {
  const CONTROLLER = `package app;
import javax.xml.parsers.DocumentBuilderFactory;

@RestController
public class ImportController {
  @PostMapping("/import")
  public String importXml(@RequestBody String xml) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml))).getDocumentElement().getNodeName();
  }
}
`;
  it("reports a DocumentBuilderFactory without disallow-doctype-decl, high in a controller that takes the body", () => {
    expect(see(CONTROLLER, "ImportController.java")).toEqual([{ line: 8, what: "DocumentBuilderFactory without the disallow-doctype-decl feature", tainted: true, confidence: "likely" }]);
  });

  it("reports a SAXParserFactory chained straight to a parser, medium without request data", () => {
    expect(see(`class A {\n  void f(File in) throws Exception {\n    SAXParserFactory.newInstance().newSAXParser().parse(in, handler);\n  }\n}\n`, "A.java")).toEqual([{ line: 3, what: "SAXParserFactory without the disallow-doctype-decl feature", tainted: false, confidence: "likely" }]);
  });

  it("reads servlet readers and uploads as request data", () => {
    expect(reached(`class S extends HttpServlet {\n  void doPost(HttpServletRequest request, HttpServletResponse r) throws Exception {\n    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n    f.newDocumentBuilder().parse(request.getInputStream());\n  }\n}\n`, "S.java")).toEqual([true]);
    expect(reached(`class U {\n  String up(MultipartFile file) throws Exception {\n    SAXParserFactory f = SAXParserFactory.newInstance();\n    f.newSAXParser().parse(file.getInputStream(), h);\n    return "";\n  }\n}\n`, "U.java")).toEqual([true]);
  });

  it("stays quiet on a hardened factory, in every accepted form", () => {
    for (const src of [
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n`,
      `static final String FEATURE = "http://apache.org/xml/features/disallow-doctype-decl";\nvoid f() {\n  DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n  dbf.setFeature(FEATURE, true);\n}\n`,
      `private static final DocumentBuilderFactory DBF = DocumentBuilderFactory.newInstance();\nstatic {\n  DBF.setFeature(XmlConstants.DISALLOW_DOCTYPE_DECL, true);\n}\n`,
      `SAXParserFactory spf = SAXParserFactory.newInstance();\nspf.setFeature("http://xml.org/sax/features/external-general-entities", false);\nspf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);\n`,
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");\n`,
      `this.factory = DocumentBuilderFactory.newInstance();\nthis.factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n`,
      // handed to a helper that may harden it: say nothing
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\nXmlSecurity.harden(dbf);\n`,
      // returned to a caller that configures it
      `static DocumentBuilderFactory factory() { return DocumentBuilderFactory.newInstance(); }\n`,
      // a comment and a string are not code
      `// DocumentBuilderFactory.newInstance().newDocumentBuilder()\nString s = "DocumentBuilderFactory.newInstance().newDocumentBuilder()";\n`,
    ]) expect(see(src, "A.java"), src).toEqual([]);
  });

  it("a silencer must be tied: the wrong value, the wrong feature or another factory still reports", () => {
    for (const src of [
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);\n`,
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://xml.org/sax/features/external-general-entities", false);\n`,
      `DocumentBuilderFactory a = DocumentBuilderFactory.newInstance();\nDocumentBuilderFactory b = DocumentBuilderFactory.newInstance();\nb.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n`,
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\nlog.info("set http://apache.org/xml/features/disallow-doctype-decl to true");\n`,
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n// dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n`,
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);\n`,
    ]) expect(see(src, "A.java").length, src).toBe(1);
  });

  // 2.7 review: each of these was a miss on the first version.
  it("a factory used at once is reported whatever the builder is named; logging it or a long comment does not silence it", () => {
    for (const src of [
      // chained, the builder assigned: the name is the builder's, not the factory's
      `DocumentBuilder b = DocumentBuilderFactory.newInstance().newDocumentBuilder();\nXmlSecurity.harden(b);\n`,
      // logged, printed or null-checked: those calls do not configure it
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\nlog.debug("factory {}", dbf);\nObjects.requireNonNull(dbf);\nSystem.out.println(dbf);\n`,
      // a long comment between = and the call
      `DocumentBuilderFactory dbf =\n    /* ${"x".repeat(190)} */\n    DocumentBuilderFactory.newInstance();\n`,
      // a text block holding /* does not blank the rest of the file
      `String doc = """\n  allowed: /api/*\n  """;\nDocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n`,
    ]) expect(see(src, "A.java").length, src).toBe(1);
  });

  it("reads hardening wrapped over lines, Boolean constants, ACCESS_EXTERNAL_DTD on any factory, and the factory's own reader", () => {
    for (const src of [
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature(\n    "http://apache.org/xml/features/disallow-doctype-decl",\n    true);\n`,
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", Boolean.TRUE);\n`,
      `XMLInputFactory xif = XMLInputFactory.newInstance();\nxif.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.FALSE);\n`,
      `XMLInputFactory xif = XMLInputFactory.newInstance();\nxif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");\n`,
      `SAXParserFactory spf = SAXParserFactory.newInstance();\nXMLReader reader = spf.newSAXParser().getXMLReader();\nreader.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n`,
      `SAXParserFactory spf = SAXParserFactory.newInstance();\nSAXParser parser = spf.newSAXParser();\nXMLReader r = parser.getXMLReader();\nr.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n`,
    ]) expect(see(src, "A.java"), src).toEqual([]);
    // Boolean.FALSE on disallow, and a reader of another factory, still report.
    expect(see(`DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", Boolean.FALSE);\n`, "A.java").length).toBe(1);
    expect(see(`SAXParserFactory a = SAXParserFactory.newInstance();\nSAXParserFactory b = SAXParserFactory.newInstance();\nXMLReader r = b.newSAXParser().getXMLReader();\nr.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n`, "A.java").length).toBe(1);
  });

  it("a \"\"\" in a comment or a string opens no text block, and keywords before parentheses are not helpers", () => {
    for (const src of [
      `/** Returns the XML as a text block ("""). */\nDocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n`,
      `// TODO: move to a """ text block\nDocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n`,
      `// ends with """\nDocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n`,
      `String q = "\\"\"\"";\nDocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n`,
      `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\nsynchronized (dbf) { b = dbf.newDocumentBuilder(); }\n`,
      `DocumentBuilderFactory make() {\n  DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n  if (dbf != null) log.info("x");\n  return (dbf);\n}\n`,
    ]) expect(see(src, "A.java").length, src).toBe(1);
    // A real text block with an escaped quote run inside still closes where it should.
    expect(see(`String t = """\n  say \\""" /* not a comment\n  """;\nDocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n`, "A.java").length).toBe(1);
    expect(see(`XMLInputFactory xif = XMLInputFactory.newInstance();\nxif.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.valueOf(false));\n`, "A.java")).toEqual([]);
  });
});

describe("the scan", () => {
  const app = {
    "app/api/import/route.ts": `import libxmljs from "libxmljs";\nexport async function POST(req) {\n  const body = await req.text();\n  return Response.json(libxmljs.parseXml(body, { noent: true }).root().name());\n}\n`,
    "worker/feed.py": `from lxml import etree\nP = etree.XMLParser(resolve_entities=True)\ndef load(path):\n    return etree.parse(path, P)\n`,
    "src/main/java/app/ImportController.java": `class ImportController {\n  String f(@RequestBody String xml) throws Exception {\n    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n    return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml))).toString();\n  }\n}\n`,
    "tests/xxe_fixture.py": `from lxml import etree\nP = etree.XMLParser(resolve_entities=True)\n`,
    "src/test/java/ParserTest.java": `class ParserTest { void t() { DocumentBuilderFactory.newInstance().newDocumentBuilder(); } }\n`,
  };

  it("reports one finding per file with file:line evidence, and skips tests", async () => {
    const r = await scanRepo(repo(app), { quiet: true });
    expect(r.executedProbes).toContain("xxe");
    const ours = r.findings.filter((f) => f.templateId === XXE_RULE).map((f) => [f.file, f.line, f.severity, f.confidence, f.category, !!f.tainted]);
    expect(ours.sort()).toEqual([
      ["app/api/import/route.ts", 4, "high", "likely", "xxe", true],
      ["src/main/java/app/ImportController.java", 3, "high", "likely", "xxe", true],
      ["worker/feed.py", 2, "medium", "likely", "xxe", false],
    ]);
  });

  it("finds nothing in an app that parses XML safely", async () => {
    const r = await scanRepo(repo({
      "app.py": `import xml.etree.ElementTree as ET\nfrom flask import request\ndef x():\n    return ET.fromstring(request.data).tag\n`,
      "server.js": `const { XMLParser } = require("fast-xml-parser");\napp.post("/x", (req, res) => res.json(new XMLParser().parse(req.body)));\n`,
      "Safe.java": `class Safe { void f() throws Exception {\n  DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n  dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n  dbf.newDocumentBuilder();\n} }\n`,
    }), { quiet: true });
    expect(r.findings.filter((f) => f.templateId === XXE_RULE)).toEqual([]);
  });

  it("a file over the read cap makes the scan incomplete, not quiet", () => {
    const dir = repo({ "big.py": `from lxml import etree\nP = etree.XMLParser(resolve_entities=True)\n${"#".repeat(4 * 1024 * 1024)}\n` });
    const refused = [];
    expect(scanXxe(dir, { refused })).toEqual([]);
    expect(refused.length).toBe(1);
  });

  it("explain_finding knows the rule, and the brief shows its own line", async () => {
    for (const id of Object.keys(XXE_RULES)) {
      const { structured } = await TOOL_BY_NAME.get("explain_finding").run({ id });
      expect(structured.known, id).toBe(true);
      expect(structured.action).toMatch(/external entities/);
      expect(structured.references.length).toBeGreaterThan(0);
    }
    const f = { severity: "high", confidence: "likely", templateId: XXE_RULE, category: "xxe", source: "static-analysis", title: "XML parser loads external entities in app.py", url: "app.py", tainted: true };
    expect(plainWords(f).why).toMatch(/XML/);
    const b = buildBrief({ mode: "repo", findings: [f] });
    expect(b.act_on[0].why_it_matters).toBe(plainWords(f).why);
    expect(b.act_on[0].rules).toEqual([XXE_RULE]);
  });
});

describe("work per file is bounded", () => {
  it("a long file of near-matches stays linear (CPU time)", () => {
    const time = (n) => {
      const js = `import lx from "libxmljs";\n${"lx.parseXml(req.body, { noent: false });\n".repeat(n)}const o = { noent: true };\n`;
      const py = `from lxml import etree\n${"etree.fromstring(request.data, parser=P)\n".repeat(n)}`;
      const java = `${"DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n".repeat(n)}`;
      return cpuMs(() => { see(js, "a.js"); see(py, "a.py"); see(java, "A.java"); });
    };
    time(200);
    const small = Math.max(time(2000), 5);
    const big = time(8000);
    // 4x the input: allow 12x, far under the 16x of a quadratic path.
    expect(big).toBeLessThan(small * 12);
  });

  it("one long Python call full of settings, and unclosed setFeature calls, stay linear (CPU time)", () => {
    const time = (n) => {
      const many = `from lxml import etree\nP = etree.XMLParser(${"resolve_entities=True, ".repeat(n)}\n`;
      const open = `import xml.sax\n${"p.setFeature(feature_external_ges, ".repeat(n)}\n`;
      return cpuMs(() => { see(many, "a.py"); see(open, "b.py"); });
    };
    time(200);
    const small = Math.max(time(2000), 5);
    const big = time(8000);
    expect(big).toBeLessThan(small * 12);
  });

  it("many factories against many hardening calls, and a long chain of readers, stay linear (CPU time)", () => {
    const time = (n) => {
      const calls = `${"dbf = DocumentBuilderFactory.newInstance();\n".repeat(n)}${"dbf.setFeature(a, b);\n".repeat(n)}`;
      const chain = `${Array.from({ length: n }, (_, i) => `a${i + 1} = a${i}.getXMLReader();\n`).join("")}${"a0 = SAXParserFactory.newInstance();\n".repeat(n)}`;
      return cpuMs(() => { see(calls, "A.java"); see(chain, "B.java"); });
    };
    time(200);
    const small = Math.max(time(2000), 5);
    const big = time(8000);
    expect(big).toBeLessThan(small * 12);
  });
});

describe("what the blind review of 22 December found", () => {
  const PY = "from flask import request\nfrom lxml import etree\n";
  const dbf = (body) => `import javax.xml.parsers.*;\nclass A { void a(InputStream in) throws Exception {\n DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n ${body}\n dbf.newDocumentBuilder().parse(in); } }\n`;

  it("reads one long name with dollar signs in linear time", () => {
    const text = `class A { DocumentBuilderFactory f; String ${"a$".repeat(500_000)} = 1; }`;
    expect(cpuMs(() => see(text, "A.java"))).toBeLessThan(3_000);
  });

  it("accepts a factory hardened the way OWASP shows it, one variable reused for every feature", () => {
    const steps = ["disallow-doctype-decl", "load-external-dtd"].map((f, i) => `${i ? "" : "String "}FEATURE = "http://apache.org/xml/features/${f}"; dbf.setFeature(FEATURE, ${i === 0});`).join("\n ");
    expect(see(dbf(steps), "A.java")).toEqual([]);
    // The name still holds something else when the call is made.
    expect(lines(dbf('String F = "x"; dbf.setFeature(F, true); F = "http://apache.org/xml/features/disallow-doctype-decl";'), "A.java")).toEqual([3]);
  });

  it("accepts a feature built from parts, and features set in a loop over a map", () => {
    expect(see(dbf('String P = "http://apache.org/xml/features/"; dbf.setFeature(P + "disallow-doctype-decl", true);'), "A.java")).toEqual([]);
    expect(see(dbf('var F = Map.of("http://apache.org/xml/features/disallow-doctype-decl", true); for (var e : F.entrySet()) dbf.setFeature(e.getKey(), e.getValue());'), "A.java")).toEqual([]);
  });

  it("does not take FEATURE_SECURE_PROCESSING for the DOCTYPE feature", () => {
    const log = 'log.info("disallow-doctype-decl");';
    expect(lines(dbf(`${log} dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);`), "A.java")).toEqual([3]);
  });

  it("does not take an unsafe or empty default parser for a hardened one", () => {
    for (const p of ["etree.ETCompatXMLParser()", "None", ""]) expect(lines(`${PY}etree.set_default_parser(${p})\nx = etree.fromstring(request.data)\n`, "a.py"), p).toEqual([4]);
  });

  it("reads XMLReaderFactory", () => {
    const reader = (body) => `class A { void a() { XMLReader r = XMLReaderFactory.createXMLReader(); ${body} r.parse(x); } }`;
    expect(lines(reader(""), "A.java")).toEqual([1]);
    expect(see(reader('r.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'), "A.java")).toEqual([]);
  });

  it("reads the setting in the parse call itself, and \"internal\"", () => {
    for (const call of ["etree.iterparse(request.stream, resolve_entities=False)", 'etree.iterparse(request.stream, events=("end",), resolve_entities="internal")', "etree.fromstring(request.data, etree.XMLParser(resolve_entities='internal'))"]) expect(see(`${PY}x = ${call}\n`, "a.py"), call).toEqual([]);
    expect(see(`${PY}etree.set_default_parser(etree.XMLParser(resolve_entities=False))\nx = etree.fromstring(request.data)\n`, "a.py")).toEqual([]);
    // Only words in a string, no setting.
    expect(lines(`${PY}x = etree.iterparse(request.stream, tag="resolve_entities=False")\n`, "a.py")).toEqual([3]);
  });

  it("is high only where lxml's default stayed unsafe until 6.1", () => {
    const severity = (call) => scanXxe(repo({ "a.py": `${PY}x = ${call}\n` }))[0]?.severity;
    expect(severity("etree.fromstring(request.data)")).toBe("medium");
    expect(severity("etree.iterparse(request.stream)")).toBe("high");
    expect(severity("etree.fromstring(request.data, etree.ETCompatXMLParser())")).toBe("high");
    expect(severity("etree.fromstring(request.data, etree.XMLParser(resolve_entities=True))")).toBe("high");
  });

  it("follows a multi-line import, a typed Request and an option set on its own line", () => {
    expect(lines("from flask import request\nfrom lxml import (\n    etree,\n    html,\n)\nx = etree.fromstring(request.data)\n", "a.py")).toEqual([6]);
    expect(lines("from lxml import etree\nasync def up(req: Request):\n    body = await req.body()\n    return etree.fromstring(body)\n", "a.py")).toEqual([4]);
    expect(lines('const libxmljs = require("libxmljs");\nconst o = {};\no.noent = true;\nlibxmljs.parseXml(x, o);\n', "a.js")).toEqual([3]);
    expect(see('const libxmljs = require("libxmljs");\nif (o.noent == true) stop();\n', "a.js")).toEqual([]);
  });

  it("says the rest of the Java code was not checked, beside a finding in it", async () => {
    const result = await scanRepo(repo({ "A.java": dbf("") }));
    expect(buildBrief(result).verdict_line ?? JSON.stringify(buildBrief(result))).toContain("the rest of the code in 1 Java file");
  });
});
