/**
 * lib/whitebox/xxe.js after the blind review of 2.6.0: every way to import
 * lxml that the line patterns read is still read, a byte-order mark hides no
 * first line, and a long file of blank lines stays cheap.
 */
import { cpuMs } from "./fixtures/cpu-time.js";
import { describe, it, expect, afterAll } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { xxeSightings, scanXxe } from "../lib/whitebox/xxe.js";

const temps = [];
afterAll(() => { for (const d of temps) rmSync(d, { recursive: true, force: true }); });
const lines = (text, name = "a.py") => xxeSightings(text, name).map((h) => h.line);
const crlf = (t) => t.replace(/\n/g, "\r\n");

describe("lxml imports", () => {
  const explicit = "from flask import request\np = XMLParser(resolve_entities=True)\nfromstring(request.data, p)\n";
  it.each([
    ["a submodule", "from lxml.html import XHTMLParser, fromstring\n"],
    ["etree out of a submodule", "from lxml.html import etree\n"],
    ["a deeper submodule", "from lxml.html.clean import Cleaner\n"],
    ["a submodule, imported whole", "import lxml.html\n"],
    ["a blank before the dot", "from lxml .etree import x\n"],
    ["blanks around the dot", "from lxml . etree import x\n"],
    ["blanks around the dot of an import", "import lxml . html as h\n"],
  ])("resolve_entities=True is found after %s", (_, imports) => {
    for (const t of [imports + explicit, crlf(imports + explicit), "\uFEFF" + imports + explicit]) {
      const hits = xxeSightings(t, "a.py");
      expect(hits.map((h) => [h.line, h.tainted])).toEqual([[3, true]]);
    }
  });

  it.each([
    ["from lxml \\\nimport etree\n", "etree.fromstring", 4],
    ["from \\\n  lxml import \\\n  etree as E\n", "E.fromstring", 5],
    ["from lxml .etree import fromstring as f\n", "f", 3],
    ["from lxml. \\\n  etree import (\n  fromstring as f,\n)\n", "f", 6],
    ["import lxml . etree as E\n", "E.fromstring", 3],
    ["import os; from lxml import etree\n", "etree.fromstring", 3],
    ["x = (\nfrom lxml import etree\n", "etree.fromstring", 4],
  ])("the names of %j are read, with either line break", (imports, call, line) => {
    const t = `${imports}from flask import request\n${call}(request.data)\n`;
    expect(lines(t)).toEqual([line]);
    expect(lines(crlf(t))).toEqual([line]);
  });

  it("a file that does not import lxml says nothing", () => {
    for (const imports of ["", "from lxmlx import etree\n", "import lxmlx.etree\n", "# from lxml import etree\n", "s = 'from lxml import etree'\n"]) expect(lines(imports + explicit)).toEqual([]);
  });
});

describe("a byte-order mark", () => {
  it("hides no first line and moves no line number", () => {
    expect(lines("\uFEFFfrom lxml import etree\nfrom flask import request\netree.fromstring(request.data)\n")).toEqual([3]);
    expect(lines('\uFEFFimport x from "libxmljs2"; x.parseXml(req.body, { noent: true });\n', "a.js")).toEqual([1]);
    expect(lines("\uFEFFDocumentBuilderFactory d = DocumentBuilderFactory.newInstance();\n", "A.java")).toEqual([1]);
  });

  it("is dropped in a scan of files too", () => {
    const dir = mkdtempSync(join(tmpdir(), "penthera-fr260-a-"));
    temps.push(dir);
    writeFileSync(join(dir, "app.py"), "\uFEFFfrom lxml import etree\nfrom flask import request\netree.fromstring(request.data)\n");
    const refused = [];
    expect(scanXxe(dir, { refused }).map((f) => [f.file, f.line])).toEqual([["app.py", 3]]);
    expect(refused).toEqual([]);
  });
});

describe("the work stays bounded", () => {
  it("a million blank lines, and imports under open brackets", () => {
    const use = "from flask import request\ne = etree.fromstring(request.data)\n";
    const blank = `from lxml import etree\n${"\n".repeat(1024 * 1024)}${use}`;
    expect(lines(blank)).toEqual([1024 * 1024 + 3]);
    expect(cpuMs(() => lines(blank), { runs: 3 })).toBeLessThan(1000);
    const open = `x = (\n${"from lxml . etree import (a\n".repeat(20000)})\n`;
    const told = [];
    expect(cpuMs(() => xxeSightings(open, "a.py", { onIncomplete: (r) => told.push(r) }), { runs: 3 })).toBeLessThan(1500);
    expect(told[0]).toMatch(/work budget/);
  });
});
