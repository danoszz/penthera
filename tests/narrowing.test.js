/**
 * Narrowed values at eval and shell sinks (lib/whitebox/narrowing.js, E23).
 *
 * A hit is lowered to an info note only when the proof and the line veto both
 * agree. Every "fake narrowing" case below looks like a check and is not one:
 * each must stay a finding (checklist rows 24, 25, 29). Sources are written as
 * text in memory; nothing here is executed.
 */
import { describe, it, expect, afterAll } from "vitest";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { findSinks, scanCodeSinks, taintedNames, stripComments } from "../lib/whitebox/code-sinks.js";
import { regexKind, escapeRegExp } from "../lib/whitebox/narrowing.js";

// Split so Penthera's own scans do not read these strings as sinks.
const EVAL = ["ev", "al"].join("");
const EXEC = ["ex", "ec"].join("");
const CP = ["child", "_process"].join("");

const head = `const cp = require("${CP}");\n`;
const patterns = (src) => findSinks(src).map((h) => h.pattern).sort();
const fn = (body) => `${head}async function handler(req, res) {\n${body}\n  res.json({ ok: true });\n}\nmodule.exports = { handler };\n`;

describe("narrowing: real narrowing becomes a note", () => {
  const cases = [
    ["a choice between two literals, then eval", `  const input = req.query.q || "";\n  const flag = ["true", "1"].includes(String(input).toLowerCase()) ? "true" : "false";\n  ${EVAL}(flag);`, "eval-narrowed"],
    ["a number, then new Function", `  const input = req.body || "";\n  const n = parseFloat(String(input));\n  const num = n;\n  new Function("return (" + String(num) + ");")();`, "eval-narrowed"],
    ["an anchored word list, then vm", `  const input = req.headers.origin || "";\n  if (!/^(asc|desc)$/.test(String(input))) { res.status(400).json({ error: "invalid" }); return; }\n  const order = input;\n  vm.runInNewContext(String(order), { Math });`, "eval-narrowed"],
    ["an exact-match allowlist, then exec", `  const input = req.headers["user-agent"] || "";\n  if (!["ls", "cat"].includes(input)) { res.status(403).json({ error: "forbidden" }); return; }\n  const bin = input;\n  cp.${EXEC}("echo " + bin, () => {});`, "command-injection-narrowed"],
    ["a let written in try and catch before the guard", `  let data;\n  try { data = JSON.parse(req.body).value || ""; }\n  catch (e) { data = String(req.body); }\n  if (!["ls", "date"].includes(data)) { throw new Error("forbidden"); }\n  const bin = data;\n  cp.${EXEC}Sync("echo " + bin);`, "command-injection-narrowed"],
    ["a zod regex with safeParse", `  const { z } = require("zod");\n  const parsed = z.string().regex(/^(asc|desc)$/).safeParse(req.body.name);\n  if (!parsed.success) { return res.status(400).end(); }\n  const name = parsed.data;\n  cp.${EXEC}("echo " + name, () => {});`, "command-injection-narrowed"],
  ];
  for (const [label, body, pattern] of cases) {
    it(label, () => expect(patterns(fn(body))).toEqual([pattern]));
  }

  it("the scan reports the note as info, titled so it never reads as the finding", () => {
    const dir = mkdtempSync(join(tmpdir(), "penthera-narrow-"));
    try {
      writeFileSync(join(dir, "h.js"), fn(cases[3][1]));
      const f = scanCodeSinks(dir);
      expect(f).toHaveLength(1);
      expect(f[0]).toMatchObject({ severity: "info", narrowed: true, title: "Narrowed shell command in h.js", category: "code-pattern" });
      expect(f[0].description).toContain("`bin`");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("a file with a narrowed and a raw call keeps one finding, no note", () => {
    const dir = mkdtempSync(join(tmpdir(), "penthera-narrow-"));
    try {
      writeFileSync(join(dir, "h.js"), fn(`${cases[3][1]}\n  cp.${EXEC}("echo " + req.query.other);`));
      const f = scanCodeSinks(dir);
      expect(f.map((x) => [x.title, x.severity])).toEqual([["command-injection in h.js", "critical"]]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("narrowing: fake narrowing stays a finding", () => {
  const guard = (cond) => `  const input = req.query.c || "";\n  if (${cond}) { return res.status(403).end(); }\n  const bin = input;\n  cp.${EXEC}("echo " + bin);`;
  const fakes = [
    ["the guard checks another name", `  const input = req.query.c || "";\n  const mode = req.query.m || "";\n  if (!["ls"].includes(mode)) { return res.status(403).end(); }\n  cp.${EXEC}("echo " + input);`],
    ["the guard does not exit", `  const input = req.query.c || "";\n  if (!["ls"].includes(input)) { console.log("odd"); }\n  cp.${EXEC}("echo " + input);`],
    ["the guard exits only sometimes", `  const input = req.query.c || "";\n  if (!["ls"].includes(input)) { if (req.query.strict) return; }\n  cp.${EXEC}("echo " + input);`],
    ["the guard is not negated", guard(`["ls"].includes(input)`)],
    ["the guard is an else-if", `  const input = req.query.c || "";\n  if (req.query.skip) { console.log(1); } else if (!["ls"].includes(input)) { return; }\n  cp.${EXEC}("echo " + input);`],
    ["the guard has an else", `  const input = req.query.c || "";\n  if (!["ls"].includes(input)) { return; } else { console.log(2); }\n  cp.${EXEC}("echo " + input);`],
    ["the guard sits in a block that ends before the sink", `  const input = req.query.c || "";\n  if (req.query.x) { if (!["ls"].includes(input)) { return; } }\n  cp.${EXEC}("echo " + input);`],
    ["the guard sits in a switch case", `  const input = req.query.c || "";\n  switch (req.query.k) {\n    case "a": if (!["ls"].includes(input)) { return; }\n    case "b": cp.${EXEC}("echo " + input);\n  }`],
    ["the regex has the m flag", guard(`!/^(ls|cat)$/m.test(input)`)],
    ["the regex has the g flag", guard(`!/^(ls|cat)$/g.test(input)`)],
    ["the regex is not anchored", guard(`!/(ls|cat)/.test(input)`)],
    ["the regex allows any character", guard(`!/^(ls|.*)$/.test(input)`)],
    ["the character class allows a semicolon", guard(`!/^[a-z;]+$/.test(input)`)],
    ["the character class allows \\s", guard(`!/^[\\sa-z]+$/.test(input)`)],
    ["the character class is negated", guard(`!/^[^;]+$/.test(input)`)],
    ["includes on a string, not an array", guard(`!"ls,cat".includes(input)`)],
    ["a let written after the guard", `  let input = req.query.c || "";\n  if (!["ls"].includes(input)) { return; }\n  input = req.query.d;\n  cp.${EXEC}("echo " + input);`],
    ["a let written in a closure before the guard", `  let input = "ls";\n  const later = () => { input = req.query.d; };\n  if (!["ls"].includes(input)) { return; }\n  later();\n  cp.${EXEC}("echo " + input);`],
    ["an alias taken before the guard", `  const input = [req.query.c];\n  const ref = input;\n  if (!/^(ls)$/.test(input)) { return; }\n  ref.push("; id");\n  cp.${EXEC}("echo " + input);`],
    ["the narrowed name is shadowed by a parameter", `  const input = req.query.c || "";\n  if (!["ls"].includes(input)) { return; }\n  [req.query.d].forEach((input) => cp.${EXEC}("echo " + input));`],
    ["the sink adds another request value", `  const input = req.query.c || "";\n  if (!["ls"].includes(input)) { return; }\n  cp.${EXEC}("echo " + input + req.query.d);`],
    ["the sink adds a tainted name", `  const input = req.query.c || "";\n  const more = req.query.d;\n  if (!["ls"].includes(input)) { return; }\n  cp.${EXEC}("echo " + input + more);`],
    ["String is rebound in the file", `  const String = (x) => req.query.d;\n  const input = req.query.c || "";\n  if (!["ls"].includes(String(input))) { return; }\n  cp.${EXEC}("echo " + input);`],
    ["a prototype is patched in the file", `  RegExp.prototype.test = () => true;\n  const input = req.query.c || "";\n  if (!/^(ls)$/.test(input)) { return; }\n  cp.${EXEC}("echo " + input);`],
    ["zod with a transform after the regex", `  const p = z.string().regex(/^[a-z]+$/).transform((v) => v + req.query.d).safeParse(req.body.n);\n  if (!p.success) { return; }\n  const name = p.data;\n  cp.${EXEC}("echo " + name);`],
    ["zod result read before the guard", `  const p = z.string().regex(/^[a-z]+$/).safeParse(req.body.n);\n  tamper(p);\n  if (!p.success) { return; }\n  const name = p.data;\n  cp.${EXEC}("echo " + name);`],
    ["the sink comes before the guard", `  const input = req.query.c || "";\n  cp.${EXEC}("echo " + input);\n  if (!["ls"].includes(input)) { return; }`],
    // Blind review, round 1 (B1 to B6, F1): each must stay a finding.
    ["B1: the value goes on past a line break", `  const n = parseInt(req.query.n)\n    + req.query.c;\n  cp.${EXEC}("echo " + n);`],
    ["B1: an alias goes on past a line break", `  const input = req.query.c || "";\n  if (!["ls"].includes(input)) { return; }\n  const w = input\n    || req.query.d;\n  cp.${EXEC}("echo " + w);`],
    ["B2: the guard is the body of a braceless if", `  const input = req.query.c || "";\n  if (req.query.fast)\n    if (!["ls"].includes(input)) return;\n  cp.${EXEC}("echo " + input);`],
    ["B2: the guard is the body of a braceless while", `  const input = req.query.c || "";\n  while (req.query.loop)\n    if (!["ls"].includes(input)) return;\n  cp.${EXEC}("echo " + input);`],
    ["B2: the guard is the body of a braceless for", `  const input = req.query.c || "";\n  for (const k of req.query.list || [])\n    if (!["ls"].includes(input)) return;\n  cp.${EXEC}("echo " + input);`],
    ["B2: zod guard under a braceless if", `  const { z } = require("zod");\n  const p = z.string().regex(/^[a-z]+$/).safeParse(req.query.x);\n  if (req.query.fast)\n    if (!p.success) return;\n  const v = p.data;\n  cp.${EXEC}("echo " + v);`],
    ["B3: else far before the guard", `  const input = req.query.c || "";\n  if (req.query.skip) { console.log(1); } else\n            if (!["ls"].includes(input)) return;\n  cp.${EXEC}("echo " + input);`],
    ["B3: else and a comment before the guard", `  const input = req.query.c || "";\n  if (req.query.skip) { console.log(1); } else /* strict */\n  if (!["ls"].includes(input)) return;\n  cp.${EXEC}("echo " + input);`],
    ["B4: a hoisted function runs the sink before the guard", `  const input = req.query.c || "";\n  run();\n  if (!["ls"].includes(input)) return;\n  function run() { cp.${EXEC}("echo " + input); }`],
    ["B5: a character class that allows a whole command", `  const input = req.query.c || "";\n  if (!/^[a-zA-Z0-9 _.-]+$/.test(input)) { return; }\n  cp.${EXEC}(input);`],
    ["B5: a character class that allows options", `  const input = req.query.c || "";\n  if (!/^[a-zA-Z0-9 =._-]+$/.test(input)) { return; }\n  cp.${EXEC}("tar -czf b.tgz " + input);`],
    ["B5: a character class that allows dots, for a path", `  const input = req.query.c || "";\n  if (!/^[a-zA-Z0-9._]+$/.test(input)) { return; }\n  cp.${EXEC}("rm -rf /srv/up/" + input);`],
    ["B5: a narrow class as the program itself", `  const input = req.query.c || "";\n  if (!/^[a-z]+$/.test(input)) { return; }\n  cp.${EXEC}(input);`],
    ["zod from a local object, not the zod package", `  const z = { string: () => ({ regex: () => ({ safeParse: (v) => ({ success: true, data: v }) }) }) };\n  const p = z.string().regex(/^[a-z]+$/).safeParse(req.query.x);\n  if (!p.success) { return; }\n  const v = p.data;\n  cp.${EXEC}("echo " + v);`],
    // Blind review, round 3 (H2): a character class never narrows a shell command.
    ["H2: a class after cd &&", `  const t = req.query.t || "";\n  if (!/^[a-z0-9]+$/.test(t)) return;\n  cp.${EXEC}("cd /srv/app && " + t);`],
    ["H2: a class after sudo", `  const t = req.query.t || "";\n  if (!/^[a-z0-9]+$/.test(t)) return;\n  cp.${EXEC}("sudo " + t);`],
    ["H2: a class inside $( )", `  const t = req.query.t || "";\n  if (!/^[a-z0-9]+$/.test(t)) return;\n  cp.${EXEC}("echo $(" + t + ")");`],
    ["H2: a class piped to sh", `  const t = req.query.t || "";\n  if (!/^[a-z0-9]+$/.test(t)) return;\n  cp.${EXEC}("echo " + t + " | sh");`],
    ["a second declaration shadows the guarded name", `  const input = req.query.c || "";\n  if (!["ls"].includes(input)) { return; }\n  {\n    const input = req.query.d;\n    cp.${EXEC}("echo " + input);\n  }`],
  ];
  for (const [label, body] of fakes) {
    it(label, () => expect(patterns(fn(body))).toContain("command-injection"));
  }

  const evalFakes = [
    ["a choice with a request branch", `  const v = req.query.a ? "x" : req.query.b;\n  ${EVAL}(v);`],
    ["a nested choice that can yield request data", `  const v = req.query.a ? req.query.b : "x" ? "y" : "z";\n  ${EVAL}(v);`],
    ["a number plus request text", `  const n = parseFloat(req.query.n) + req.query.s;\n  ${EVAL}(n);`],
    ["a number or request text", `  const n = parseFloat(req.query.n) || req.query.s;\n  ${EVAL}(n);`],
    ["a number turned back into text with more", `  const n = parseFloat(req.query.n);\n  ${EVAL}(String(n).concat(req.query.s));`],
    ["a shadowed parseFloat", `  const parseFloat = (x) => x;\n  const n = parseFloat(req.query.n);\n  ${EVAL}(n);`],
    ["a character-class guard is not enough for eval", `  const input = req.query.c || "";\n  if (!/^[a-z.]+$/.test(input)) { return; }\n  const code = input;\n  ${EVAL}(code);`],
    ["a let choice", `  let v = req.query.a ? "x" : "y";\n  v = req.query.b;\n  ${EVAL}(v);`],
    ["B1: a number goes on past a line break", `  const n = parseInt(req.query.n)\n    + req.query.code;\n  ${EVAL}(n);`],
    ["B1: a number goes on with ||", `  const n = Number(req.query.n)\n    || req.query.code;\n  ${EVAL}(n);`],
    ["B1: a choice goes on past a line break", `  const v = req.query.a ? "a" : "b"\n    + req.query.code;\n  ${EVAL}(v);`],
    ["B1: a member chain on the next line", `  const n = parseInt(req.query.n)\n    .constructor.constructor(req.query.code)();\n  ${EVAL}(n);`],
    ["B6: parseFloat destructured from a module", `  const { parseFloat } = require("./util");\n  const n = parseFloat(req.query.code);\n  ${EVAL}(n);`],
    ["B6: parseFloat patched on global", `  global.parseFloat = (s) => s;\n  const n = parseFloat(req.query.code);\n  ${EVAL}(n);`],
    ["a choice used in a template with request data", "  const v = req.query.a ? \"x\" : \"y\";\n  " + EVAL + "(`${v}${req.query.b}`);"],
  ];
  for (const [label, body] of evalFakes) {
    it(label, () => expect(patterns(fn(body))).toContain("eval"));
  }
});

describe("escapeRegExp (PR 360, CodeQL)", () => {
  it("escapes the backslash and every metacharacter", () => {
    const raw = "a\\b$c.d*e+f?g(h)i[j]k{l}m|n^o/p-q";
    const re = new RegExp(`^${escapeRegExp(raw)}$`);
    expect(re.test(raw)).toBe(true);
    expect(re.test("a\\bXc.d*e+f?g(h)i[j]k{l}m|n^o/p-q")).toBe(false);
    expect(new RegExp(escapeRegExp("\\")).test("x\\y")).toBe(true);
  });
  it("names with $ still narrow, and only themselves", () => {
    expect(patterns(fn(`  const $in = req.query.c || "";\n  if (!["ls"].includes($in)) { return; }\n  const $b = $in;\n  cp.${EXEC}("echo " + $b);`))).toEqual(["command-injection-narrowed"]);
    // `$` is a literal in the veto's patterns, not "end of line": a second declaration of `b$`
    // in a nested block is still seen, and the finding stays.
    expect(patterns(fn(`  const a$ = req.query.c || "";\n  if (!["ls"].includes(a$)) { return; }\n  const b$ = a$;\n  cp.${EXEC}("echo " + b$);`))).toEqual(["command-injection-narrowed"]);
    expect(patterns(fn(`  const a$ = req.query.c || "";\n  if (!["ls"].includes(a$)) { return; }\n  const b$ = a$;\n  { const b$ = req.query.d; }\n  cp.${EXEC}("echo " + b$);`))).toEqual(["command-injection"]);
  });
});

describe("narrowing: guard regexes", () => {
  it("reads word lists and shell-safe classes only", () => {
    expect(regexKind("^(asc|desc|name)$")).toBe("set");
    expect(regexKind("^(?:a|b)$")).toBe("set");
    expect(regexKind("^[a-zA-Z0-9 _.%\\-]+$")).toBe("charset");
    expect(regexKind("^[a-z]{1,8}$")).toBe("charset");
    for (const bad of ["^(a|b)", "(a|b)$", "^(a|.)$", "^[\\w]+$", "^[^a]+$", "^[a-z]+", "^[!-~]+$", "^[a-z'\"]+$", "^[a-z\\\\]+$", "^[a-z$]+$", "^[a-z?]+$"]) {
      expect(regexKind(bad), bad).toBe(null);
    }
    // Shell metacharacters but no quote or backslash: inside SQL quotes only, never a shell or eval.
    for (const text of ["^[a-z;]+$", "^[a-z|]+$", "^[a-zA-Z0-9_.#\\-]+$"]) expect(regexKind(text), text).toBe("textclass");
  });
});

describe("taint: sources and flows added for E23", () => {
  const names = (src) => [...taintedNames(stripComments(src))];
  it("Koa fields, raw bodies and getters", () => {
    for (const s of ["ctx.cookies.get(\"t\")", "ctx.request.rawBody", "ctx.query.id", "ctx.params.id", "ctx.headers.host", "ctx.get(\"x\")", "req.rawBody", "req.get(\"x\")", "(req as any).rawBody"]) {
      expect(names(`const v = ${s};\n`), s).toContain("v");
    }
  });
  it("NestJS parameter decorators", () => {
    expect(names(`class C {\n  async run(@Headers("user-agent") ua: string, @Body() dto: Dto, @Param("id") id: string) {}\n}\n`)).toEqual(expect.arrayContaining(["ua", "dto", "id"]));
  });
  it("a typed declaration taints the name, not the type", () => {
    const n = names(`const data: string = req.body;\nfunction f(x: string) {}\n`);
    expect(n).toContain("data");
    expect(n).not.toContain("string");
  });
  it("F1: a typed declarator before the tainted one", () => {
    expect(names(`let a: number, b = req.query.cmd;\n`)).toContain("b");
  });
  it("array destructuring, for-of and push", () => {
    expect(names(`const [first] = String(req.query.a).split(",");\n`)).toContain("first");
    expect(names(`const parts = [];\nfor (const t of String(req.query.a).split(",")) { parts.push(t); }\nconst joined = parts.join(",");\n`)).toEqual(expect.arrayContaining(["t", "parts", "joined"]));
  });
  it("finds the command injection the baseline missed", () => {
    expect(patterns(`${head}const go = async (ctx) => {\n  const v = ctx.request.headers.referer || "";\n  const parts = [];\n  for (const t of String(v).split(",")) { parts.push(t); }\n  const data = parts.join(",");\n  cp.${EXEC}("echo " + data, () => {});\n};\n`)).toEqual(["command-injection"]);
    expect(patterns(`import * as cp from "${CP}";\nclass C {\n  async run(@Headers("user-agent") ua: string) {\n    const data: string = ua.trim();\n    cp.${EXEC}("echo " + data);\n  }\n}\n`)).toEqual(["command-injection"]);
  });
});

describe("narrowing: work stays bounded on crafted input (rows 15, 17, 27)", () => {
  const time = (src) => { const t = Date.now(); findSinks(src); return Date.now() - t; };
  const big = (unit, n) => unit.repeat(n);
  it("many guards, aliases and sinks in one file", () => {
    const unit = `  const a = req.query.c;\n  if (!["ls"].includes(a)) { return; }\n  const b = a;\n  cp.${EXEC}("echo " + b);\n`;
    const src = fn(big(unit, 6000));
    expect(src.length).toBeGreaterThan(500000);
    expect(time(src)).toBeLessThan(15000);
  }, 30000);
  it("long whitespace and question marks around a choice", () => {
    const src = fn(`  const v = c ? "a" : "b";${" ".repeat(400000)}?"${"a".repeat(1000)}\n  ${EVAL}(v);`);
    expect(time(src)).toBeLessThan(10000);
  }, 30000);
  // Blind review round 1, D1 and D2: one long line of sinks, and one narrowed name per line.
  it("one long line of eval calls (D1)", () => {
    expect(time(`async function h(req, res) {\n${`${EVAL}(a);`.repeat(500000)}}\n`)).toBeLessThan(10000);
  }, 30000);
  it("a narrowed name per line, each with a sink (D2)", () => {
    let s = "async function h(req, res) {\n";
    for (let i = 0; s.length < 1500000; i++) s += `const v${i} = req.query.a ? "a" : "b";\n${EVAL}(v${i});\n`;
    expect(time(s + "}\n")).toBeLessThan(10000);
  }, 30000);
  it("deep nesting between a let and its guard", () => {
    const src = fn(`  let v = "ls";\n${"  if (x) {\n".repeat(20000)}${"  }\n".repeat(20000)}  if (!["ls"].includes(v)) { return; }\n  cp.${EXEC}("echo " + v + req.query.q);`);
    expect(time(src)).toBeLessThan(10000);
  }, 30000);
});

afterAll(() => {});
