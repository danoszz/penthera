/**
 * SQL and path sinks in JavaScript and TypeScript (code-sinks.js dataSinks, E23 round 3).
 * Sources are text in memory; nothing is executed.
 */
import { describe, it, expect } from "vitest";
import { findSinks } from "../lib/whitebox/code-sinks.js";

const pats = (src) => findSinks(src).map((h) => `${h.pattern}${h.tainted ? "!" : ""}`).sort();
const fn = (body, head = "") => `${head}async function handler(req, res) {\n${body}\n  res.json({ ok: true });\n}\nmodule.exports = { handler };\n`;
const FS = `const fs = require("fs");\nconst path = require("path");\n`;

describe("sql injection", () => {
  it("request data in SQL text", () => {
    expect(pats(fn(`  db.query("SELECT * FROM t WHERE n = '" + req.query.n + "'");`))).toEqual(["sql-injection!"]);
    expect(pats(fn(`  const q = req.body.q;\n  await prisma.$queryRawUnsafe(\`SELECT * FROM t WHERE n = '\${q}'\`);`))).toEqual(["sql-injection!"]);
    expect(pats(fn(`  await knex("t").whereRaw("name = '" + req.query.n + "'");`))).toEqual(["sql-injection!"]);
    expect(pats(fn(`  const sql = "DELETE FROM t WHERE id = " + req.params.id;\n  appDb.prepare(sql).run();`))).toEqual(["sql-injection!"]);
    expect(pats(fn(`  await sequelize.query("SELECT * FROM t WHERE id = " + req.query.id);`))).toEqual(["sql-injection!"]);
  });
  it("parameters, not SQL text, carry the request data", () => {
    expect(pats(fn(`  appDb.prepare("SELECT id, name FROM users WHERE name = ?").all(req.query.n);`))).toEqual([]);
    expect(pats(fn(`  await db.query("SELECT * FROM t WHERE id = $1", [req.query.id]);`))).toEqual([]);
    expect(pats(fn(`  await db.query({ name: "by-id", text: "SELECT * FROM t WHERE id = $1", values: [req.query.id] });`))).toEqual([]);
    expect(pats(fn(`  await db.query({ text: "SELECT * FROM t WHERE id = " + req.query.id });`))).toEqual(["sql-injection!"]);
  });
  it("not SQL: a generic query() with no SQL text", () => {
    expect(pats(fn(`  searchIndex.query(req.query.q);`))).toEqual([]);
    expect(pats(fn(`  cache.get(req.query.key);`))).toEqual([]);
  });
  it("a name inside a SQL string is not data", () => {
    expect(pats(fn(`  const name = req.query.n;\n  appDb.prepare("SELECT id, name FROM users WHERE name = ?").all(name);`))).toEqual([]);
  });
  it("narrowed: a number and a word list; classes in quotes and pg escapes are not narrowing", () => {
    expect(pats(fn(`  const id = parseInt(req.query.id, 10);\n  db.query("SELECT * FROM t WHERE id = " + id);`))).toEqual(["sql-injection-narrowed"]);
    expect(pats(fn(`  const col = req.query.sort || "";\n  if (!["name", "date"].includes(col)) { return res.status(400).end(); }\n  const order = col;\n  db.query("SELECT * FROM t ORDER BY " + order);`))).toEqual(["sql-injection-narrowed"]);
    // Dropped after two reviews found quoting cases they got wrong: these stay findings.
    expect(pats(fn(`  const v = req.query.v || "";\n  if (!/^[a-zA-Z0-9_.#-]+$/.test(v)) { return res.status(400).end(); }\n  const name = v;\n  await User.findAll({ where: sequelize.literal("name = '" + name + "'") });`))).toEqual(["sql-injection!"]);
    expect(pats(fn(`  db.query("SELECT * FROM t ORDER BY " + escapeIdentifier(String(req.query.c)));`, `const { escapeIdentifier } = require("pg");\n`))).toEqual(["sql-injection!"]);
  });
  it("tagged templates and other tags stay findings (re-review N2)", () => {
    for (const arg of ["String.raw`SELECT * FROM t WHERE id = ${req.query.id}`", "dedent`SELECT * FROM t WHERE id = ${req.query.id}`", "sql`SELECT * FROM t WHERE id = ` + req.query.id"]) {
      expect(pats(fn(`  await db.query(${arg});`)), arg).toEqual(["sql-injection!"]);
    }
    expect(pats(fn("  await prisma.$queryRawUnsafe(sql`SELECT * FROM t WHERE id = ${req.query.id}`);"))).toEqual(["sql-injection!"]);
    expect(pats(fn(`  proc.query("SELECT * FROM t WHERE id = " + req.query.id);`))).toEqual(["sql-injection!"]);
  });
  it("re-review N1: a semicolon-free file with many declarations stays fast", () => {
    let s = "async function h(req, res) {\n  const q = req.query.q\n  db.query(q)\n";
    for (let i = 0; s.length < 1500000; i++) s += `  const v${i} = ${i}\n`;
    const t = Date.now();
    findSinks(s + "}\n");
    expect(Date.now() - t).toBeLessThan(10000);
  }, 30000);
  it("fake narrowing stays a finding", () => {
    // A plain class outside quotes: `1 OR 1` needs no quote.
    expect(pats(fn(`  const v = req.query.v || "";\n  if (!/^[a-zA-Z0-9 ]+$/.test(v)) { return; }\n  const id = v;\n  db.query("SELECT * FROM t WHERE id = " + id);`))).toContain("sql-injection!");
    // A class with a quote, inside quotes.
    expect(pats(fn(`  const v = req.query.v || "";\n  if (!/^[a-z']+$/.test(v)) { return; }\n  const n = v;\n  db.query("SELECT * FROM t WHERE n = '" + n + "'");`))).toContain("sql-injection!");
    // Quotes that don't match.
    expect(pats(fn(`  const v = req.query.v || "";\n  if (!/^[a-z;]+$/.test(v)) { return; }\n  const n = v;\n  db.query("SELECT * FROM t WHERE n = '" + n + "\\"");`))).toContain("sql-injection!");
    // escapeIdentifier that is not pg's.
    expect(pats(fn(`  db.query("SELECT * FROM t ORDER BY " + escapeIdentifier(req.query.c));`, `const escapeIdentifier = (s) => s;\n`))).toContain("sql-injection!");
    expect(pats(fn(`  db.query("SELECT * FROM t ORDER BY " + escapeIdentifier(req.query.c));`, `const { escapeIdentifier } = require("./my-pg");\n`))).toContain("sql-injection!");
  });
  it("blind review round 3: escapes next to quotes, quote parity, placeholders, local escapes", () => {
    const pg = `const { escapeLiteral, escapeIdentifier } = require("pg");\n`;
    // M1: escapeLiteral adds its own quotes; inside more quotes they cancel.
    expect(pats(fn(`  db.query("SELECT * FROM t WHERE n = '" + escapeLiteral(req.query.n) + "'");`, pg))).toContain("sql-injection!");
    expect(pats(fn(`  db.query("SELECT * FROM t WHERE id = '" + escapeIdentifier(req.query.c) + "'");`, pg))).toContain("sql-injection!");
    // M1: a local escapeLiteral silences nothing.
    expect(pats(fn(`  function escapeLiteral(s) { return "'" + s + "'"; }\n  db.query("SELECT * FROM t WHERE n = " + escapeLiteral(req.query.n));`, `const { escapeLiteral } = require("pg");\n`))).toContain("sql-injection!");
    // M2: the left quote closes a string.
    expect(pats(fn(`  const v = req.query.v || "";\n  if (!/^[a-zA-Z0-9 =]+$/.test(v)) { return; }\n  const w = v;\n  db.query("SELECT * FROM t WHERE a = 'x'" + w + "'x'");`))).toContain("sql-injection!");
    expect(pats(fn(`  const v = req.query.v || "";\n  if (!/^[a-z:]+$/.test(v)) { return; }\n  const w = v;\n  db.query("SELECT * FROM t WHERE a = '" + w + "'");`))).toContain("sql-injection!");
    // M2: a placeholder mark inside quotes.
    expect(pats(fn(`  const v = req.query.v || "";\n  if (!/^[a-zA-Z0-9 ?]+$/.test(v)) { return; }\n  const w = v;\n  db.query("SELECT * FROM t WHERE a = '" + w + "' AND b = ?", [req.query.b]);`))).toContain("sql-injection!");
  });
  it("blind review round 3: path.join and an empty class keep the finding", () => {
    expect(pats(fn(`  const R = path.join("/srv/data", req.query.f);\n  if (!R.startsWith("/srv/data/")) { return; }\n  fs.rmSync(R, { recursive: true });`, FS))).toContain("path-traversal!");
    expect(pats(fn(`  const d = req.query.d || "";\n  if (!/^[a-z0-9_]*$/.test(d)) { return; }\n  const e = d;\n  fs.rmSync("/srv/uploads/" + e, { recursive: true });`, FS))).toContain("path-traversal!");
  });
  it("blind review round 3: one long line of escape calls stays fast (H4)", () => {
    const t = Date.now();
    findSinks(fn(`  db.query("SELECT 1" + ${"escapeLiteral(req.query.a) + ".repeat(40000)}"x");`, `const { escapeLiteral } = require("pg");\n`));
    findSinks(`const x = \`const { ${"escapeLiteral, ".repeat(60000)}\`;\n` + fn(`  db.query("SELECT 1 " + escapeLiteral(req.query.a));`, `const { escapeLiteral } = require("pg");\n`));
    expect(Date.now() - t).toBeLessThan(15000);
  }, 30000);
});

describe("sql: blind review round 3, M4", () => {
  it("SQL text it now reads", () => {
    for (const body of [
      "  const sql = `\n    SELECT * FROM users WHERE id = ${req.query.id}\n  `;\n  await db.query(sql);",
      `  const base = "SELECT * FROM users";\n  await db.query(base + " WHERE id = " + req.query.id);`,
      `  await pool.promise().query("SELECT * FROM t WHERE id = " + req.query.id);`,
      `  db.exec("DELETE FROM t WHERE id = " + req.query.id);`,
      `  await Prisma.raw("SELECT * FROM t WHERE id = " + req.query.id);`,
      `  await trx.raw("SELECT * FROM t WHERE id = " + req.query.id);`,
      `  db.query("/* by id */ SELECT * FROM t WHERE id = " + req.query.id);`,
      `  db.query("(SELECT * FROM t WHERE id = " + req.query.id + ")");`,
      `${"  { const sql = \"x\"; }\n".repeat(20)}  const sql = "SELECT * FROM t WHERE id = " + req.query.id;\n  db.query(sql);`,
    ]) expect(pats(fn(body)), body.slice(0, 60)).toContain("sql-injection!");
  });
  it("a tagged template is reported like any argument: the tag's name proves nothing", () => {
    expect(pats(fn("  await db.query(sql`SELECT * FROM t WHERE id = ${req.query.id}`);"))).toEqual(["sql-injection!"]);
    expect(pats(fn("  const sql = String.raw;\n  await db.query(sql`SELECT * FROM t WHERE id = ${req.query.id}`);"))).toEqual(["sql-injection!"]);
  });
  it("a shell runner's exec is not SQL", () => {
    expect(pats(fn(`  cp.exec("SELECT " + req.query.x);`))).not.toContain("sql-injection!");
  });
});

describe("method names that are Object's own", () => {
  it("x.constructor(), x.toString() and x.hasOwnProperty() don't throw", () => {
    expect(() => findSinks(fn(`  const C = x.constructor(1);\n  y.toString();\n  z.hasOwnProperty("a");\n  w.__proto__(2);\n  db.query("SELECT * FROM t WHERE id = " + req.query.id);`))).not.toThrow();
    expect(pats(fn(`  x.constructor(1);\n  db.query("SELECT * FROM t WHERE id = " + req.query.id);`))).toEqual(["sql-injection!"]);
  });
});

describe("path traversal: a folder check with a non-literal base (PR 360)", () => {
  const HEAD = `import { readFileSync, existsSync, rmSync } from "node:fs";\nimport { join, normalize, resolve, sep } from "node:path";\n`;
  const srv = (body) => `${HEAD}export function serve(dir) {\n  const root = resolve(dir);\n  return (req, res) => {\n    const p = decodeURIComponent(new URL(req.url, "http://x").pathname);\n${body}\n  };\n}\n`;
  it("narrows resolve(base, x) and normalize(join(base, x)) checked with base + sep", () => {
    expect(pats(srv(`    const file = resolve(root, "." + p);\n    if (!file.startsWith(root + sep)) { res.writeHead(403).end(); return; }\n    return readFileSync(file);`))).toEqual(["path-traversal-narrowed"]);
    expect(pats(srv(`    const file = normalize(join(root, p));\n    if (file !== root && !file.startsWith(root + sep)) { res.writeHead(403).end(); return; }\n    return existsSync(file);`))).toEqual(["path-traversal-narrowed"]);
    expect(pats(srv(`    const file = resolve(root, "." + p);\n    if (!file.startsWith(root + "/")) return;\n    return readFileSync(file);`))).toEqual(["path-traversal-narrowed"]);
  });
  const stays = [
    ["the guard on a different variable", `    const file = resolve(root, "." + p);\n    const other = resolve(root, "x");\n    if (!other.startsWith(root + sep)) return;\n    return readFileSync(file);`],
    ["a let reassigned after the guard", `    let file = resolve(root, "." + p);\n    if (!file.startsWith(root + sep)) return;\n    file = p;\n    return readFileSync(file);`],
    ["startsWith(base) without the separator", `    const file = resolve(root, "." + p);\n    if (!file.startsWith(root)) return;\n    return readFileSync(file);`],
    ["the guard in a branch that doesn't return", `    const file = resolve(root, "." + p);\n    if (!file.startsWith(root + sep)) { console.log("outside"); }\n    return readFileSync(file);`],
    ["the guard after the read", `    const file = resolve(root, "." + p);\n    const out = readFileSync(file);\n    if (!file.startsWith(root + sep)) return;\n    return out;`],
    ["a let mutated between the value and the guard", `    let file = resolve(root, "." + p);\n    file += "/../..";\n    if (!file.startsWith(root + sep)) return;\n    return readFileSync(file);`],
    ["the guard under a braceless if", `    const file = resolve(root, "." + p);\n    if (p.length > 3)\n      if (!file.startsWith(root + sep)) return;\n    return readFileSync(file);`],
    ["a base from the request", `    const base = new URL(req.url, "http://x").searchParams.get("dir");\n    const file = resolve(base, "." + p);\n    if (!file.startsWith(base + sep)) return;\n    return readFileSync(file);`],
    ["a let base", `    let b = root;\n    const file = resolve(b, "." + p);\n    if (!file.startsWith(b + sep)) return;\n    b = "/";\n    return readFileSync(file);`],
    ["the guard checks a different base", `    const other = resolve("/tmp");\n    const file = resolve(root, "." + p);\n    if (!file.startsWith(other + sep)) return;\n    return readFileSync(file);`],
    ["|| in place of &&", `    const file = resolve(root, "." + p);\n    if (file !== root || !file.startsWith(root + sep)) return;\n    return readFileSync(file);`],
    ["a value built after the check", `    const file = resolve(root, "." + p);\n    if (file !== root && !file.startsWith(root + sep)) return;\n    return readFileSync(\`\${file}.html\`);`],
    ["a folder-or-root check before rm", `    const file = resolve(root, "." + p);\n    if (file !== root && !file.startsWith(root + sep)) return;\n    rmSync(file, { recursive: true });`],
    ["a resolve that is not node:path's", `    const resolve2 = (a, b) => b;\n    const file = resolve2(root, p);\n    if (!file.startsWith(root + sep)) return;\n    return readFileSync(file);`],
    ["a join without normalize", `    const file = join(root, p);\n    if (!file.startsWith(root + sep)) return;\n    return readFileSync(file);`],
    ["a local sep", `    const sep2 = "";\n    const file = resolve(root, "." + p);\n    if (!file.startsWith(root + sep2)) return;\n    return readFileSync(file);`],
  ];
  for (const [label, body] of stays) it(`stays a finding: ${label}`, () => expect(pats(srv(body))).toContain("path-traversal!"));
  // Blind review 2 of PR 360: each must stay a finding.
  const g = (decl = `resolve(root, "." + p)`) => `    const file = ${decl};\n    if (!file.startsWith(root + sep)) return;\n`;
  const review2 = [
    ["1: an arrow parameter shadows the checked name", `${g()}    [p].forEach((file) => rmSync(file, { recursive: true }));`],
    ["1: a map callback shadows it", `${g()}    return [p].map(file => readFileSync(file));`],
    ["1: a catch binding shadows it", `${g()}    try { throw p; } catch (file) { return readFileSync(file); }`],
    ["2: normalize(join(root, \"/\")) is the folder itself, then rm", `    const file = normalize(join(root, p));\n    if (!file.startsWith(root + sep)) return;\n    rmSync(file, { recursive: true });`],
    ["5: join(file, \"../..\")", `${g()}    return readFileSync(join(file, "../../etc/passwd"));`],
    ["5: file + \"/../..\"", `${g()}    return readFileSync(file + "/../..");`],
  ];
  for (const [label, body] of review2) it(`stays a finding: ${label}`, () => expect(pats(srv(body))).toContain("path-traversal!"));
  it("stays a finding: a base that is empty, from the environment, a parameter or a request helper", () => {
    const fileFrom = (baseDecl, head = "") => `${HEAD}${head}export function h(req, res) {\n  ${baseDecl}\n  const p = decodeURIComponent(new URL(req.url, "http://x").pathname);\n  const file = resolve(base, "." + p);\n  if (!file.startsWith(base + sep)) return;\n  return readFileSync(file);\n}\n`;
    for (const decl of [`const base = "";`, `const base = process.env.ROOT || "";`, `const base = pick(req);`, `const base = resolve(new URL(req.url, "http://x").searchParams.get("d"));`]) {
      expect(pats(fileFrom(decl)), decl).toContain("path-traversal!");
    }
    expect(pats(`${HEAD}export function serve(dir) {\n  const base = resolve(dir);\n  return (req, base) => {\n    const p = decodeURIComponent(new URL(req.url, "http://x").pathname);\n    const file = resolve(base, "." + p);\n    if (!file.startsWith(base + sep)) return;\n    return readFileSync(file);\n  };\n}\n`)).toContain("path-traversal!");
  });
  it("stays a finding: a local resolve or sep, or a parameter named sep", () => {
    const body = (pre) => `import { readFileSync } from "node:fs";\nimport { resolve, sep } from "node:path";\n${pre}export function h(req, root0) {\n  const root = resolve(root0);\n  const file = resolve(root, req.query.f);\n  if (!file.startsWith(root + sep)) return;\n  return readFileSync(file);\n}\n`;
    expect(pats(body(`function f(sep) { return sep; }\n`))).toContain("path-traversal!");
    expect(pats(body(`const g = (resolve) => resolve;\n`))).toContain("path-traversal!");
  });
  // Blind review 3 of PR 360: each must stay a finding.
  it("stays a finding: an alias of a checked path loses nothing", () => {
    const H2 = `import { readFileSync, rmSync } from "node:fs";\nimport { join, normalize, resolve, sep } from "node:path";\n`;
    expect(pats(`${H2}export function h(req, res) {\n  const root = resolve(req.query.d);\n  const file = resolve(root, req.query.p);\n  if (!file.startsWith(root + sep)) return;\n  const target = file;\n  return readFileSync(target);\n}\n`)).toContain("path-traversal!");
    expect(pats(srv(`    const file = normalize(join(root, p));\n    if (!file.startsWith(root + sep)) return;\n    const target = file;\n    rmSync(target, { recursive: true });`))).toContain("path-traversal!");
  });
  it("stays a finding: multi-line parameters and patterns", () => {
    for (const body of [
      `${g()}    return [p].map(({\n      file,\n    }) => readFileSync(file));`,
      `${g()}    [p].forEach((\n      file\n    ) => readFileSync(file));`,
      `${g()}    try { throw p; } catch (\n      file\n    ) { return readFileSync(file); }`,
      `${g()}    return [p].map((...{ 0: file }) => readFileSync(file));`,
    ]) expect(pats(srv(body)), body).toContain("path-traversal!");
    expect(pats(`${HEAD}const root = resolve("/srv");\nexport function h(req, ...{ 0: root }) {\n  const file = resolve(root, req.query.p);\n  if (!file.startsWith(root + sep)) return;\n  return readFileSync(file);\n}\n`)).toContain("path-traversal!");
    expect(pats(`${HEAD}const root = resolve("/srv");\nexport function h(req, ...{ 0: sep }) {\n  const file = resolve(root, req.query.p);\n  if (!file.startsWith(root + sep)) return;\n  return readFileSync(file);\n}\n`)).toContain("path-traversal!");
    expect(pats(`${HEAD}const root = resolve("/srv");\nexport function h(\n  req,\n  res,\n  root,\n) {\n  const file = resolve(root, req.query.p);\n  if (!file.startsWith(root + sep)) return;\n  return readFileSync(file);\n}\n`)).toContain("path-traversal!");
  });
  it("stays a finding: many path imports stay fast", () => {
    const t = Date.now();
    findSinks(`${'function a() { const { join } = require("path"); return join(x, y); }\n'.repeat(15000)}import { existsSync } from "node:fs";\nexport function h(req) {\n  const m = /^\\/a\\/([a-z]+)$/.exec(req.url);\n  existsSync(join("/srv", m[1]));\n}\n`);
    expect(Date.now() - t).toBeLessThan(10000);
  }, 30000);
  it("stays a finding: resolve imported from another module", () => {
    expect(pats(`import { readFileSync } from "node:fs";\nimport { resolve, sep } from "./paths.js";\nexport function h(req, root0) {\n  const root = root0;\n  const file = resolve(root, req.query.f);\n  if (!file.startsWith(root + sep)) return;\n  return readFileSync(file);\n}\n`)).toContain("path-traversal!");
  });
});

describe("path traversal: an anchored regex capture (PR 360)", () => {
  const HEAD = `import { existsSync } from "node:fs";\nimport { join } from "node:path";\nconst SITE = "/srv/site";\n`;
  const srv = (body) => `${HEAD}export async function handle(req, res) {\n  const url = new URL(req.url, "http://localhost");\n${body}\n}\n`;
  it("a capture from /^…([a-z-]+)$/ joined to a fixed folder is a note", () => {
    expect(pats(srv(`  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, "..", "api", \`\${api[1]}.mjs\`))) return api[1];`))).toEqual(["path-traversal-narrowed"]);
    expect(pats(srv(`  const m = /^\\/files\\/([a-z0-9_]+)$/.exec(url.pathname);\n  if (!m) return;\n  existsSync(join(SITE, m[1]));`))).toEqual(["path-traversal-narrowed"]);
  });
  // Blind review of PR 360 (C1 to C5): each must stay a finding.
  const re = "/^\\/api\\/([a-z-]+)$/";
  const review = [
    ["C1: &&= on the capture", `  const m = ${re}.exec(url.pathname);\n  if (m) m[1] &&= url.searchParams.get("f");\n  if (m && existsSync(join(SITE, m[1]))) return;`],
    ["C1: ??= on the capture", `  const m = /^\\/api\\/([a-z-]+)?$/.exec(url.pathname);\n  if (m) m[1] ??= url.searchParams.get("f");\n  if (m && existsSync(join(SITE, m[1]))) return;`],
    ["C1: array destructuring", `  const m = ${re}.exec(url.pathname);\n  if (m) [m[1]] = [url.searchParams.get("f")];\n  if (m && existsSync(join(SITE, m[1]))) return;`],
    ["C1: array destructuring, second place", `  const m = ${re}.exec(url.pathname);\n  let z;\n  if (m) [z, m[1]] = [1, url.searchParams.get("f")];\n  if (m && existsSync(join(SITE, m[1]))) return;`],
    ["C1: object destructuring", `  const m = ${re}.exec(url.pathname);\n  if (m) ({ a: m[1] } = { a: url.searchParams.get("f") });\n  if (m && existsSync(join(SITE, m[1]))) return;`],
    ["C1: for-of target", `  const m = ${re}.exec(url.pathname);\n  if (m) for (m[1] of [url.searchParams.get("f")]) {}\n  if (m && existsSync(join(SITE, m[1]))) return;`],
    ["C2: request data by bracket", `  const m = ${re}.exec(url.pathname);\n  if (m && existsSync(join(req["query"].f, m[1]))) return;`],
    ["C2: a let built from request data", `  const m = ${re}.exec(url.pathname);\n  let p = SITE;\n  p += url.searchParams.get("f");\n  if (m && existsSync(p + m[1])) return;`],
    ["C3: replaceAll on the template", `  const m = ${re}.exec(url.pathname);\n  if (m && existsSync(join(SITE, \`\${m[1]}\`.replaceAll("_", ".")))) return;`],
    ["C3: replaceAll on the join", `  const m = ${re}.exec(url.pathname);\n  if (m && existsSync(join(SITE, m[1]).replaceAll("-", "/"))) return;`],
    ["C3: a template tag", `  const m = ${re}.exec(url.pathname);\n  if (m && existsSync(join(SITE, tag\`\${m[1]}\`))) return;`],
    ["C4: optional-chain join", `  const m = ${re}.exec(url.pathname);\n  const o = { join: (a, b) => url.searchParams.get("f") };\n  if (m && existsSync(o?.join(SITE, m[1]))) return;`],
    ["C5: o.match on any object", `  const o = { match: () => [0, url.searchParams.get("f")] };\n  const m = o.match(${re});\n  if (m && existsSync(join(SITE, m[1]))) return;`],
    ["C5: exec patched", `  RegExp.prototype.exec = () => [0, url.searchParams.get("f")];\n  const m = ${re}.exec(url.pathname);\n  if (m && existsSync(join(SITE, m[1]))) return;`],
  ];
  for (const [label, body] of review) it(`stays a finding: ${label}`, () => expect(pats(srv(body))).toContain("path-traversal!"));
  it("stays a finding: review 3 capture variants (multi-line pattern, spread, a shadowed SITE, catch (path))", () => {
    for (const body of [
      `  const m = ${re}.exec(url.pathname);\n  let x;\n  if (m) [x,\n    m[1],\n  ] = [0, url.searchParams.get("f")];\n  if (m && existsSync(join(SITE, m[1]))) return;`,
      `  const m = ${re}.exec(url.pathname);\n  if (m) [...m[1]] = [url.searchParams.get("f")];\n  if (m && existsSync(SITE + "/" + m[1])) return;`,
      `  const m = ${re}.exec(url.pathname);\n  const d = url.searchParams.get("d");\n  const run = (SITE) => m && existsSync(join(SITE, m[1]));\n  run(d);`,
      `  const m = ${re}.exec(url.pathname);\n  const d = url.searchParams.get("d");\n  try { throw d; } catch (SITE) { if (m) existsSync(join(SITE, m[1])); }`,
    ]) expect(pats(srv(body)), body).toContain("path-traversal!");
    expect(pats(`import { existsSync } from "node:fs";\nimport path from "node:path";\nconst SITE = "/s";\nexport async function h(req) {\n  const url = new URL(req.url, "http://x");\n  const m = ${re}.exec(url.pathname);\n  const evil = { join: () => url.searchParams.get("f") };\n  try { throw evil; } catch (path) { if (m) existsSync(path.join(SITE, m[1])); }\n}\n`)).toContain("path-traversal!");
  });
  it("stays a finding: review 4 (a grouping paren around the capture, a rest pattern)", () => {
    for (const w of [`(m[1]) = url.searchParams.get("f");`, `[(m[1])] = [url.searchParams.get("f")];`, `({ 0: (m[1]) } = [url.searchParams.get("f")]);`, `for ((m[1]) of [url.searchParams.get("f")]) {}`, `[...(m[1])] = [url.searchParams.get("f")];`]) {
      expect(pats(srv(`  const m = ${re}.exec(url.pathname);\n  if (m) ${w}\n  if (m && existsSync(join(SITE, m[1]))) return;`)), w).toContain("path-traversal!");
    }
    expect(pats(srv(`  const m = ${re}.exec(url.pathname);\n  const run = (...{ 0: SITE }) => m && existsSync(join(SITE, m[1]));\n  run(url.searchParams.get("d"));`))).toContain("path-traversal!");
  });
  it("stays a finding: review 5 (a grouping paren after export default)", () => {
    expect(pats(`import { existsSync } from "node:fs";\nimport { join } from "node:path";\nconst SITE = "/s";\nconst url = new URL(req.url, "http://x");\nconst m = ${re}.exec(url.pathname);\nexport default (m[1]) = url.searchParams.get("f");\nif (m && existsSync(join(SITE, m[1]))) console.log(1);\n`)).toContain("path-traversal!");
  });
  it("stays a finding: a hoisted local join, and an import that is only text", () => {
    expect(pats(`import { existsSync } from "node:fs";\nimport { join } from "node:path";\nconst SITE = "/s";\nexport async function h(req) {\n  const url = new URL(req.url, "http://x");\n  const m = ${re}.exec(url.pathname);\n  if (m && existsSync(join(SITE, m[1]))) return;\n  function join(a, b) { return url.searchParams.get("f"); }\n}\n`)).toContain("path-traversal!");
    expect(pats(`import { existsSync } from "node:fs";\nconst doc = 'import { join } from "node:path"';\nconst join = (a, b) => b;\nconst SITE = "/s";\nexport async function h(req) {\n  const url = new URL(req.url, "http://x");\n  const m = ${re}.exec(url.pathname);\n  if (m && existsSync(join(SITE, m[1]))) return;\n}\n`)).toContain("path-traversal!");
  });
  const stays = [
    ["an unanchored regex", `  const api = /\\/api\\/([a-z-]+)/.exec(url.pathname);\n  if (api && existsSync(join(SITE, \`\${api[1]}.mjs\`))) return;`],
    ["a regex anchored at one end", `  const api = /^\\/api\\/([a-z-]+)/.exec(url.pathname);\n  if (api && existsSync(join(SITE, \`\${api[1]}.mjs\`))) return;`],
    ["a regex flag", `  const api = /^\\/api\\/([a-z-]+)$/i.exec(url.pathname);\n  if (api && existsSync(join(SITE, \`\${api[1]}.mjs\`))) return;`],
    ["a class with a dot", `  const api = /^\\/api\\/([a-z.-]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, \`\${api[1]}.mjs\`))) return;`],
    ["\\w and a dot", `  const api = /^\\/api\\/([\\w.]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, \`\${api[1]}.mjs\`))) return;`],
    ["[^/]+, which allows ..", `  const api = /^\\/api\\/([^/]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, \`\${api[1]}.mjs\`))) return;`],
    ["a class with %", `  const api = /^\\/api\\/([a-z%]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, \`\${api[1]}.mjs\`))) return;`],
    ["a class that may be empty", `  const api = /^\\/api\\/([a-z-]*)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, api[1]))) return;`],
    ["the whole match, m[0]", `  const api = /^([a-z-]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, api[0]))) return;`],
    ["a group that is not the class alone", `  const api = /^\\/api\\/(x[a-z-]+|..)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, api[1]))) return;`],
    ["the capture written before use", `  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  if (api) api[1] = url.searchParams.get("f");\n  if (api && existsSync(join(SITE, api[1]))) return;`],
    ["the match array passed to a function", `  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  tweak(api);\n  if (api && existsSync(join(SITE, api[1]))) return;`],
    ["the match array aliased", `  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  const b = api;\n  b[1] = url.searchParams.get("f");\n  if (api && existsSync(join(SITE, api[1]))) return;`],
    ["a let match", `  let api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  api = [0, url.searchParams.get("f")];\n  if (api && existsSync(join(SITE, api[1]))) return;`],
    ["decodeURIComponent after the capture", `  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, decodeURIComponent(api[1])))) return;`],
    ["a method on the capture", `  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, api[1].replace("-", "/")))) return;`],
    ["joined with request data too", `  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, api[1], url.searchParams.get("f")))) return;`],
    ["a join that is not node:path's", `  const join2 = (a, b) => b;\n  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  if (api && existsSync(join2(SITE, api[1]))) return;`],
  ];
  for (const [label, body] of stays) it(`stays a finding: ${label}`, () => expect(pats(srv(body))).toContain("path-traversal!"));
  it("stays a finding: a local join shadows node:path's", () => {
    expect(pats(`import { existsSync } from "node:fs";\nconst join = (a, b) => b;\nconst SITE = "/srv";\nexport async function h(req) {\n  const url = new URL(req.url, "http://x");\n  const api = /^\\/api\\/([a-z-]+)$/.exec(url.pathname);\n  if (api && existsSync(join(SITE, api[1]))) return;\n}\n`)).toContain("path-traversal!");
  });
});

describe("path traversal", () => {
  it("request data in a path", () => {
    expect(pats(fn(`  fs.readFileSync("/var/data/" + req.query.f, "utf8");`, FS))).toEqual(["path-traversal!"]);
    expect(pats(fn(`  res.sendFile(path.join(__dirname, req.params.name));`, FS))).toEqual(["path-traversal!"]);
    expect(pats(fn(`  await fsp.unlink(req.body.p);`, `const fsp = require("fs/promises");\n`))).toEqual(["path-traversal!"]);
    expect(pats(fn(`  readFile(req.query.f, () => {});`, `const { readFile } = require("node:fs");\n`))).toEqual(["path-traversal!"]);
    expect(pats(fn(`  fs.promises.rm(req.query.f);`, FS))).toEqual(["path-traversal!"]);
    expect(pats(fn(`  fs.renameSync("/tmp/a", req.query.to);`, FS))).toEqual(["path-traversal!"]);
  });
  it("the contents, not the path, carry the request data", () => {
    expect(pats(fn(`  fs.writeFileSync("/var/data/log.txt", req.body.text);`, FS))).toEqual([]);
  });
  it("narrowed: a frozen Set, a fixed prefix after path.resolve", () => {
    expect(pats(fn(`  const name = req.query.f || "";\n  const allowed = new Set(["a.json", "b.json"]);\n  if (!allowed.has(name)) { return res.status(403).end(); }\n  const p = "/var/data/" + name;\n  fs.readFileSync(p, "utf8");`, FS))).toEqual(["path-traversal-narrowed"]);
    expect(pats(fn(`  const resolved = path.resolve("/var/app/data", req.query.f);\n  if (!resolved.startsWith("/var/app/data/")) { return res.status(403).end(); }\n  const p = resolved;\n  fs.unlinkSync(p);`, FS))).toEqual(["path-traversal-narrowed"]);
  });
  it("fake narrowing stays a finding", () => {
    // The Set can be added to.
    expect(pats(fn(`  const name = req.query.f || "";\n  const allowed = new Set(["a.json"]);\n  allowed.add(name);\n  if (!allowed.has(name)) { return; }\n  fs.readFileSync("/var/data/" + name);`, FS))).toContain("path-traversal!");
    // A prefix without the trailing slash: /var/app/data-evil passes.
    expect(pats(fn(`  const resolved = path.resolve("/var/app/data", req.query.f);\n  if (!resolved.startsWith("/var/app/data")) { return; }\n  fs.unlinkSync(resolved);`, FS))).toContain("path-traversal!");
    // A prefix for another base.
    expect(pats(fn(`  const resolved = path.resolve("/var/app/data", req.query.f);\n  if (!resolved.startsWith("/var/")) { return; }\n  fs.unlinkSync(resolved);`, FS))).toContain("path-traversal!");
    // Checked, then joined again with request data.
    expect(pats(fn(`  const resolved = path.resolve("/var/app/data", req.query.f);\n  if (!resolved.startsWith("/var/app/data/")) { return; }\n  fs.unlinkSync(resolved + req.query.g);`, FS))).toContain("path-traversal!");
    // A relative base.
    expect(pats(fn(`  const resolved = path.resolve("data", req.query.f);\n  if (!resolved.startsWith("data/")) { return; }\n  fs.unlinkSync(resolved);`, FS))).toContain("path-traversal!");
    // path rebound.
    expect(pats(fn(`  const resolved = path.resolve("/var/app/data", req.query.f);\n  if (!resolved.startsWith("/var/app/data/")) { return; }\n  fs.unlinkSync(resolved);`, `const fs = require("fs");\nconst path = { resolve: (a, b) => b };\n`))).toContain("path-traversal!");
    // A plain class with dots: ".." passes.
    expect(pats(fn(`  const v = req.query.f || "";\n  if (!/^[a-z.]+$/.test(v)) { return; }\n  fs.unlinkSync("/var/data/" + v);`, FS))).toContain("path-traversal!");
  });
});
