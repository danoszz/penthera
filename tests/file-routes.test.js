/**
 * Routes named by their file, outside the App Router: Next.js `pages/api` and
 * SvelteKit. Before 2.7 a project of either kind had no routes at all, so the
 * route checks did not run.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { discoverFileRoutes } from "../lib/whitebox/file-routes.js";
import { discoverAttackSurface } from "../lib/attack-surface.js";
import { scanRepo } from "../src/scan-repo.js";

let dir;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "penthera-file-routes-")); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const put = (files) => {
  for (const [p, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, p)), { recursive: true });
    writeFileSync(join(dir, p), text);
  }
};
const urls = (rs) => rs.map((r) => `${r.methods.join(",")} ${r.url}`);
const LEAK = 'export default function handler(req, res) { try { go(); } catch (err) { res.status(500).json({ e: err.message }); } }\n';

describe("discoverFileRoutes", () => {
  it("reads pages/api: index files, parameters and the methods a handler names", () => {
    put({
      "pages/api/index.js": "export default (req, res) => res.end();",
      "pages/api/users/[id].ts": 'export default (req, res) => { if (req.method !== "PUT") return res.end(); };',
      "pages/api/files/[...path].js": 'export default (req, res) => { switch (req.method) { case "GET": case "DELETE": return; } };',
      "pages/api/opt/[[...x]].js": "// method === \"POST\"\nexport default () => {};",
      "pages/index.js": "export default () => null;",
      "pages/api/types.d.ts": "export type A = 1;",
    });
    expect(urls(discoverFileRoutes(dir))).toEqual(["ALL /api", "GET,DELETE /api/files/:path*", "ALL /api/opt/:x*", "PUT /api/users/:id"]);
  });

  it("reads what Next.js serves: a test file, a .tsx file and folders named vendor or build", () => {
    put({
      "pages/api/debug.test.js": "export default () => {};",
      "pages/api/og.tsx": "export default () => {};",
      "pages/api/vendor/list.js": "export default () => {};",
      "pages/api/build/index.js": "export default () => {};",
      "pages/api/node_modules/x/index.js": "export default () => {};",
    });
    expect(urls(discoverFileRoutes(dir))).toEqual(["ALL /api/build", "ALL /api/debug.test", "ALL /api/og", "ALL /api/vendor/list"]);
  });

  it("reads SvelteKit endpoints, form actions, groups and matchers", () => {
    put({
      "src/routes/api/shows/[id=integer]/+server.ts": "export const GET = async () => {};\nexport async function POST() {}",
      "src/routes/(app)/settings/+page.server.ts": "export const load = () => {};\nexport const actions = { default: async () => {} };",
      "src/routes/+layout.server.js": "export const load = () => {};",
      "src/routes/+page.svelte": "<h1>hi</h1>",
      "src/routes/helper.ts": "export const x = 1;",
    });
    expect(urls(discoverFileRoutes(dir))).toEqual(["GET /", "GET,POST /api/shows/:id", "GET,POST /settings"]);
  });

  it("names a route file that is a link to nothing", () => {
    put({ "pages/api/a.js": "export default () => {};" });
    symlinkSync(join(dir, "gone.js"), join(dir, "pages/api/b.js"));
    const refused = [];
    discoverFileRoutes(dir, { refused });
    expect(refused).toHaveLength(1);
    expect(refused[0].reason).toContain("link to nothing");
  });
});

describe("a route folder that is a link", () => {
  it("is followed inside the project and named when it leaves it", () => {
    put({ "real/a.js": "export default () => {};", "pages/index.js": "export default () => null;" });
    symlinkSync(join(dir, "real"), join(dir, "pages/api"));
    expect(urls(discoverFileRoutes(dir))).toEqual(["ALL /api/a"]);

    const outside = mkdtempSync(join(tmpdir(), "penthera-outside-"));
    try {
      mkdirSync(join(dir, "src"));
      symlinkSync(outside, join(dir, "src/routes"));
      const refused = [];
      discoverFileRoutes(dir, { refused });
      expect(refused.map((r) => r.reason)).toEqual(["it is a linked folder outside the project"]);
    } finally { rmSync(outside, { recursive: true, force: true }); }
  });
});

describe("a repo scan of these projects", () => {
  it("runs the route checks on pages/api, and points at the file", async () => {
    put({ "pages/api/a.js": LEAK });
    const r = await scanRepo(dir);
    expect(r.attackSurface).toHaveLength(1);
    expect(r.findings.find((f) => f.title.startsWith("error-leak")).file).toBe("pages/api/a.js");
    expect(r.findings.some((f) => f.title === "No API routes found")).toBe(false);
    expect(r.coverage.families.find((f) => f.id === "routes")).toMatchObject({ ran: true, examined: 1 });
  });

  it("reads pages/api next to an app folder, each with its own path", async () => {
    const route = "export async function GET() { try { go(); } catch (err) { return Response.json(err.message); } }\n";
    for (const [app, pages] of [["app", "pages"], ["src/app", "src/pages"]]) {
      put({ [`${app}/api/x/route.ts`]: route, [`${pages}/api/y.js`]: LEAK });
      const r = await scanRepo(dir);
      expect(r.findings.filter((f) => f.title.startsWith("error-leak")).map((f) => f.file).sort()).toEqual([`${app}/api/x/route.ts`, `${pages}/api/y.js`]);
      expect(r.coverage.families.find((f) => f.id === "routes").examined).toBe(2);
      rmSync(join(dir, app.split("/")[0]), { recursive: true, force: true });
      rmSync(join(dir, pages.split("/")[0]), { recursive: true, force: true });
    }
  });

  it("gives the real path when a route handler sits outside app/api", async () => {
    put({
      "app/auth/confirm/route.ts": "export async function GET() {}\n",
      "app/api/x/route.ts": "export async function GET() { try { go(); } catch (err) { return Response.json(err.message); } }\n",
    });
    const r = await scanRepo(dir);
    expect(r.findings.find((f) => f.title.startsWith("error-leak")).file).toBe("app/api/x/route.ts");
  });

  it("leaves a page about an API alone when package.json names another framework", async () => {
    const page = "export default function Api() { const r = useRef(); r.current.innerHTML = window.docs; return null; }\n";
    put({ "src/pages/api/index.tsx": page, "package.json": '{"dependencies":{"react":"19.0.0"},"devDependencies":{"vite":"8.0.0"}}' });
    expect(discoverFileRoutes(dir)).toEqual([]);
    for (const dep of ["next", "astro"]) {
      put({ "package.json": `{"dependencies":{"${dep}":"1.0.0"}}` });
      expect(urls(discoverFileRoutes(dir))).toEqual(["ALL /api"]);
    }
    put({ "package.json": "{ not json" });
    expect(discoverFileRoutes(dir)).toHaveLength(1);
  });

  it("still says a vendor folder was not fully checked, though its routes were read", async () => {
    put({ "pages/api/vendor/list.js": 'export default (req, res) => db.query("SELECT * FROM t WHERE id = " + req.query.id);\n' });
    const r = await scanRepo(dir);
    expect(r.attackSurface).toHaveLength(1);
    expect(JSON.stringify(r.coverage)).toContain('"pages/api/vendor"');
  });

  it("reads past a file that has a route folder's name", async () => {
    put({ "src/routes": "just a file\n", "app/api/x/route.ts": "export const GET = () => {};\n" });
    expect((await scanRepo(dir)).incomplete || []).toEqual([]);
  });

  it("still reads a Worker's entry next to a file route", async () => {
    put({
      "src/index.ts": 'import { spawn } from "node:child_process";\nimport { plan } from "./plan";\nexport default { async fetch(req) { const p = await plan(req); spawn(p.cmd, p.args); return new Response("ok"); } };\n',
      "src/plan.ts": "export const plan = (r) => r.json();\n",
    });
    const alone = (await scanRepo(dir)).findings.filter((f) => f.pattern === "command-injection");
    expect(alone).toHaveLength(1);
    for (const p of ["src/routes/+page.server.ts", "pages/api/a.js"]) {
      put({ [p]: "export const load = () => {};\nexport default () => {};\n" });
      const r = await scanRepo(dir);
      expect(r.findings.filter((f) => f.pattern === "command-injection")).toEqual(alone);
      expect(r.attackSurface.map((x) => x.filePath)).toContain("src/index.ts");
      rmSync(join(dir, p));
    }
  });

  it("names every route file from the project's own folder, in every layout", async () => {
    const route = "export async function GET() {}\n";
    const layouts = [
      ["src/app/api/x/route.ts", "src/pages/api/y.js"],
      ["src/app/api/x/route.ts", "pages/api/y.js"],
      ["routes/x/route.ts", "src/routes/api/+server.ts"],
    ];
    for (const [i, paths] of layouts.entries()) {
      const at = paths.map((p) => `p${i}/${p}`);
      put(Object.fromEntries(at.map((p) => [p, route])));
      const r = await scanRepo(join(dir, `p${i}`));
      expect(r.attackSurface.map((x) => x.filePath).sort()).toEqual([...paths].sort());
    }
  });

  it("keeps the settings finding, with its line, for wildcard CORS in pages/api", async () => {
    put({ "src/pages/api/c.js": 'export default function h(req, res) {\n  res.setHeader("Access-Control-Allow-Origin", req.headers.origin || "*");\n}\n' });
    const cors = (await scanRepo(dir)).findings.filter((f) => /cors/i.test(`${f.category} ${f.title}`));
    expect(cors).toHaveLength(1);
    expect(cors[0]).toMatchObject({ category: "cors", file: "src/pages/api/c.js", line: 2 });
  });

  it("stays fast on a file made to slow the input reader down", async () => {
    put({ "pages/api/a.js": "const{".repeat(100_000), "pages/api/b.js": "BEGIN ".repeat(100_000), "app/api/c/route.js": "export{".repeat(60_000) });
    const t = performance.now();
    expect(discoverFileRoutes(dir)).toHaveLength(2);
    expect(discoverAttackSurface(join(dir, "app/api"))).toHaveLength(1);
    expect(performance.now() - t).toBeLessThan(5000);
  });

  it("counts SvelteKit route files as read, and no others", async () => {
    put({ "src/routes/api/a/+server.ts": "export const GET = async () => {};\n", "src/lib/db.ts": "export const db = 1;\n" });
    const r = await scanRepo(dir);
    expect(r.coverage.families.find((f) => f.id === "routes")).toMatchObject({ ran: true, examined: 1 });
  });
});
