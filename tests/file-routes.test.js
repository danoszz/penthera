/**
 * Routes named by their file, outside the App Router: Next.js `pages/api` and
 * SvelteKit. Before 2.7 a project of either kind had no routes at all, so the
 * route checks did not run.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { discoverFileRoutes } from "../lib/whitebox/file-routes.js";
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
      "pages/api/users/user.test.ts": "test();",
    });
    expect(urls(discoverFileRoutes(dir))).toEqual(["ALL /api", "GET,DELETE /api/files/:path*", "ALL /api/opt/:x*", "PUT /api/users/:id"]);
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

  it("names a route file that is a link to nothing", async () => {
    const { symlinkSync } = await import("node:fs");
    put({ "pages/api/a.js": "export default () => {};" });
    symlinkSync(join(dir, "gone.js"), join(dir, "pages/api/b.js"));
    const refused = [];
    discoverFileRoutes(dir, { refused });
    expect(refused).toHaveLength(1);
    expect(refused[0].reason).toContain("link to nothing");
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

  it("counts SvelteKit route files as read, and no others", async () => {
    put({ "src/routes/api/a/+server.ts": "export const GET = async () => {};\n", "src/lib/db.ts": "export const db = 1;\n" });
    const r = await scanRepo(dir);
    expect(r.coverage.families.find((f) => f.id === "routes")).toMatchObject({ ran: true, examined: 1 });
  });
});
