/** The file that starts the server is read wherever it usually lives, and coverage says the same. */
import { afterEach, beforeEach, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { scanRepo } from "../src/scan-repo.js";
import { discoverFrameworkRoutes } from "../lib/whitebox/frameworks.js";

let dir;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "penthera-entry-")); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const put = (rel, text) => { mkdirSync(dirname(join(dir, rel)), { recursive: true }); writeFileSync(join(dir, rel), text); };
const urls = () => discoverFrameworkRoutes(dir).map((r) => `${r.methods[0]} ${r.url} ${r.filePath}`);

it("reads server/index.js, and gives a mounted router its prefix", () => {
  put("server/index.js", 'import express from "express";\nimport groups from "./routes/groups.js";\nconst app = express();\napp.get("/api/health", (req, res) => res.json({}));\napp.use("/api/groups", groups);\n');
  put("server/routes/groups.js", 'import { Router } from "express";\nconst r = Router();\nr.get("/:id", (req, res) => res.json({}));\nexport default r;\n');
  expect(urls()).toEqual(["GET /api/groups/:id server/routes/groups.js", "GET /api/health server/index.js"]);
});

it("reads backend/src/app.ts", () => {
  put("backend/src/app.ts", 'import { Hono } from "hono";\nconst app = new Hono();\napp.post("/pay", (c) => c.json({}));\n');
  expect(urls()).toEqual(["POST /pay backend/src/app.ts"]);
});

it("does not take a browser app's calls for routes", () => {
  put("src/main.ts", 'import { api } from "./api";\napi.get("/users");\napi.post("/login", {});\n');
  expect(urls()).toEqual([]);
});

it("counts the entry file as read by the route check", async () => {
  put("server/index.js", 'import express from "express";\nconst app = express();\napp.get("/x", (req, res) => res.json({}));\n');
  const r = await scanRepo(dir);
  expect(r.attackSurface.map((x) => x.url)).toEqual(["/x"]);
});
