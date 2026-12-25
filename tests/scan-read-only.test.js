/**
 * A default scan reads. Before 2.6.1 the IDOR check sent every DELETE, PUT and
 * PATCH an app's OpenAPI file listed, with real ids, in every profile.
 */
import { createServer } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { extractIdRoutes } from "../lib/blackbox/idor.js";
import { scanUrl } from "../src/scan-url.js";
import { createEgressContext, request, runWithEgress, scanMethods } from "../src/utils/http.js";

const op = { responses: { 200: { description: "ok" } } };
const all = { get: op, put: op, patch: op, delete: op, post: op };
const spec = {
  openapi: "3.0.0",
  info: { title: "t", version: "1" },
  paths: { "/api/items/{id}": all, "/api/users/{userId}": { delete: op }, "/api/reset": { post: op, delete: op } },
};

let server;
let base;
let writes = [];
beforeAll(async () => {
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      if (!["GET", "HEAD", "OPTIONS"].includes(req.method)) writes.push({ method: req.method, url: req.url, body });
      const json = req.url === "/openapi.json" || req.url.startsWith("/api/");
      res.setHeader("content-type", json ? "application/json" : "text/html");
      if (req.url === "/openapi.json") return res.end(JSON.stringify(spec));
      if (json) return res.end('{"id":1,"email":"a@example.com","role":"admin"}');
      res.statusCode = req.url === "/" ? 200 : 404;
      return res.end("<html><body>hi</body></html>");
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
afterAll(() => new Promise((r) => server.close(r)));

const scan = async (opts) => {
  writes = [];
  const result = await scanUrl(base, { offline: true, skipRetireJs: true, skipParamDiscovery: true, ...opts });
  return { result, sent: writes.map((w) => `${w.method} ${w.url}`).sort() };
};

describe("a scan never changes data in the app it checks", () => {
  it("quick: one GraphQL schema query is the only thing besides reads", async () => {
    const { result, sent } = await scan({ profile: "quick" });
    expect(sent).toEqual(["POST /graphql"]);
    expect(result.findings.some((f) => f.source === "idor-probe" && f.title.includes("GET /api/items/{id}"))).toBe(true);
  });

  it("standard, signed in: adds one invalid login and nothing else", async () => {
    const { sent } = await scan({ profile: "standard", authBearer: "test" });
    expect(sent).toEqual(["POST /api/login", "POST /graphql"]);
    expect(writes.find((w) => w.url === "/api/login").body).toContain("penthera-probe-invalid");
    expect(writes.find((w) => w.url === "/graphql").body).toContain("__schema");
  });

  it("deep and fuzz: never DELETE, PUT or PATCH", async () => {
    const { sent } = await scan({ deep: true, fuzz: true });
    expect(sent.filter((s) => !s.startsWith("POST "))).toEqual([]);
  }, 60_000);

  it("the IDOR check takes only routes the spec lets you read", () => {
    const routes = extractIdRoutes(spec, Object.keys(spec.paths));
    expect(routes).toEqual([{ template: "/api/items/{id}", method: "GET", params: ["id"] }]);
  });
});

describe("the read-only limit under every check", () => {
  const send = (methods, init) => runWithEgress(createEgressContext({ target: base, methods }), () => request(`${base}/api/reset`, init));

  it("refuses a write whichever check asks for it", async () => {
    writes = [];
    for (const method of ["POST", "PUT", "PATCH", "DELETE", "delete"]) {
      await expect(send(scanMethods({}), { method }), method).rejects.toThrow(/read-only limit/);
    }
    await expect(send(scanMethods({ deep: true }), { method: "DELETE" })).rejects.toThrow(/read-only limit/);
    await expect(send(scanMethods({}), { method: "DELETE", harmlessPost: true })).rejects.toThrow(/read-only limit/);
    expect(writes).toEqual([]);
  });

  it("opens only for the scans that say so", () => {
    expect(scanMethods({ profile: "standard", recon: true })).toEqual(["GET", "HEAD", "OPTIONS"]);
    for (const o of [{ deep: true }, { fuzz: true }, { loginProbe: "full" }]) expect(scanMethods(o)).toContain("POST");
    for (const o of [{ adaptive: true }, { nucleiPath: "x" }, { templatePaths: ["x"] }]) expect(scanMethods(o)).toBeUndefined();
  });
});
