/**
 * A default scan reads. Before 2.6.1 the IDOR check sent every DELETE, PUT and
 * PATCH an app's OpenAPI file listed, with real ids, in every profile.
 */
import { createServer } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { emptyHistory, updateHistory } from "../lib/audit-loop.js";
import { extractIdRoutes } from "../lib/blackbox/idor.js";
import { reachLines } from "../src/report/reach.js";
import { scanUrl } from "../src/scan-url.js";
import { compareFindings } from "../src/cli/baseline.js";
import { actionParam, actionPath, notCheckedAgain } from "../src/utils/action-path.js";
import { createEgressContext, request, runWithEgress, scanMethods } from "../src/utils/http.js";

const op = { responses: { 200: { description: "ok" } } };
const all = { get: op, put: op, patch: op, delete: op, post: op };
const spec = {
  openapi: "3.0.0",
  info: { title: "t", version: "1" },
  paths: { "/api/items/{id}": all, "/api/users/{userId}": { delete: op }, "/api/reset": { post: op, delete: op },
    "/api/users/{id}/delete": { get: op }, "/api/ref/{id}": { $ref: "#/x" }, "/api/odd": { delete: null }, "/api/cron/nightly": { get: op } },
};

let server;
let base;
let writes = [];
let visits = [];
beforeAll(async () => {
  server = createServer((req, res) => {
    let body = "";
    visits.push(req.url);
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      if (!["GET", "HEAD", "OPTIONS"].includes(req.method)) writes.push({ method: req.method, url: req.url, body });
      const json = req.url === "/openapi.json" || req.url.startsWith("/api/");
      res.setHeader("content-type", json ? "application/json" : "text/html");
      if (req.url === "/robots.txt") return res.setHeader("content-type", "text/plain") && res.end("User-agent: *\nDisallow: /private/cancel/\nDisallow: /private/\n");
      if (req.url === "/openapi.json") return res.end(JSON.stringify(spec));
      if (req.url.startsWith("/api/search")) return res.end(JSON.stringify({ results: "found ".repeat(200) })); // stands out, so discovery keeps it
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
  visits = [];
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
    expect(routes.map((r) => `${r.method} ${r.template}`)).toEqual(["GET /api/items/{id}", "GET /api/users/{id}/delete", "GET /api/ref/{id}", "GET /api/users/{id}/{id}"]);
  });
});

describe("a GET can change data too", () => {
  const ACTS = /delete|cron|unsubscribe|logout|refresh|action=|reset=|cmd=/i;

  it("standard, signed in: guesses no action, leaves the app's own action routes alone, and says so", async () => {
    const { result } = await scan({ profile: "standard", authBearer: "test", skipParamDiscovery: false });
    expect(visits.filter((v) => ACTS.test(v))).toEqual([]);
    expect(visits.some((v) => v.includes("search="))).toBe(true); // the parameter check did run
    expect(result.egress.readOnly).toBe(true);
    expect(result.egress.skippedActions).toEqual({ count: 3, routes: ["/api/cron/nightly", "/api/users/{id}/delete", "/private/cancel/"] });
    const line = "3 routes of this app not visited, because the name says it changes something: /api/cron/nightly, /api/users/{id}/delete, /private/cancel/.";
    expect(reachLines([result]).join(" ")).toContain(line);
  }, 60_000);

  it("a finding it could not check again is not resolved", () => {
    const old = (path) => ({ severity: "high", title: `Unauthenticated endpoint: GET ${path}`, url: `${base}${path}`, category: "auth", source: "openapi-scan" });
    const before = { findings: [old("/api/refund/1"), old("/api/users")] };
    const result = { target: `${base} + ./app`, egress: { readOnly: true } };
    expect(compareFindings([], before, null, { result }).stats).toMatchObject({ resolvedCount: 1, notCheckedCount: 1 });
    expect(compareFindings([], before, null, { result: { target: base, egress: {} } }).stats.resolvedCount).toBe(2);
    expect(notCheckedAgain(old("/run/api/users"), { target: `${base}/run`, egress: { readOnly: true } })).toBe(false); // the app lives there
    expect(notCheckedAgain({ url: null }, result)).toBe(false);
    let h = updateHistory(emptyHistory(), before.findings, "2026-01-01T00:00:00Z", result);
    h = updateHistory(h, [], "2026-01-02T00:00:00Z", result);
    expect(h.scans[1]).toMatchObject({ open: 1, resolved: 1 });
  });

  it("reads the words in a route", () => {
    for (const p of ["/api/cron/cleanup", "/unsubscribe", "/users/{id}/delete", "/deleteUser", "/DELETEUser", "/log-out", "/signOut", "/api/%64elete", "/api/cron2", "/reset_password", "/items/{id}/archive", "/api/revalidate"]) expect(actionPath(p), p).toBe(true);
    for (const p of ["/", "/api/users", "/api/runs", "/deleted-items", "/blog/outlook", "/api/login", "/openapi.json", "/%E0%A4%A"]) expect(actionPath(p), p).toBe(false);
    for (const p of ["action", "delete", "reset", "resetToken"]) expect(actionParam(p), p).toBe(true);
    for (const p of ["id", "page", "status", "order"]) expect(actionParam(p), p).toBe(false);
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
