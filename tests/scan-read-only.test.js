/**
 * A default scan reads. Before 2.6.1 the IDOR check sent every DELETE, PUT and
 * PATCH an app's OpenAPI file listed, with real ids, in every profile.
 */
import { createServer } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { emptyHistory, updateHistory } from "../lib/audit-loop.js";
import { extractIdRoutes } from "../lib/blackbox/idor.js";
import { reachLines } from "../src/report/reach.js";
import { scanUrl, visitArchived } from "../src/scan-url.js";
import { compareFindings } from "../src/cli/baseline.js";
import { LEFT_OUT, actionParam, actionPath, notCheckedAgain, plainRoute } from "../src/utils/action-path.js";
import { createEgressContext, request, runWithEgress, scanMethods } from "../src/utils/http.js";

const op = { responses: { 200: { description: "ok" } } };
const all = { get: op, put: op, patch: op, delete: op, post: op };
const spec = {
  openapi: "3.0.0",
  info: { title: "t", version: "1" },
  paths: { "/api/items/{id}": all, "/api/users/{userId}": { delete: op }, "/api/reset": { post: op, delete: op },
    "/api/users/{id}/delete": { get: op }, "/api/ref/{id}": { $ref: "#/x" }, "/api/odd": { delete: null }, "/api/cron/nightly": { get: op } },
};

let served = spec;
let script = "";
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
      if (req.url === "/openapi.json") return res.end(JSON.stringify(served));
      if (req.url === "/app.js" && script) return res.end(script);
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

  it("reads the words in a route", () => {
    for (const p of ["/api/cron/cleanup", "/unsubscribe", "/users/{id}/delete", "/deleteUser", "/DELETEUser", "/log-out", "/signOut", "/api/%64elete", "/api/cron2", "/api/de\tlete", "/a/../cron", "/api/index?action=delete", "/reset_password", "/items/{id}/archive", "/api/revalidate"]) expect(actionPath(p), p).toBe(true);
    for (const p of ["/", "/api/users", "/api/runs", "/deleted-items", "/blog/outlook", "/api/login", "/openapi.json", "/%E0%A4%A", "/api/runs/{run_id}", "/api/jobs/{importId}"]) expect(actionPath(p), p).toBe(false);
    for (const p of ["action", "delete", "reset", "resetToken"]) expect(actionParam(p), p).toBe(true);
    for (const p of ["id", "page", "status", "order"]) expect(actionParam(p), p).toBe(false);
  });
});

describe("an older finding counts as resolved only when this run looked again", () => {
  const finding = (source, title, path) => ({ severity: "high", category: "auth", source, title, url: `${base}${path}` });
  const open = (path) => finding("openapi-scan", `Unauthenticated endpoint: GET ${path}`, path);
  const params = (path, names) => ({ ...finding("param-discovery", `Sensitive parameters found on ${path}`, path), description: `Active params: ${names}` });
  let result;
  beforeAll(async () => {
    served = { ...spec, paths: {
      "/api/runs/{run_id}": { get: op }, "/api/runs/{run_id}/cancel": { get: op }, "/api/index?action=delete": { get: op },
      "/api/de\tlete": { get: op }, "/api/orders/{id}": { delete: op }, "/api/text": { get: { ...op, summary: { toString: null } } },
    } };
    script = 'fetch("/api/cron/delete-all.json"); fetch("/api/list.json");';
    ({ result } = await scan({ profile: "standard", skipParamDiscovery: false }));
    served = spec;
    script = "";
  }, 60_000);

  /** What a baseline and the audit history each make of one older finding. */
  const verdict = (f, now = result, edit = (h) => h) => {
    const { stats } = compareFindings([], { findings: [f] }, null, { result: now });
    const h = updateHistory(edit(updateHistory(emptyHistory(), [f], "2026-01-01T00:00:00Z")), [], "2026-01-02T00:00:00Z", now);
    expect(h.scans.at(-1).resolved, f.title).toBe(stats.resolvedCount);
    return stats.resolvedCount ? "resolved" : "not checked";
  };

  it("visits a route whose id is called run_id, and none that acts", () => {
    expect(visits).toContain("/api/runs/1");
    expect(visits).toContain("/api/list.json");
    expect(visits.filter((v) => /delete|cancel|cron/i.test(v))).toEqual([]);
    expect(result.egress.skippedActions.routes).toEqual(["/api/cron/delete-all.json", "/api/de\tlete", "/api/index?action=delete", "/api/runs/{run_id}/cancel", "/private/cancel/"]);
  });

  it("an OpenAPI summary that is not text does not stop the scan", () => {
    expect(result.findings.find((f) => f.title.endsWith("GET /api/text")).description).toMatch(/^\/api\/text, responds/);
  });

  it("a real fix shows as resolved, whatever words the address has", () => {
    expect(verdict(finding("bundle-secrets", "Stripe key in client JavaScript", "/assets/start-client.js"))).toBe("resolved");
    expect(verdict(finding("security-headers", "Missing Content-Security-Policy", "/create"), { ...result, target: `${base}/create` })).toBe("resolved");
    expect(verdict({ ...finding("secret-scan", "AWS key", ""), category: "secrets", url: "src/sync/client.js" }, { ...result, target: `${base} + ./app` })).toBe("resolved");
    expect(verdict(finding("idor-probe", "IDOR/BOLA: GET /api/runs/{run_id}", "/api/runs/1"))).toBe("resolved");
    expect(verdict(finding("template", "Exposed admin page", "/private/cancel/"))).toBe("resolved");
    expect(verdict(open("/api/refund"))).toBe("resolved"); // the app no longer lists it
    expect(verdict(params("/api/search", "role, debug"))).toBe("resolved");
  });

  it("a finding on what it left out does not", () => {
    for (const f of [
      open("/api/index?action=delete"), open("/api/de\tlete"),
      finding("idor-probe", "IDOR/BOLA: GET /api/runs/{run_id}/cancel", "/api/runs/1/cancel"),
      finding("idor-probe", "IDOR/BOLA: GET /api/runs/{id}/cancel", "/api/runs/1/cancel"),
      finding("idor-probe", "IDOR/BOLA: DELETE /api/items/{id}", "/api/items/1"),
      finding("idor-probe", "BOLA: privileged ID accessible on /api/orders/{id}", "/api/orders/999"),
      finding("client-auth-probe", "Sensitive data exposed: GET /api/cron/delete-all.json", "/api/cron/delete-all.json"),
      finding("template", "Browsable directory listing", "/private/cancel/"),
      finding("cors-check", "CORS reflects arbitrary origin", "/api/auth/logout"),
      params("/api/auth/refresh", "role"), params("/api/search", "role, cmd"),
    ]) expect(verdict(f), f.title).toBe("not checked");
  });

  it("follows the same rule under a base path, in an older history and past the 50 names in the report", () => {
    const at = { ...result, target: `${base}/run + ./app` };
    expect(verdict(finding("cors-check", "CORS reflects arbitrary origin", "/run/api/auth/logout"), at)).toBe("not checked");
    expect(verdict(finding("cors-check", "CORS reflects arbitrary origin", "/run/api/users"), at)).toBe("resolved");
    const older = (h) => { for (const r of Object.values(h.findings)) delete r.description; return h; };
    expect(verdict(open("/api/index?action=delete"), result, older)).toBe("not checked");
    const many = { target: base, egress: { [LEFT_OUT]: { routes: new Set(Array.from({ length: 80 }, (_, i) => plainRoute(`/api/delete/${i}`))), params: new Set() } } };
    expect(verdict(open("/api/delete/79"), many)).toBe("not checked");
    expect(JSON.parse(JSON.stringify(many)).egress).toEqual({});
  });

  it("a run without a site, or a report with odd values, resolves as before", () => {
    expect(verdict(open("/api/delete"), { target: "./app" })).toBe("resolved");
    for (const odd of [{ url: null }, { source: "template", title: "Browsable directory listing", url: "http://[" }, { source: "cors-check", title: 5, url: {} }]) expect(notCheckedAgain(odd, result)).toBe(false);
    expect(notCheckedAgain({ source: "cors-check", title: "x", url: "/api/auth/logout" }, { ...result, target: undefined })).toBe(false);
  });

  it("still knows what it left out when it takes the Vercel bypass secret out of the report", async () => {
    process.env.PENTHERA_VERCEL_BYPASS = "a-made-up-secret-1234";
    try {
      const { result: r } = await scan({ profile: "quick" });
      expect(verdict(open("/api/users/{id}/delete"), r)).toBe("not checked");
    } finally { delete process.env.PENTHERA_VERCEL_BYPASS; }
  }, 60_000);

  it("--recon leaves archived addresses that name an action alone", async () => {
    visits = [];
    const live = (methods) => runWithEgress(createEgressContext({ target: base, methods }), () => visitArchived(base, ["/api/users", "/api/cron/old", "/gone"]));
    expect((await live(scanMethods({ recon: true }))).map((e) => e.path)).toEqual(["/api/users"]);
    expect(visits).toEqual(["/api/users", "/gone"]);
    expect((await live(scanMethods({ recon: true, deep: true }))).map((e) => e.path)).toEqual(["/api/users", "/api/cron/old"]);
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
