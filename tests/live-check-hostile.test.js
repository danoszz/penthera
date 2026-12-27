/**
 * The live check against somebody who wants to misuse it: a page made to keep
 * our rules busy, a server that never finishes, a redirect around an opt-out,
 * an address that turns into a shell command, and another website sending the
 * request. Everything runs on 127.0.0.1 with a stub resolver.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createServer } from "node:http";
import net from "node:net";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { capped } from "../api/_lib/capped.mjs";
import { sh } from "../api/_lib/quote.mjs";
import { reportMarkdown, sh as pageSh } from "../site/check/card.js";
import { fetchBody, resolvePublic } from "../api/_lib/guard.mjs";
import { passiveReport } from "../api/_lib/tier1.mjs";
import { createHandler } from "../api/check.mjs";

const HOSTILE = {
  "tags.example.org": "<img ".repeat(60_000),
  "comments.example.org": "<!--".repeat(60_000),
  "spaces.example.org": `<p>${" ".repeat(290_000)}`,
};
let server, port, seen, visitor = 0;

beforeAll(async () => {
  server = createServer((req, res) => {
    const host = String(req.headers.host).split(":")[0];
    seen.push(`${host}${req.url}`);
    const html = (body) => { res.writeHead(200, { "Content-Type": "text/html" }); res.end(body); };
    if (req.url === "/" && HOSTILE[host]) return html(HOSTILE[host]);
    if (host === "newlines.example.org" && req.url === "/.well-known/security.txt") { res.writeHead(200, { "Content-Type": "text/plain" }); return res.end("\n".repeat(32_000)); }
    if (host === "owner.example.net" && req.url === "/robots.txt") { res.writeHead(200, { "Content-Type": "text/plain" }); return res.end("User-agent: Penthera-QuickCheck\nDisallow: /\n"); }
    if (host === "redirect.example.org" && req.url === "/") { res.writeHead(302, { Location: `http://owner.example.net:${port}/?q=1` }); return res.end(); }
    if (/^hop\d+\.example-hop\d+\.org$/.test(host) && req.url === "/") { res.writeHead(302, { Location: `http://busy.example.com:${port}/` }); return res.end(); }
    if (host === "files.example.org") {
      if (req.url === "/robots.txt") { res.writeHead(302, { Location: `http://owner.example.net:${port}/search?q=robots` }); return res.end(); }
      if (req.url === "/") return html('<script src="/a.js"></script><script src="/b.js"></script><script src="/ok.js"></script>');
      if (req.url === "/ok.js") { res.writeHead(200, { "Content-Type": "text/javascript" }); return res.end("1;"); }
      res.writeHead(302, { Location: `http://owner.example.net:${port}/x?q=1` }); return res.end();
    }
    if (host === "assets.example.org" && req.url === "/") return html('<script src="/a.js"></script><script src="/b.js"></script><script src="/ok.js"></script>');
    if (host === "assets.example.org" && req.url === "/ok.js") { res.writeHead(200, { "Content-Type": "text/javascript" }); return res.end("1;"); }
    if (host === "assets.example.org" && req.url.endsWith(".js")) { res.writeHead(302, { Location: `http://owner.example.net:${port}/x?q=1` }); return res.end(); }
    if (host === "brand.example.com" && req.url === "/robots.txt") { res.writeHead(302, { Location: `http://owner.example.net:${port}/robots.txt` }); return res.end(); }
    if (host === "shop.example.org" && req.url === "/") return html(`<script src="http://cdn.example.net:${port}/lib.js"></script>`);
    if (host === "cdn.example.net" && req.url === "/lib.js") { res.writeHead(302, { Location: "/lib@1.2.3.js" }); return res.end(); }
    // Two sites whose robots.txt send you to each other.
    if ((host === "ping.example.org" || host === "pong.example.net") && req.url !== "/") { res.writeHead(302, { Location: `http://${host === "ping.example.org" ? "pong.example.net" : "ping.example.org"}:${port}/x` }); return res.end(); }
    // Every path moves to www, robots.txt too, like most sites with one main address.
    if (host === "moved.example.org") { res.writeHead(301, { Location: `http://www.moved.example.org:${port}${req.url}` }); return res.end(); }
    if (req.url === "/") return html("<!doctype html><p>hello</p>");
    res.writeHead(404, { "Content-Type": "text/plain" });
    return res.end("not found");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  port = server.address().port;
});
afterAll(() => new Promise((r) => server.close(r)));

const nodata = () => Promise.reject(Object.assign(new Error("ENODATA"), { code: "ENODATA" }));
const local = () => ({ lookup: async () => [{ address: "127.0.0.1", family: 4 }], allowPrivate: true, anyPort: true, timeout: 2000, dns: { resolveTxt: nodata, resolveCaa: nodata }, retireDb: {} });
const check = (host, more = {}) => { seen = []; return passiveReport(new URL(`http://${host}:${port}/`), { ...local(), typed: `http://${host}:${port}/`, cpuMs: 300, ...more }); };
const codeOf = (p) => p.then(() => null, (e) => e.code);

describe("a page made to keep us busy", () => {
  it("stops a rule that would run for minutes, and shares one allowance", () => {
    const within = capped(200);
    expect(within(() => 41 + 1)).toBe(42);
    const start = performance.now();
    expect(() => within(() => /^(a+)+$/.test(`${"a".repeat(60)}b`))).toThrow(expect.objectContaining({ code: "too_slow", status: 422 }));
    // Nothing left: the next call gets no second allowance.
    expect(() => within(() => /^(a+)+$/.test(`${"a".repeat(60)}b`))).toThrow(expect.objectContaining({ code: "too_slow" }));
    expect(performance.now() - start).toBeLessThan(2000);
  });

  it("passes our own errors through", () => {
    expect(() => capped(200)(() => { throw new TypeError("ours"); })).toThrow(TypeError);
  });

  it("gives up on hostile pages, without a grade", async () => {
    for (const host of ["tags.example.org", "comments.example.org"]) {
      const start = performance.now();
      expect(await codeOf(check(host)), host).toBe("too_slow");
      expect(performance.now() - start, host).toBeLessThan(3000);
    }
  });

  it("counts the library rules and security.txt too", async () => {
    const slow = { lib: { extractors: { filecontent: ["( +)+x§§version§§"] }, vulnerabilities: [] } };
    expect(await codeOf(check("spaces.example.org", { retireDb: slow }))).toBe("too_slow");
    const start = performance.now();
    const answer = await check("newlines.example.org").then(() => "graded", (e) => e.code);
    expect(["graded", "too_slow"]).toContain(answer);
    expect(performance.now() - start).toBeLessThan(3000);
  });

  it("leaves an ordinary page alone", async () => {
    expect((await check("plain.example.org")).score).toEqual(expect.any(Number));
  });
});

describe("a server that never finishes", () => {
  const raw = async (onData, run) => {
    const sockets = new Set();
    const s = net.createServer((c) => { sockets.add(c); c.on("error", () => {}); c.once("data", () => onData(c)); });
    await new Promise((r) => s.listen(0, "127.0.0.1", r));
    try { return await run(new URL(`http://slow.example.org:${s.address().port}/`)); } finally { for (const c of sockets) c.destroy(); s.close(); }
  };

  it("ends a request whose headers come one byte at a time", async () => {
    let drip;
    const start = performance.now();
    const code = await raw((c) => { c.write("HTTP/1.1 200 OK\r\nX-Slow: "); drip = setInterval(() => c.write("a"), 40); }, (url) => codeOf(fetchBody(url, { ...local(), timeout: 500 })));
    clearInterval(drip);
    expect(code).toBe("timeout");
    expect(performance.now() - start).toBeLessThan(2500);
  });

  it("does not wait on an answer that switches protocols", async () => {
    const start = performance.now();
    const code = await raw((c) => c.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n"), (url) => codeOf(fetchBody(url, { ...local(), timeout: 5000 })));
    expect(code).toBe("unreachable");
    expect(performance.now() - start).toBeLessThan(2500);
  });

  it("does not wait on a name server that never answers", async () => {
    expect(await codeOf(resolvePublic("stuck.example.org", { lookup: () => new Promise(() => {}), timeout: 200 }))).toBe("timeout");
  });

  it("gives a hop no more than what is left of the whole budget", async () => {
    const start = performance.now();
    const code = await raw(() => {}, (url) => codeOf(fetchBody(url, { ...local(), timeout: 5000, timeLeft: () => 400 })));
    expect(code).toBe("timeout");
    expect(performance.now() - start).toBeLessThan(2500);
  });
});

describe("a connection that breaks halfway", () => {
  it("still reads what arrived", async () => {
    for (const head of ["Content-Length: 5000\r\n\r\n<p>hello</p>", "Transfer-Encoding: chunked\r\n\r\nc\r\n<p>hello</p>\r\n"]) {
      const s = net.createServer((c) => { c.on("error", () => {}); c.once("data", () => c.end(`HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n${head}`)); });
      await new Promise((r) => s.listen(0, "127.0.0.1", r));
      const res = await fetchBody(new URL(`http://cut.example.org:${s.address().port}/`), local());
      s.close();
      expect([res.status, res.body, res.truncated], head).toEqual([200, "<p>hello</p>", true]);
    }
  });

  it("gives name, headers and body one deadline together", async () => {
    let drip;
    const s = net.createServer((c) => { c.on("error", () => {}); c.once("data", () => setTimeout(() => { c.write("HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n"); drip = setInterval(() => c.write("a"), 40); }, 500)); });
    await new Promise((r) => s.listen(0, "127.0.0.1", r));
    const slowName = () => new Promise((r) => setTimeout(() => r([{ address: "127.0.0.1", family: 4 }]), 500));
    const start = performance.now();
    const res = await fetchBody(new URL(`http://slow.example.org:${s.address().port}/`), { ...local(), lookup: slowName, timeout: 1500, timeLeft: () => 9000 });
    clearInterval(drip); s.close();
    expect(res.truncated).toBe(true);
    expect(performance.now() - start).toBeLessThan(2600); // 500 + 500 + 1500 without the shared deadline, and the machine may be busy
  }, 10_000);
});

describe("a redirect to somebody else's site", () => {
  const ask = async (body, headers = {}) => {
    seen = [];
    // The API itself refuses other ports, so the test's address gets its port here.
    const handler = createHandler({ ...local(), lookup: async () => [{ address: "127.0.0.1", family: 4 }] });
    const s = createServer(handler);
    await new Promise((r) => s.listen(0, "127.0.0.1", r));
    try {
      const res = await fetch(`http://127.0.0.1:${s.address().port}/api/check`, { method: "POST", headers: { "Content-Type": "application/json", "X-Forwarded-For": `198.51.100.${++visitor}`, ...headers }, body: JSON.stringify(body) });
      return { status: res.status, headers: res.headers, body: await res.json() };
    } finally { s.close(); }
  };

  it("finds that site's opt-out before it loads a page there", async () => {
    expect(await codeOf(check("redirect.example.org", { onHopUrl: () => {} }))).toBe("opted_out");
    expect(seen).toContain("owner.example.net/robots.txt");
    expect(seen.filter((r) => r.startsWith("owner.example.net/?"))).toEqual([]);
  });

  it("never follows a file or robots.txt there", async () => {
    for (const host of ["files.example.org", "assets.example.org"]) {
      const report = await check(host, { onHopUrl: () => {}, cpuMs: 1500 });
      expect(report.score, host).toEqual(expect.any(Number));
      expect(seen, host).toContain(`${host}/ok.js`);
      // Its robots.txt may be asked, for security.txt; nothing else there is.
      expect(seen.filter((r) => r.startsWith("owner.example.net") && !r.endsWith("/robots.txt")), host).toEqual([]);
    }
  });

  it("still reads another site's own robots.txt, and files that move within their site", async () => {
    expect(await codeOf(check("brand.example.com", { onHopUrl: () => {}, cpuMs: 1500 }))).toBe("opted_out");
    await check("shop.example.org", { onHopUrl: () => {}, cpuMs: 1500 });
    expect(seen).toContain("cdn.example.net/lib@1.2.3.js");
  });

  it("stops when no time is left to read an opt-out", async () => {
    let left = 9000;
    const budget = { left: () => left, hop() {} };
    const onHopUrl = (u) => { if (u.hostname === "owner.example.net") left = 400; };
    expect(await codeOf(check("redirect.example.org", { onHopUrl, budget }))).toBe("budget");
    expect(seen.filter((r) => r.startsWith("owner.example.net"))).toEqual([]);
  });

  it("does not hang on two sites that send it to each other", async () => {
    const start = performance.now();
    await check("ping.example.org", { onHopUrl: () => {}, cpuMs: 1500 }).catch(() => {});
    expect(performance.now() - start).toBeLessThan(5000);
  });

  it("reads robots.txt once when a whole site moves to www", async () => {
    expect((await check("moved.example.org", { onHopUrl: () => {}, cpuMs: 1500 })).score).toEqual(expect.any(Number));
    expect(seen.filter((r) => r === "www.moved.example.org/robots.txt")).toHaveLength(1);
  });

  it("refuses a request that another website sent, and nothing else", async () => {
    const cross = await ask({ url: "example.org", consent: true }, { "Sec-Fetch-Site": "cross-site", Origin: "https://evil.example" });
    expect([cross.status, cross.body.error.code]).toEqual([403, "cross_site"]);
    const s = createServer(createHandler(local()));
    await new Promise((r) => s.listen(0, "127.0.0.1", r));
    const own = `http://127.0.0.1:${s.address().port}`;
    const res = await fetch(`${own}/api/check`, { method: "POST", headers: { Origin: own }, body: "{}" });
    expect((await res.json()).error.code).toBe("consent_required");
    s.close();
    for (const site of ["same-origin", "same-site", "none"]) expect((await ask({ url: "example.org" }, { "Sec-Fetch-Site": site })).body.error.code, site).toBe("consent_required");
    expect((await ask({ url: "example.org" })).body.error.code).toBe("consent_required");
    // An older browser sends Origin only.
    for (const Origin of ["https://evil.example", "null"]) expect((await ask({ url: "example.org", consent: true }, { Origin })).body.error.code, Origin).toBe("cross_site");
    expect((await ask({ url: "example.org" }, { Origin: "https://penthera.example", "X-Forwarded-Host": "penthera.example" })).body.error.code).toBe("consent_required");
  });
});

describe("an address inside a command", () => {
  it("leaves a plain address as it is", () => {
    for (const plain of ["https://example.com/", "https://example.com:443/a-b_c/~d.html", "_dmarc.example.com", "https://example.com/a%20b"]) expect(sh(plain)).toBe(plain);
  });

  it("is quoted the same way in the browser and in the downloaded report", () => {
    const bad = "https://x.example/;echo${IFS}HACKED'`";
    expect(pageSh(bad)).toBe(sh(bad));
    expect(pageSh("https://example.com/")).toBe("https://example.com/");
    const md = reportMarkdown({ url: bad, score: 1, verdict: "v", scope: "s", checks: [], checkedAt: "2026-12-27T00:00:00Z" });
    expect(md).toContain(`npx penthera ${sh(bad)}`);
  });

  it("is quoted wherever the page writes a command", () => {
    const code = ["ui.js", "card.js"].map((f) => readFileSync(new URL(`../site/check/${f}`, import.meta.url), "utf8")).join("\n");
    const commands = code.match(/npx penthera \$\{[^}]*/g);
    expect(commands.length).toBeGreaterThan(3);
    for (const c of commands) expect(c).toMatch(/\$\{sh\(/);
  });

  it("never lets a shell run part of it", () => {
    for (const bad of ["https://x.example/;echo${IFS}HACKED", "https://x.example/$(echo HACKED)", "https://x.example/'; echo HACKED; '", "https://x.example/?a=`echo HACKED`&echo HACKED", "https://x.example/a|echo HACKED", "https://$(echo.HACKED).example/"]) {
      const out = execFileSync("/bin/sh", ["-c", `printf %s ${sh(bad)}`], { encoding: "utf8" });
      expect(out, bad).toBe(bad.replace(/`/g, "%60"));
    }
  });

  it("quotes every command of a report", async () => {
    const report = await passiveReport(new URL(`http://plain.example.org:${port}/;id$IFS'x'`), { ...local(), typed: `http://plain.example.org:${port}/` });
    const commands = report.checks.map((c) => c.verify).filter((v) => v?.includes("$IFS"));
    expect(commands.length).toBeGreaterThan(2);
    for (const c of commands) expect(c, c).toMatch(/'https?:\/\/plain\.example\.org:\d+\/;id\$IFS'\\''x'\\'''/);
  });
});
