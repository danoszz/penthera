/**
 * penthera.org/beta: the page (site/beta/) and its sign-up function
 * (api/beta.mjs). The store is a stub on the function's own fetch, so nothing
 * leaves the machine.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildSite } from "../site/build.mjs";
import { KEY, MAX_ENTRIES, NAMES, cleanEmail, cleanName, createHandler, store } from "../api/beta.mjs";

const ENV = { KV_REST_API_URL: "https://store.invalid", KV_REST_API_TOKEN: "test-token" };
let visitor = 0;

/** Run one handler on loopback and send it a request. */
async function ask(handler, { method = "POST", body = { email: "you@example.com" }, type = "application/json", ip = `198.51.100.${++visitor}` } = {}) {
  const server = createServer(handler);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/api/beta`, {
      method, headers: { "Content-Type": type, "X-Forwarded-For": ip },
      body: method === "GET" ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    });
    return { status: res.status, headers: res.headers, body: await res.json() };
  } finally { server.close(); }
}

/** A store that remembers what it was asked: `calls` to write, `asked` for how full it is. */
function stub(answer = () => ({ result: 1 }), ok = true) {
  const calls = [];
  const asked = [];
  return { calls, asked, fetch: async (url, init) => { const command = JSON.parse(init.body); (command[0] === "HLEN" ? asked : calls).push({ url, init, command }); return { ok, json: async () => answer(command) }; } };
}

describe("POST /api/beta", () => {
  it("stores the address and the day, and nothing else", async () => {
    const s = stub();
    const r = await ask(createHandler({ env: ENV, fetch: s.fetch, now: () => Date.UTC(2027, 0, 18, 9) }), { body: { email: "  You@Example.com ", name: "ignored" } });
    expect(r.status).toBe(200);
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(s.calls).toHaveLength(1);
    expect(s.calls[0].command).toEqual(["HSETNX", KEY, "you@example.com", "2027-01-18"]);
    expect(s.calls[0].init.headers.Authorization).toBe("Bearer test-token");
  });

  it("answers the same for a new address and a known one", async () => {
    const fresh = await ask(createHandler({ env: ENV, fetch: stub(() => ({ result: 1 })).fetch }));
    const known = await ask(createHandler({ env: ENV, fetch: stub(() => ({ result: 0 })).fetch }));
    expect([known.status, known.body]).toEqual([fresh.status, fresh.body]);
  });

  it("never says yes when nothing was saved", async () => {
    const handlers = [
      createHandler({ env: {}, fetch: stub().fetch }),
      createHandler({ env: ENV, fetch: stub(() => ({ error: "WRONGTYPE" })).fetch }),
      createHandler({ env: ENV, fetch: stub(() => ({ result: 1 }), false).fetch }),
      createHandler({ env: ENV, fetch: async () => { throw new Error("store.invalid test-token"); } }),
    ];
    for (const [i, h] of handlers.entries()) {
      const r = await ask(h);
      expect(r.status, `handler ${i}`).toBeGreaterThanOrEqual(500);
      expect(JSON.stringify(r.body)).not.toMatch(/store\.invalid|test-token/);
    }
  });

  it("refuses what is not an address, without asking the store", async () => {
    const s = stub();
    const h = createHandler({ env: ENV, fetch: s.fetch });
    for (const body of ["", "nope", "null", "[]", { email: ["a@b.co"] }, { email: "a@b" }, { email: "a b@c.co" }, { email: "a@b.co\nX: 1" }, { email: `${"a".repeat(65)}@b.co` }, { email: "a@b.co", pad: "x".repeat(2000) }]) {
      expect((await ask(h, { body })).status, JSON.stringify(body).slice(0, 60)).toBe(400);
    }
    expect((await ask(h, { type: "text/plain" })).status).toBe(415);
    expect((await ask(h, { method: "GET" })).status).toBe(405);
    expect(s.calls).toHaveLength(0);
    for (const good of ["a@b.co", "first.last+tag@sub.example.org", "jan@straße.de"]) expect(cleanEmail(good)).toBe(good);
  });

  it("stops a visitor after five tries a minute", async () => {
    const s = stub();
    const h = createHandler({ env: ENV, fetch: s.fetch });
    for (let i = 0; i < 5; i++) expect((await ask(h, { ip: "203.0.113.9" })).status).toBe(200);
    const r = await ask(h, { ip: "203.0.113.9" });
    expect(r.status).toBe(429);
    expect(Number(r.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(s.calls).toHaveLength(5);
  });

  it("holds a username for the first who asks, in a list of its own", async () => {
    const s = stub();
    const r = await ask(createHandler({ env: ENV, fetch: s.fetch }), { body: { email: "you@example.com", username: " @Some_One1 " } });
    expect([r.status, r.body]).toEqual([200, { ok: true }]);
    expect(s.calls.map((c) => c.command)).toEqual([["HSETNX", NAMES, "some_one1", "you@example.com"]]);
    const taken = await ask(createHandler({ env: ENV, fetch: stub(() => ({ result: 0 })).fetch }), { body: { email: "other@example.com", username: "some_one1" } });
    expect(taken.status).toBe(409);
    expect(JSON.stringify(taken.body)).not.toMatch(/@example/);
  });

  it("refuses names that are ours, too short or not plain letters, without asking the store", async () => {
    const s = stub();
    const h = createHandler({ env: ENV, fetch: s.fetch });
    for (const username of ["", "ab", "1abc", "a b c", "p\u0435nthera", "a".repeat(21), "x\ny", "../abc", null, 5, ["abc"], {}]) expect((await ask(h, { body: { email: "a@b.co", username } })).status, String(username)).toBe(400);
    for (const username of ["admin", "Penthera", "@support", "verified"]) expect((await ask(h, { body: { email: "a@b.co", username } })).status, username).toBe(409);
    expect((await ask(h, { body: { email: "nope", username: "goodname" } })).status).toBe(400);
    expect(s.calls).toHaveLength(0);
    expect(cleanName("Good_name9")).toBe("good_name9");
  });

  it("limits how many names one visitor tries, apart from the sign-up itself", async () => {
    const h = createHandler({ env: ENV, fetch: stub().fetch }), ip = "203.0.113.10";
    for (let i = 0; i < 8; i++) expect((await ask(h, { ip, body: { email: "a@b.co", username: `name${i}` } })).status).toBe(200);
    expect((await ask(h, { ip, body: { email: "a@b.co", username: "name9" } })).status).toBe(429);
    expect((await ask(h, { ip })).status).toBe(200);
  });

  it("closes when the list is full, before it looks anybody up", async () => {
    for (const body of [{ email: "a@b.co" }, { email: "a@b.co", username: "goodname" }]) {
      const s = stub((c) => ({ result: c[0] === "HLEN" ? MAX_ENTRIES : 1 }));
      const r = await ask(createHandler({ env: ENV, fetch: s.fetch }), { body });
      expect(r.status).toBe(503);
      expect(s.asked.map((c) => c.command)).toEqual([["HLEN", body.username ? NAMES : KEY]]);
      expect(s.calls).toHaveLength(0);
    }
  });

  it("refuses a large body that the platform has already parsed", async () => {
    const s = stub(), h = createHandler({ env: ENV, fetch: s.fetch });
    const parsed = (req, res) => { req.body = { email: "a@b.co" }; return h(req, res); };
    expect((await ask(parsed, { body: { email: "a@b.co", more: "x".repeat(5000) } })).status).toBe(400);
    expect((await ask(parsed)).status).toBe(200);
    expect(s.calls).toHaveLength(1);
  });

  it("needs both the store's address and its token", () => {
    expect(store({ KV_REST_API_URL: "https://x" })).toBeNull();
    expect(store(ENV)).toEqual({ url: "https://store.invalid", token: "test-token" });
  });
});

describe("/beta", () => {
  let dir, out, page;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "penthera-beta-")); out = join(dir, "dist");
    const stars = process.env.PENTHERA_SITE_STARS;
    process.env.PENTHERA_SITE_STARS = "off";
    try { await buildSite({ out, drafts: false }); } finally { if (stars === undefined) delete process.env.PENTHERA_SITE_STARS; else process.env.PENTHERA_SITE_STARS = stars; }
    page = readFileSync(join(out, "beta.html"), "utf8");
  }, 180_000);
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("fits the site's policy: nothing inline, nothing from another origin, every file there", () => {
    expect(page).not.toMatch(/<style|\sstyle="|\son\w+="|<script(?![^>]*\bsrc=)/);
    for (const m of page.matchAll(/<(?:script|link rel="(?:stylesheet|icon|apple-touch-icon)"|img)\b[^>]*?\b(?:src|href)="([^"]+)"/g)) {
      expect(m[1]).toMatch(/^\//);
      expect(existsSync(join(out, m[1].split("?")[0])), m[1]).toBe(true);
    }
    for (const m of readFileSync(join(out, "beta.css"), "utf8").matchAll(/url\(([^)]+)\)/g)) expect(existsSync(join(out, m[1])), m[1]).toBe(true);
    expect(existsSync(join(out, "media", "beta", "card.jpg"))).toBe(true);
    expect(page).not.toMatch(/\{\{|@@/);
  });

  it("says what happens with the address next to the field, as docs/privacy.md does", () => {
    const privacy = readFileSync(join(import.meta.dirname, "..", "docs", "privacy.md"), "utf8");
    for (const text of [page, privacy]) for (const word of ["the day", "Upstash", "daan@penthera.org", "When the beta ends, we delete every address"]) expect(text).toContain(word);
  });

  it("shows success only after the function's 200, and sends to one address", () => {
    const js = readFileSync(join(out, "beta.js"), "utf8");
    expect(js.split("fetch(").length - 1).toBe(1);
    expect(js).toContain("fetch('/api/beta'");
    expect(js).toContain("if(status===200)return sent()");
    expect(js).toContain("if(status===200){claim.hidden=true");
    expect(js).not.toMatch(/localStorage|document\.cookie|sendBeacon|XMLHttpRequest/);
  });

  it("makes its sound itself, with a button to turn it off, and keeps the logo flat", () => {
    const js = readFileSync(join(out, "beta.js"), "utf8");
    expect(js).not.toMatch(/new Audio\(|decodeAudioData|\.(?:mp3|wav|ogg|m4a)\b/);
    expect(page).toMatch(/<button[^>]*id="snd"/);
    expect(page).not.toMatch(/linearGradient|<audio/);
  });

  it("is white: black words on a white ground, with the same white behind the live picture", () => {
    const css = readFileSync(join(out, "beta.css"), "utf8"), js = readFileSync(join(out, "beta.js"), "utf8");
    expect(css).toMatch(/color:var\(--ink\);background:#fff/);
    expect(css).toContain("color-scheme:light");
    expect(js).toContain("clearValue:[1,1,1,1]");
    expect(page).toContain('<meta name="theme-color" content="#ffffff">');
  });

  it("is linked from nowhere yet", () => {
    for (const f of readdirSync(out, { recursive: true }).map(String).filter((n) => /\.html$|sitemap\.xml$|^llms\.txt$/.test(n) && n !== "beta.html")) {
      expect(readFileSync(join(out, f), "utf8"), f).not.toMatch(/href="\/beta"|penthera\.org\/beta</);
    }
  });
});
