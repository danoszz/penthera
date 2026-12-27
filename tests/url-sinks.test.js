/**
 * Who chooses the host: `ssrf` and `open-redirect` (lib/whitebox/url-sinks.js).
 * The safe half matters as much as the other: most redirects in an app are fine.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { findSinks, scanCodeSinks } from "../lib/whitebox/code-sinks.js";

const read = (src) => {
  const cut = [];
  const hits = findSinks(src, { compact: true, onIncomplete: (x) => cut.push(x) }).filter((h) => /^(?:ssrf|open-redirect)$/.test(h.pattern));
  return { cut, seen: [...new Set(hits.map((h) => `${h.pattern} ${h.checked}`))].join(", ") };
};
const POST = (body) => `export async function POST(req) {\n${body}\n}`;
const EXPRESS = (body) => `app.get("/x", async (req, res) => {\n${body}\n});`;

describe("an address the visitor chooses", () => {
  it.each([
    ["a field of the body", "ssrf none", POST("const { url } = await req.json(); await fetch(url);")],
    ["an Express query", "ssrf none", EXPRESS("const r = await axios.get(req.query.url);")],
    ["searchParams from the request URL", "ssrf none", "export async function GET(request) { const { searchParams } = new URL(request.url); const t = searchParams.get('url'); return fetch(t); }"],
    ["a helper in the same file", "ssrf none", `async function load(u) { return fetch(u); }\n${POST("const b = await req.json(); return load(b.url);")}`],
    ["only the host", "ssrf none", EXPRESS("http.get('http://' + req.body.host + '/x', cb);")],
    ["an options object", "ssrf none", EXPRESS("axios({ method: 'get', url: req.body.link });")],
    ["a schema's result", "ssrf none", `const s = z.object({ url: z.string().url() });\n${POST("const { url } = s.parse(await req.json()); await fetch(`${url}/x`);")}`],
    ["a headless browser", "ssrf none", POST("const b = await req.json(); await page.goto(new URL(b.url).toString());")],
    ["a Hono query", "ssrf none", "app.get('/p', async (c) => { const u = c.req.query('url'); return fetch(u); });"],
    ["a redirect after status()", "open-redirect none", EXPRESS("res.status(302).redirect(req.query.to);")],
    ["a chained Location header", "open-redirect none", EXPRESS("res.status(302).setHeader('Location', req.query.to).end();")],
    ["the body taken off the request", "ssrf none", EXPRESS("const { body } = req;\nawait fetch(body.url);")],
    ["a handler that takes the body itself", "ssrf none", "app.post('/x', async ({ body }, res) => { await fetch(body.url); });"],
    ["a body with a fallback", "ssrf none", POST("const { url } = await req.json().catch(() => ({}));\nawait fetch(url);")],
    ["a typed body", "ssrf none", POST("const { url }: { url: string; name: string } = await req.json();\nawait fetch(url);")],
    ["a function with a typed promise", "ssrf none", "export async function POST(req: Request): Promise<{ ok: boolean }> {\nconst { url } = await req.json();\nawait fetch(url);\n}"],
    ["each address in a list", "ssrf none", POST("const { urls } = await req.json();\nawait Promise.all(urls.map((u) => fetch(u)));")],
    ["a loop over a list", "ssrf none", POST("const { urls } = await req.json();\nfor (const u of urls) await fetch(u);")],
    ["an axios client", "ssrf none", `const api = axios.create({ timeout: 1 });\n${EXPRESS("await api.get(req.query.url);")}`],
    ["undici's request", "ssrf none", `import { request } from "undici";\n${EXPRESS("await request(req.query.url);")}`],
    ["a tRPC input", "ssrf none", "export const r = t.procedure.input(S).mutation(async ({ input }) => { await fetch(input.url); });"],
    ["a wrapper that checks nothing", "open-redirect none", `function goTo(u) { return u || "/"; }\n${EXPRESS("res.redirect(goTo(req.query.to));")}`],
    ["a schema that only says it is a URL", "ssrf none", POST("const p = S.safeParse(await req.json());\nif (!p.success) return bad();\nawait fetch(p.data.url);")],
    ["a long comment in the destructuring", "ssrf none", POST(`const { /* ${"x".repeat(900)} */ url } = await req.json();\nawait fetch(url);`)],
    ["a tidied address", "ssrf none", POST("const { url } = await req.json();\nconst clean = url.replace(/\\/$/, '');\nawait fetch(clean);")],
    ["a test for http only", "ssrf none", POST("const { url } = await req.json();\nif (!/^https?:\\/\\//i.test(url)) return bad();\nawait fetch(url);")],
    ["a query with a default", "open-redirect none", EXPRESS("res.redirect(req.query.to || '/');")],
    ["a status first", "open-redirect none", EXPRESS("res.redirect(302, req.query.to);")],
    ["one slash in front, which //host gets past", "open-redirect none", EXPRESS("res.redirect('/' + req.query.to);")],
    ["the origin with no slash after it", "open-redirect none", "export async function GET(request) { const { searchParams, origin } = new URL(request.url); const next = searchParams.get('next') ?? '/'; return NextResponse.redirect(`${origin}${next}`); }"],
    ["new URL with a base, which an absolute URL replaces", "open-redirect none", "export async function GET(request) { const next = request.nextUrl.searchParams.get('next') || '/'; return NextResponse.redirect(new URL(next, request.url)); }"],
    ["a page's searchParams", "open-redirect none", "export default async function Page({ searchParams }) { const { next } = await searchParams; redirect(next); }"],
    ["a SvelteKit action", "open-redirect none", "export const actions = { default: async ({ url }) => { const next = url.searchParams.get('to') ?? '/app'; redirect(303, next); } };"],
    ["a Location header", "open-redirect none", EXPRESS("res.setHeader('Location', req.query.u); res.end();")],
    ["a Location in an object", "open-redirect none", "export async function GET(req) { const u = req.nextUrl.searchParams.get('u'); return new Response(null, { status: 302, headers: { Location: u } }); }"],
    ["a Server Action's form", "open-redirect none", "'use server';\nexport async function go(formData) { const to = formData.get('to') as string; redirect(to); }"],
    ["a later assignment", "open-redirect none", EXPRESS("let to = '/';\nif (req.query.to) { to = req.query.to; }\nres.redirect(to);")],
  ])("reports %s", (_, want, src) => expect(read(src)).toEqual({ cut: [], seen: want }));
});

describe("the ways people write it", () => {
  it.each([
    ["an options object with a name", POST("const { url } = await req.json();\nconst config = { method: 'get', url };\nawait axios(config);")],
    ["a field of each item", POST("const { items } = await req.json();\nawait Promise.all(items.map(({ url }) => fetch(url)));")],
    ["a loop over fields", POST("const { items } = await req.json();\nfor (const { url } of items) await fetch(url);")],
    ["a form as an object", POST("const form = await req.formData();\nconst data = Object.fromEntries(form);\nawait fetch(data.url);")],
    ["a name filled in later", POST("let url;\n({ url } = await req.json());\nawait fetch(url);")],
    ["a request nobody else reads", "export async function POST(_req) { const { url } = await _req.json(); await fetch(url); }"],
    ["the part before the query", POST("const { url } = await req.json();\nawait fetch(url.split('?')[0]);")],
    ["Nuxt", "export default defineEventHandler(async (event) => { const { url } = await readBody(event); return fetch(url); });"],
    ["Nuxt's query", "export default defineEventHandler((event) => { const q = getQuery(event); return fetch(q.url); });"],
  ])("reads %s", (_, src) => expect(read(src)).toEqual({ cut: [], seen: "ssrf none" }));
});

describe("an address the file sets", () => {
  it.each([
    ["a fixed host", POST("const { id } = await req.json(); await fetch(`https://api.x.com/v1/${id}`); await fetch('https://api.x.com/v1/' + id);")],
    ["a base address in a constant", `const BASE = "https://api.x.com/v1/";\n${POST("const { id } = await req.json(); await fetch(BASE + id); await fetch(`${BASE}users/${id}`);")}`],
    ["a query added to a string", EXPRESS("let url = 'https://api.x.com/s?a=1';\nurl += '&q=' + req.query.q;\nurl = url + '&p=' + req.query.p;\nawait fetch(url);")],
    ["an app's own scheme", EXPRESS("res.redirect(`myapp://auth?token=${req.query.t}`);")],
    ["a location that is no header", POST("const b = await req.json(); form.append('location', b.city); await db.insert({ Location: b.city });")],
    ["a host from the environment", POST("const { id } = await req.json(); await fetch(`${process.env.API}/v1/${id}`);")],
    ["request data in the body only", POST("const b = await req.json(); await fetch('https://api.x.com', { method: 'POST', body: JSON.stringify(b) });")],
    ["a lookup in a list", POST("const { name } = await req.json(); await fetch(TARGETS[name]);")],
    ["a checkout session's own URL", POST("const b = await req.json(); const s = await stripe.checkout.sessions.create({ price: b.price }); return NextResponse.redirect(s.url);")],
    ["a query added to a fixed URL", "export async function GET(req) { const u = new URL('https://api.x.com/q'); u.searchParams.set('q', req.nextUrl.searchParams.get('q')); return fetch(u); }"],
    ["the same name in another function", `${POST("const { url } = await req.json(); save(url);")}\nexport async function b() { const url = 'https://x.com/a'; await fetch(url); }`],
    ["middleware's own login page", "export function middleware(request) { const url = request.nextUrl.clone(); url.pathname = '/login'; return NextResponse.redirect(url); }\nexport const b = (request) => NextResponse.redirect(new URL('/login', request.url));"],
    ["a path on this site", EXPRESS("res.redirect('/user/' + req.params.id); res.redirect(`/user/${req.params.id}?a=1`);")],
    ["a choice between fixed pages", EXPRESS("res.redirect(req.query.next === '/a' ? '/a' : '/b');")],
    ["a value encoded into a query", EXPRESS("res.redirect(`/login?to=${encodeURIComponent(req.query.x)}`);")],
    ["a location header the server sends along", POST("const b = await req.json(); await fetch('https://api.x.com', { headers: { location: b.city } });")],
    ["a client component", "'use client';\nexport default function P() { const u = searchParams.get('u'); fetch(u); }"],
  ])("says nothing about %s", (_, src) => expect(read(src)).toEqual({ cut: [], seen: "" }));
});

describe("a check on the address", () => {
  const CALLBACK = (line) => `export async function GET(request) {\nconst { searchParams, origin } = new URL(request.url);\nconst to = searchParams.get("next") ?? "/";\n${line}\nreturn NextResponse.redirect(\`\${origin}\${next}\`);\n}`;
  const HOSTS = 'const HOSTS = new Set(["a.com", "b.com"]);\n';
  it.each([
    ["a function it can't read", "ssrf some", POST("const { url } = await req.json();\nawait assertPublicUrl(url);\nawait fetch(url);")],
    ["a list it can't see", "ssrf some", POST("const { url } = await req.json();\nif (!ALLOWED.includes(new URL(url).hostname)) return bad();\nawait fetch(url);")],
    ["startsWith('/') alone, which //host passes", "open-redirect some", EXPRESS("const next = req.query.next;\nres.redirect(next.startsWith('/') ? next : '/');")],
    ["a fixed list of hosts", "ssrf some", HOSTS + POST("const { u } = await req.json();\nconst url = new URL(u);\nif (!HOSTS.has(url.hostname)) {\n  return bad();\n}\nawait fetch(url, { redirect: 'error' });")],
    ["the same list, and a fetch that follows redirects", "ssrf some", HOSTS + POST("const { u } = await req.json();\nconst url = new URL(u);\nif (!HOSTS.has(url.hostname)) return bad();\nawait fetch(url);")],
    ["one slash and not two, which /\\\\evil.com passes", "open-redirect some", EXPRESS("const next = String(req.query.next);\nconst ok = next.startsWith('/') && !next.startsWith('//');\nres.redirect(ok ? next : '/');")],
    ["a result nobody reads", "open-redirect none", EXPRESS("const next = String(req.query.next);\nconst ok = next.startsWith('/') && !next.startsWith('//');\nres.redirect(next);")],
    ["a write after the check", "ssrf some", HOSTS + POST("const { u, v } = await req.json();\nlet url = new URL(u);\nif (!HOSTS.has(url.hostname)) return bad();\nurl = new URL(v);\nawait fetch(url);")],
    ["a check after the fetch", "ssrf none", POST("const { url } = await req.json();\nawait fetch(url);\nif (!isAllowed(url)) return bad();")],
    ["a check of the body, not the address", "ssrf none", POST("const body = await req.json();\nif (!validate(body)) return bad();\nawait fetch(body.url);")],
    ["a check in another handler", "ssrf none", `${POST("const { url } = await req.json();\nif (!isAllowed(url)) return bad();\nsave(url);")}\nexport async function PUT(req) {\nconst { url } = await req.json();\nawait fetch(url);\n}`],
    ["a list by a name that says nothing", "ssrf some", `const REGIONS = ["eu", "us"];\n${POST("const { region } = await req.json();\nif (!REGIONS.includes(region)) return bad();\nawait fetch(`https://${region}.api.com/`);")}`],
    ["a list from another file", "ssrf some", `import { REGIONS } from "./config.js";\n${POST("const { region } = await req.json();\nif (!REGIONS.includes(region)) return bad();\nawait fetch(`https://${region}.api.com/`);")}`],
    ["a pattern for the whole text", "ssrf some", POST("const { h } = await req.json();\nif (!/^[a-z0-9-]+$/.test(h)) return bad();\nawait fetch(`https://${h}.api.com/`);")],
    ["the same pattern under a name", "ssrf some", `const SLUG = /^[a-z0-9-]+$/;\n${POST("const { h } = await req.json();\nif (!SLUG.test(h)) return bad();\nawait fetch(`https://${h}.api.com/`);")}`],
    ["a condition over many lines", "ssrf some", POST("const { url } = await req.json();\nif (\n  !url ||\n  !isAllowed(url)\n) return bad();\nawait fetch(url);")],
    ["a check kept in a name", "ssrf some", POST("const { url } = await req.json();\nconst ok = isAllowed(url);\nif (!ok) return bad();\nawait fetch(url);")],
    ["a pattern that any address passes", "ssrf none", POST("const { u } = await req.json();\nif (!/^https?:.+$/.test(u)) return bad();\nawait fetch(u);")],
    ["an answer read in a template only", "ssrf some", POST("const { r } = await req.json();\nconst region = ALLOWED_REGIONS.includes(r) ? r : 'eu';\nawait fetch(`https://${region}.api.com/x`);")],
    ["a name looked up with in", "ssrf some", `const REGIONS = ["eu", "us"];\n${POST("const { r } = await req.json();\nif (!(r in REGIONS)) return bad();\nawait fetch(`https://${r}.api.com/x`);")}`],
    ["a guard that rejects, before a path", "ssrf some", POST("const { path } = await req.json();\nif (typeof path !== 'string' || !path.startsWith('/')) return bad();\nawait fetch('https://api.example.com' + path);")],
    ["the same as a pattern", "ssrf some", POST("const { path } = await req.json();\nif (!/^\\/[a-z/]*$/.test(path)) return bad();\nawait fetch(`${process.env.API_URL}${path}`);")],
    ["one checked part and one that is not", "ssrf none", POST("const { a, b } = await req.json();\nif (!isAllowed(a)) return bad();\nawait fetch(`https://${a}${b}`);")],
    ["both parts checked", "ssrf some", POST("const { a, b } = await req.json();\nif (!isAllowed(a) || !isAllowed(b)) return bad();\nawait fetch(`https://${a}${b}`);")],
    ["a checked choice and one that is not", "ssrf none", POST("const { a, b } = await req.json();\nif (!isAllowed(a)) return bad();\nawait fetch(a || b);")],
    ["a check on the whole", "ssrf some", POST("const { a, b } = await req.json();\nconst url = `https://${a}${b}`;\nif (!isAllowed(url)) return bad();\nawait fetch(url);")],
    ["every one of a list checked", "ssrf some", POST("const { urls } = await req.json();\nif (!urls.every(isAllowed)) return bad();\nfor (const u of urls) await fetch(u);")],
    ["an address that is only completed", "ssrf none", POST("let { url } = await req.json();\nif (url.startsWith('/')) url = base + url;\nawait fetch(url);")],
    ["a test that it is there", "ssrf none", POST("const { url } = await req.json();\nassert(url, 'url is required');\nassertString(url);\nawait fetch(url);")],
    ["a check with a non-breaking space in it", "ssrf some", POST("const { url } = await req.json();\nif (!isAllowed(\u00a0url)) return bad();\nawait fetch(url);")],
    ["an assertion that compares", "ssrf some", POST("const { url } = await req.json();\nassert(isAllowed(url), 'no');\nawait fetch(url);")],
    ["an answer that is only logged", "ssrf none", POST("const { url } = await req.json();\nconst ok = isAllowed(url);\nconsole.log(ok);\nawait fetch(url);")],
    ["a queue", "ssrf none", POST("const { url } = await req.json();\nif (QUEUE.has(url)) return done();\nawait fetch(url);")],
    ["a check whose answer is thrown away", "ssrf none", POST("const { url } = await req.json();\nisAllowed(url);\nawait fetch(url);")],
    ["a rate limit", "ssrf none", POST("const { url } = await req.json();\nawait checkRateLimit(req.ip, url);\nawait fetch(url);")],
    ["a session", "ssrf none", POST("const { url } = await req.json();\nif (!verifySession(req, url)) return bad();\nawait fetch(url);")],
    ["a cache", "ssrf none", POST("const { url } = await req.json();\nif (hostCache.has(url)) return hostCache.get(url);\nawait fetch(url);")],
    ["words in a log line", "ssrf none", POST("const { url } = await req.json();\nlog('is it safe (url)?');\nawait fetch(url);")],
    ["a path behind the site's own origin", "open-redirect strong", CALLBACK("const next = to.startsWith('/') ? to : '/';")],
    ["that path written again later, by an unchecked one", "open-redirect none", CALLBACK("let next = to.startsWith('/') ? to : '/';\nnext = searchParams.get('b');")],
    ["a path for a host, without its slash", "open-redirect none", CALLBACK("const next = to;")],
  ])("grades %s", (_, want, src) => expect(read(src).seen).toBe(want));
});

// Each of these once gave a fetch or a redirect the note "well checked" (blind review, 25 Dec 2026).
describe("a check that does not hold is never a note", () => {
  const body = (check, more = "") => `const HOSTS = new Set(["a.com"]);\n${more}\n${POST(`const { u, v, strict } = await req.json();\nlet url = new URL(u);\n${check}\nreturn fetch(url, { redirect: "error" });`)}`;
  const GUARD = "if (!HOSTS.has(url.hostname)) return bad();";
  it.each([
    ["it only logs", body("if (!HOSTS.has(url.hostname)) console.error('unknown');")],
    ["the visitor can turn it off", body("if (strict && !HOSTS.has(url.hostname)) return bad();")],
    ["it is inside another if", body(`if (v) {\n${GUARD}\n}`)],
    ["it is in a callback", body(`items.forEach(() => {\n${GUARD}\n});`)],
    ["it is in a function nobody calls", body(`function check() {\n${GUARD}\n}`)],
    ["it is negated twice", body("if (!!HOSTS.has(url.hostname)) return bad();")],
    ["the host is written after it", body(`${GUARD}\nurl.hostname = v;`)],
    ["the address is replaced after it", body(`${GUARD}\nif (v) url = v;`)],
    ["the list grows", body(GUARD, "export async function PUT(req) { const b = await req.json(); HOSTS.add(b.host); }")],
    ["the list is one text", body("if (!LIST.includes(url.hostname)) return bad();", 'const LIST = "a.com,b.com";')],
    ["the host is cut out by hand", body("const hostname = u.match(/\\/\\/(.*)$/)[1];\nif (!HOSTS.has(hostname)) return bad();")],
    ["the origin comes from the visitor", EXPRESS("const { origin } = req.query;\nconst to = req.query.n;\nconst next = to.startsWith('/') ? to : '/';\nres.redirect(`${origin}${next}`);")],
    ["the branches are swapped", EXPRESS("const n = req.query.n;\nres.redirect(n.startsWith('/') && !n.startsWith('//') ? '/' : n);")],
    ["the value is decoded after it", EXPRESS("const n = req.query.n;\nres.redirect(n.startsWith('/') && !n.startsWith('//') ? decodeURIComponent(n) : '/');")],
  ])("%s", (_, src) => {
    const { seen } = read(src);
    expect(seen).not.toBe("");
    expect(seen).not.toContain("strong");
  });
});

describe("the finding", () => {
  let dir;
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "penthera-url-")); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const scan = (src) => { writeFileSync(join(dir, "a.js"), src); return scanCodeSinks(dir); };

  it("is high for a fetch and medium for a redirect, one level lower behind a check, a note behind your own origin", () => {
    const of = (src) => { const [f, ...more] = scan(src); expect(more).toEqual([]); return [f.severity, f.confidence, f.pattern, f.file, f.line]; };
    expect(of(EXPRESS("await fetch(req.query.u);"))).toEqual(["high", "likely", "ssrf", "a.js", 2]);
    expect(of(EXPRESS("const u = req.query.u;\nif (!isAllowed(u)) return;\nawait fetch(u);"))).toEqual(["medium", "potential", "ssrf", "a.js", 4]);
    expect(of(EXPRESS("res.redirect(req.query.u);"))).toEqual(["medium", "likely", "open-redirect", "a.js", 2]);
    expect(of(EXPRESS("const n = req.query.n;\nconst next = n.startsWith('/') ? n : '/';\nres.redirect(`${req.nextUrl.origin}${next}`);"))).toEqual(["info", "potential", "open-redirect", "a.js", 4]);
  });

  it("takes the worst address in the file, however many checked ones come first", () => {
    const safe = "app.get('/s', (req, res) => {\nconst n = req.query.n;\nres.redirect(n.startsWith('/') && !n.startsWith('//') ? n : '/');\n});\n";
    const [f] = scan(safe.repeat(40) + EXPRESS("res.redirect(req.query.u);"));
    expect([f.severity, f.line]).toEqual(["medium", 162]);
  });
});

describe("a file written to slow it down", () => {
  const N = 60_000;
  const sink = `\n${EXPRESS("await fetch(req.query.u);")}\n`;
  it.each([
    ["nested calls", "fetch(".repeat(N / 6)],
    ["joined text", `fetch(${"a+".repeat(N / 2)}req.query.u);`],
    ["a long template", `fetch(\`${"${a}".repeat(N / 4)}\`);`],
    ["nested templates", `fetch(${"`${".repeat(N / 6)}x${"}`".repeat(N / 6)});`],
    ["a chain of names", `${Array.from({ length: N / 16 }, (_, i) => `let a${i + 1}=a${i};`).join("\n")}\nfetch(a${N / 16});`],
    ["one name bound many times", `${"let x=x.host;".repeat(N / 13)}fetch(x);`],
    ["an empty value over many lines", `let q=${"\n".repeat(N)}1;\nlet z=req.query.u;fetch(z);`],
    ["many hosts and many checks", `function f(req){\nconst u=req.query.u;\n${Array.from({ length: N / 80 }, (_, i) => `const h${i}=new URL(u).host;`).join("\n")}\n${"if(!safe(q))return;\n".repeat(N / 40)}fetch(u);}`],
    ["many hosts, names and sinks", "const h=new URL(url).hostname;const url=req.query.u;fetch(url);".repeat(6000)],
    ["many sinks and checks", `let x=req.query.u;\n${"if(!ok(x))return;\nfetch(x);\n".repeat(N / 28)}`],
  ])("reads %s in time, and still says what it found or that it stopped", (_, text) => {
    const t = performance.now();
    const { cut, seen } = read(text + sink);
    expect(performance.now() - t).toBeLessThan(5000);
    expect(seen.includes("ssrf") || cut.length > 0).toBe(true);
  });
});
