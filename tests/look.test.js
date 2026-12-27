// The daily look (look/): from a report to a note without a single name in it, and the script as GitHub runs it.
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { KIND_IDS, kindOf } from "../look/kinds.mjs";
import { buildNote } from "../look/note.mjs";

const ROOT = new URL("..", import.meta.url).pathname;
const APP = "a".repeat(24);
const family = (id, examined, skipped = {}) => ({ id, ran: true, examined, skipped });
const report = (more = {}) => ({ modes: ["repo"], errors: [], coverage: { truncated: false, families: [family("secrets", 3, { "type-not-read": 2 }), family("code-sinks", 1)] }, findings: [], brief: { verdict_id: "clean" }, ...more });
const note = (r, more = {}) => buildNote(r, { engine: "2.6.1", exitCode: 0, unread: 5, bucketOf: () => ({ bucket: "act" }), ...more });

describe("the note", () => {
  it("holds counts and our own ids, never a word from the project", () => {
    const nasty = { severity: "high", title: "secret-project-name", category: "my-own-category", templateId: "rule-from-customer", file: "src/hidden.js" };
    const coverage = { ...report().coverage, excludedDirs: ["very-secret-folder"], families: [...report().coverage.families, family("customer-part", 1)] };
    expect(kindOf(nasty)).toBe("other");
    expect(note(report({ findings: [nasty], coverage }))).toEqual({
      v: 1, engine: "2.6.1", outcome: "looked", read: ["secrets", "code-sinks"], partly: false, missed: expect.any(Number), aside: 0, unread: 5, kinds: { other: [1, 1] },
    });
    expect(new Set(KIND_IDS).size).toBe(KIND_IDS.length);
  });

  it("says 'couldn't look' for every way a scan can go wrong", () => {
    const only = (...families) => report({ modes: ["repo", "agents"], coverage: { truncated: false, families } });
    const cases = [
      ["report", null], ["report", {}], ["report", report({ modes: ["agents"] })], ["report", report({ coverage: null })], ["report", report({ findings: [null] })],
      ["engine", report(), { exitCode: 137 }], ["engine", report(), { exitCode: -1 }], ["engine", report(), { bucketOf: undefined }], ["engine", report(), { unread: null }],
      ["incomplete", report({ errors: ["x"] })], ["incomplete", report({ findings: [{ title: "Repo could not be checked", category: "config", source: "repo-scan" }] })],
      ["too-big", report({ coverage: { ...report().coverage, truncated: true } })], ["nothing", report({ brief: { verdict_id: "none" } })],
      ["nothing", only(family("secrets", 0))], ["nothing", only(family("secrets", 9), family("code-sinks", 0))],
    ];
    for (const [why, r, more] of cases) expect(note(r, more)).toEqual({ v: 1, engine: "2.6.1", outcome: "couldnt", why });
  });
});

describe("the action", () => {
  const action = readFileSync(join(ROOT, "look/action.yml"), "utf8");
  it("pins what it uses, keeps no login and puts no input in a command", () => {
    const uses = [...action.matchAll(/uses: \S+@(\S+)/g)].map((m) => m[1]);
    expect(uses.length).toBeGreaterThan(0);
    for (const ref of uses) expect(ref).toMatch(/^[0-9a-f]{40}$/);
    for (const [, run] of action.matchAll(/run: (.*)/g)) expect(run).not.toContain("${{");
    expect(action).toContain("persist-credentials: false");
  });
});

describe("the script, with a real scan and a stand-in for GitHub and the app", () => {
  let dir, web, at, answers = [], got = [];
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "penthera-look-"));
    web = createServer(async (req, res) => {
      if (req.url.startsWith("/token")) return res.end(JSON.stringify({ value: "proof" }));
      const body = [];
      for await (const c of req) body.push(c);
      const status = answers.shift() ?? 200;
      if (status === 200) got.push({ note: JSON.parse(Buffer.concat(body)), proof: req.headers.authorization });
      res.writeHead(status).end();
    });
    await new Promise((r) => web.listen(0, "127.0.0.1", r));
    at = `http://127.0.0.1:${web.address().port}`;
  });
  afterAll(async () => { await new Promise((r) => web.close(r)); rmSync(dir, { recursive: true, force: true }); });

  const put = (root, name, text) => { mkdirSync(dirname(join(root, name)), { recursive: true }); writeFileSync(join(root, name), text); };
  const look = (cwd) => new Promise((done) => {
    const env = { PATH: process.env.PATH, HOME: dir, RUNNER_TEMP: dir, APP, SEND_TO: `${at}/look`, WAIT_MS: "1", ACTIONS_ID_TOKEN_REQUEST_URL: `${at}/token?x=1`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: "r" };
    execFile(process.execPath, [join(ROOT, "look/look.mjs")], { cwd, env }, (e, out, err) => done({ code: e?.code ?? 0, out: out + err }));
  });

  it("sends kinds and counts, tries again when the app is away, and prints no kinds", async () => {
    const root = join(dir, "shop");
    put(root, "package.json", '{"name":"shop-with-a-secret-name","private":true}');
    put(root, "app/api/orders/route.js", 'export async function GET(req) {\n  const id = new URL(req.url).searchParams.get("id");\n  return Response.json(await db.query("SELECT * FROM orders WHERE id = " + id));\n}\n');
    answers = [503];
    const { code, out } = await look(root);
    expect([code, got.length, got[0]?.proof], out).toEqual([0, 1, "Bearer proof"]);
    expect(got[0].note).toMatchObject({ app: APP, outcome: "looked", kinds: { sql: [1, 1] } });
    expect(JSON.stringify(got[0].note)).not.toMatch(/orders|route\.js|shop|SELECT/);
    expect(out).not.toMatch(/"sql"|orders/);

    // A key that moves to a file we don't search changes the number, a new picture doesn't.
    const key = `export const stripe = new Stripe("sk_live_${"51Hq8ZkLmNpRtVwXyAbCdEfGh"}");\n`;
    put(root, "lib/pay.js", key);
    put(root, "index.html", "<script>let a = 1</script>\n");
    await look(root);
    put(root, "logo.png", Buffer.from([137, 80, 78, 71, 0, 1]));
    await look(root);
    put(root, "lib/pay.js", "export const stripe = 1;\n");
    put(root, "index.html", `<script>${key}</script>\n`);
    const last = await look(root);
    const [, open, picture, moved] = got.map((g) => g.note);
    expect(open.kinds.key).toEqual([1, 1]);
    expect(picture.unread).toBe(open.unread);
    expect(moved.kinds.key).toBeUndefined();
    expect(moved.unread).not.toBe(open.unread);
    expect(last.out).toMatch(/who started this run/);
  }, 90_000);

  it("a copy of somebody's project stays green, a refused note turns red", async () => {
    const root = join(dir, "readme");
    put(root, "README.md", "# Hi\n");
    answers = [404];
    const copy = await look(root);
    expect([copy.code, copy.out.includes("::notice::")], copy.out).toEqual([0, true]);
    answers = [403];
    expect((await look(root)).code).toBe(1);
  }, 60_000);
});
