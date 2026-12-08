/**
 * The preview server (site/serve.mjs) serves only files inside its folder. Each read takes a path
 * checked against the folder right before it (PR 360). A file next to the folder (a secret, or the
 * folder's own name plus .html) must never come back. Temp folders and port 0 only.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { serve } from "../site/serve.mjs";

const SECRET = "secret next to the folder";
let parent, root, server, base;
const get = async (path, at = base) => {
  // A raw path: fetch would normalise "..", so the request line is sent as written.
  const res = await fetch(`${at}${path}`);
  return { status: res.status, body: await res.text() };
};

beforeAll(async () => {
  parent = mkdtempSync(join(tmpdir(), "penthera-serve-"));
  root = join(parent, "dist");
  mkdirSync(join(root, "sub"), { recursive: true });
  writeFileSync(join(root, "index.html"), "home");
  writeFileSync(join(root, "terms.html"), "terms");
  writeFileSync(join(root, "sub", "index.html"), "sub home");
  writeFileSync(join(parent, "secret.txt"), SECRET);
  writeFileSync(join(parent, "dist.html"), SECRET);
  server = await serve({ dir: root, port: 0 });
  base = `http://127.0.0.1:${server.address().port}`;
});
afterAll(() => { server?.close(); rmSync(parent, { recursive: true, force: true }); });

describe("site/serve.mjs stays inside its folder", () => {
  it("serves the root, clean URLs and folder indexes as before", async () => {
    expect(await get("/")).toEqual({ status: 200, body: "home" });
    expect(await get("/terms")).toEqual({ status: 200, body: "terms" });
    expect(await get("/sub/")).toEqual({ status: 200, body: "sub home" });
    expect(await get("/sub")).toEqual({ status: 200, body: "sub home" });
    expect((await get("/missing")).status).toBe(404);
  });
  it("refuses an encoded ../ out of the folder", async () => {
    for (const p of ["/..%2fsecret.txt", "/..%2Fsecret.txt", "/%2e%2e%2fsecret.txt", "/sub/..%2f..%2fsecret.txt", "/..%2fdist.html"]) {
      const r = await get(p);
      expect(r.body, p).not.toContain(SECRET);
      expect(r.status, p).toBe(403);
    }
  });
  it("never serves a file next to the folder through %2e%2e", async () => {
    for (const p of ["/%2e%2e/secret.txt", "/%2e%2e/dist.html", "/%2E%2E/secret.txt"]) {
      const r = await get(p);
      expect(r.body, p).not.toContain(SECRET);
      expect(r.status, p).not.toBe(200);
    }
  });
  it("the root itself never falls back to <folder>.html next to it", async () => {
    // `/x%2f..` decodes to `/x/..`, which is the root itself with no trailing slash. The old code
    // then tried `<root>.html`, a file next to the folder.
    for (const p of ["/", "/x%2f..", "/sub%2f.."]) expect((await get(p)).body, p).toBe("home");
  });
  it("a missing root serves nothing, not <folder>.html beside it", async () => {
    const gone = join(parent, "gone");
    writeFileSync(join(parent, "gone.html"), SECRET);
    const s = await serve({ dir: gone, port: 0 });
    try {
      // The old code served gone.html (the secret) for `/x%2f..` here.
      for (const p of ["/", "/x%2f..", "/a%2f..%2f"]) {
        const r = await get(p, `http://127.0.0.1:${s.address().port}`);
        expect(r.body, p).not.toContain(SECRET);
        expect(r.status, p).toBe(404);
      }
    } finally { s.close(); }
  });
});
