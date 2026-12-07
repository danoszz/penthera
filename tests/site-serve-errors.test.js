/**
 * The local preview server (site/serve.mjs) streams files with createReadStream.
 * A read error after the headers are sent (a file that cannot be read, or one
 * that vanishes mid-request) used to be emitted with no listener, which is an
 * uncaught exception that took the whole server down.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { serve } from "../site/serve.mjs";

const dir = mkdtempSync(join(tmpdir(), "penthera-serve-"));
let server;
let base;

beforeAll(async () => {
  writeFileSync(join(dir, "ok.txt"), "hello");
  writeFileSync(join(dir, "locked.txt"), "secret");
  chmodSync(join(dir, "locked.txt"), 0o000);
  server = await serve({ dir, port: 0 });
  base = `http://127.0.0.1:${server.address().port}`;
});

afterAll(() => {
  server?.close();
  rmSync(dir, { recursive: true, force: true });
});

describe("site/serve.mjs read errors", () => {
  it.each([
    ["a full read", {}],
    ["a range read", { range: "bytes=0-2" }],
  ])("does not crash the server on %s of an unreadable file", async (_name, headers) => {
    const uncaught = [];
    const onUncaught = (err) => uncaught.push(err);
    process.on("uncaughtException", onUncaught);
    try {
      await fetch(`${base}/locked.txt`, { headers, signal: AbortSignal.timeout(2000) })
        .then((r) => r.text())
        .catch(() => {});
      await new Promise((r) => setTimeout(r, 100));
      expect(uncaught).toEqual([]);
      // and the server still answers the next request
      const res = await fetch(`${base}/ok.txt`);
      expect(await res.text()).toBe("hello");
    } finally {
      process.off("uncaughtException", onUncaught);
    }
  });
});
