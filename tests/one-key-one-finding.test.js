/** One leaked Supabase key, one finding per file: two rules said the same. */
import { afterEach, beforeEach, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { scanRepo } from "../src/scan-repo.js";

let dir;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "penthera-one-key-")); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const rules = async (env) => {
  writeFileSync(join(dir, ".env.example"), env);
  return (await scanRepo(dir)).findings.filter((f) => /^(?:public-env-secret|supabase-service-role-exposed)$/.test(f.templateId || "")).map((f) => [f.templateId, f.severity]);
};

it("keeps the Supabase finding, and says it once", async () => {
  expect(await rules("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=\n")).toEqual([["supabase-service-role-exposed", "high"]]);
});

it("keeps another secret under a public name next to it", async () => {
  const got = await rules("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=\nNEXT_PUBLIC_OPENAI_API_KEY=\n");
  expect(got.map((x) => x[0]).sort()).toEqual(["public-env-secret", "supabase-service-role-exposed"]);
});
