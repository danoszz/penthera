/** Open storage buckets in Supabase migrations (lib/whitebox/supabase-storage.js). */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { scanSupabase } from "../lib/whitebox/supabase.js";
import { bucketKind } from "../lib/whitebox/supabase-storage.js";

let dir;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "penthera-bucket-")); mkdirSync(join(dir, "supabase/migrations"), { recursive: true }); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const scan = (...files) => {
  files.forEach((sql, i) => writeFileSync(join(dir, `supabase/migrations/${i + 1}.sql`), sql));
  return scanSupabase(dir);
};
const open = (...files) => scan(...files).findings.filter((f) => f.templateId === "supabase-bucket-open").map((f) => `${f.severity} ${f.confidence}: ${f.title.replace("Storage bucket ", "")}`);

const bucket = (id, isPublic) => `insert into storage.buckets (id, name, public) values ('${id}', '${id}', ${isPublic});\n`;
const policy = (rest) => `create policy "p" on storage.objects ${rest};\n`;
const LINK = "anyone with a link can open its files";
const READ = "anyone can list and read them";

describe("a bucket other people can open", () => {
  it.each([
    ["public, with a private name", bucket("invoices", true), [`high likely: \`invoices\` is open: ${LINK}`]],
    ["public, with a name that says neither", bucket("stuff", true), [`low potential: \`stuff\` is open: ${LINK}`]],
    ["private, and a policy that asks only for the bucket", bucket("id-checks", false) + policy("for select using (bucket_id = 'id-checks')"), [`high likely: \`id-checks\` is open: ${READ}`]],
    ["the same with brackets, a cast and the table's name", policy("for select to anon using (((storage.objects.bucket_id)::text = 'docs'::text))"), [`high likely: \`docs\` is open: ${READ}`]],
    ["two buckets in one policy", policy("for select using (bucket_id in ('contracts', 'avatars'))"), [`high likely: \`contracts\` is open: ${READ}`]],
    ["a file type besides the bucket", policy("for select using (bucket_id = 'docs' and lower(storage.extension(name)) = 'pdf')"), [`high likely: \`docs\` is open: ${READ}`]],
    ["any signed-in user reads", policy("for select to authenticated using (bucket_id = 'docs')"), ["medium potential: `docs` is open: any signed-in user can list and read them"]],
    ["a sign-in in the condition", policy("for select using (bucket_id = 'docs' and auth.role() = 'authenticated')"), ["medium potential: `docs` is open: any signed-in user can list and read them"]],
    ["anyone deletes, in a public gallery too", policy("for delete using (bucket_id = 'photos')"), ["high likely: `photos` is open: anyone can replace or delete them"]],
    ["anyone adds files", policy("for insert to anon with check (bucket_id = 'photos')"), ["medium potential: `photos` is open: anyone can add files"]],
    ["a dump's quoted names and types", policy(`for select to anon using (("bucket_id" = 'invoices'::"text"))`), [`high likely: \`invoices\` is open: ${READ}`]],
    ["a dump's list", policy("for select using ((bucket_id = ANY (ARRAY['invoices'::text, 'avatars'::text])))"), [`high likely: \`invoices\` is open: ${READ}`]],
    ["one bucket or another", policy("for select using ((bucket_id = 'invoices' or bucket_id = 'avatars') and auth.role() = 'authenticated')"), ["medium potential: `invoices` is open: any signed-in user can list and read them"]],
    ["a private bucket behind many others", policy(`for select using (bucket_id in (${Array.from({ length: 60 }, (_, i) => `'photos${i}'`).join(", ")}, 'invoices'))`), [`high likely: \`invoices\` is open: ${READ}`]],
    ["a long condition that adds nothing", policy(`for select using (bucket_id = 'invoices'${" and true".repeat(80)})`), [`high likely: \`invoices\` is open: ${READ}`]],
    ["the bucket, or something that can't be read", policy("for select using (bucket_id = 'invoices' or is_member(auth.uid()))"), [`high likely: \`invoices\` is open: ${READ}`]],
    ["signed-in users read and delete", policy("for all to authenticated using (bucket_id = 'invoices')"), ["medium likely: `invoices` is open: any signed-in user can list and read them, any signed-in user can replace or delete them, any signed-in user can add files"]],
    ["private words behind the word public", bucket("public-documents", true), [`low potential: \`public-documents\` is open: ${LINK}`]],
    ["no bucket at all", policy("for all using (true)"), ["high likely: Every storage bucket is open: anyone can list and read them, anyone can replace or delete them, anyone can add files"]],
    ["an insert from a select", "insert into storage.buckets (id, name, public) select 'exports', 'exports', true where not exists (select 1 from storage.buckets where id = 'exports');", [`high likely: \`exports\` is open: ${LINK}`]],
  ])("%s", (_, sql, want) => expect(open(sql)).toEqual(want));

  it("reads migrations in order: the last word counts", () => {
    expect(open(bucket("invoices", true), "update storage.buckets set public = false where id = 'invoices';")).toEqual([]);
    expect(open(bucket("invoices", false), "update storage.buckets set public = true where id in ('invoices');")).toHaveLength(1);
    expect(open(bucket("invoices", false), bucket("invoices", true).replace(";", " on conflict (id) do nothing;"))).toEqual([]);
    expect(open(bucket("invoices", false), bucket("invoices", true).replace(";", " on conflict (id) do update set public = excluded.public;"))).toHaveLength(1);
    expect(open(bucket("invoices", true), "delete from storage.buckets where id = 'invoices';", "select 1;", "select 1;")).toEqual([]);
    expect(open(policy("for select using (bucket_id = 'docs')"), 'drop policy "p" on storage.objects;', "select 1;", "select 1;")).toEqual([]);
  });

  it("does not take a condition it can't read as closing a bucket", () => {
    expect(open(bucket("invoices", true) + bucket("exports", true) + "update storage.buckets set public = false where id <> 'invoices';")).toHaveLength(2);
  });

  it("is less sure where a restrictive policy also has to pass", () => {
    expect(open(policy("for select using (bucket_id = 'docs')") + 'create policy "r" on storage.objects as restrictive for select using (is_staff());')).toEqual([`high potential: \`docs\` is open: ${READ}`]);
  });

  it("names the first twenty and counts the rest", () => {
    const got = open(Array.from({ length: 30 }, (_, i) => bucket(`invoices-${i}`, true)).join(""));
    expect(got).toHaveLength(21);
    expect(got.at(-1)).toMatch(/^high potential: 10 more storage buckets are open \(list [0-9a-f]{16}\)$/);
  });
});

describe("a bucket that is fine", () => {
  it.each([
    ["public avatars, readable by all", bucket("avatars", true) + policy("for select using (bucket_id = 'avatars')")],
    ["a private bucket", bucket("invoices", false)],
    ["no public column", "insert into storage.buckets (id, name) values ('invoices', 'invoices');"],
    ["a policy for the owner's folder", policy("for select using (bucket_id = 'docs' and (storage.foldername(name))[1] = auth.uid()::text)")],
    ["a policy for the owner", policy("for all to authenticated using (bucket_id = 'docs' and owner = auth.uid())")],
    ["a function in the condition", policy("for select using (bucket_id = 'docs' and is_member(auth.uid()))")],
    ["an owner in every part", policy("for select using ((bucket_id = 'docs' or bucket_id = 'cvs') and owner = auth.uid())")],
    ["a list that is turned around", policy("for select using (not (bucket_id = 'docs' or bucket_id = 'cvs'))")],
    ["a case", policy("for select using (case when a or bucket_id = 'docs' or b then false end)")],
    ["a policy for the service role", policy("for all to service_role using (bucket_id = 'docs')")],
    ["a signed-in user adds files", policy("for insert to authenticated with check (bucket_id = 'photos')")],
    ["the same words on another table", 'create policy "p" on private.files for select using (bucket_id = \'docs\');'],
  ])("%s", (_, sql) => expect(open(sql)).toEqual([]));
});

it("keeps a policy finding the bucket check does not repeat, where the storage schema is open to the API", () => {
  writeFileSync(join(dir, "supabase/config.toml"), '[api]\nschemas = ["public", "storage"]\n');
  const titles = (sql) => scan(sql).findings.map((f) => `${f.severity} ${f.templateId}`);
  expect(titles(policy("for update using (owner = auth.uid()) with check (true)"))).toHaveLength(1);
  expect(titles(policy("for insert to authenticated with check (true)"))).toHaveLength(1);
  expect(titles(policy("for all using (true)"))).toEqual(["high supabase-bucket-open"]);
});

it("says so when a condition is nested too deep to read", () => {
  let c = "bucket_id = 'invoices'";
  for (let i = 0; i < 70; i++) c = `(${c} and true) or false`;
  const { findings, incomplete } = scan(policy(`for select using (${c})`));
  expect(findings.some((f) => f.templateId === "supabase-bucket-open") || incomplete.length > 0).toBe(true);
});

it("reads a name word by word, and a private word wins", () => {
  expect(["id-photos", "chatImages", "tax_2026", "user-documents"].map(bucketKind)).toEqual(Array(4).fill("private"));
  expect(["avatars", "productImages", "public"].map(bucketKind)).toEqual(Array(3).fill("public"));
  expect(["stuff", "idea-board", ""].map(bucketKind)).toEqual(Array(3).fill("unknown"));
});

it("reads large files in time", () => {
  const rows = Array.from({ length: 20_000 }, (_, i) => `('b${i}', 'b${i}', true)`).join(",\n");
  const t = performance.now();
  const { findings, incomplete } = scan(`insert into storage.buckets (id, name, public) values ${rows};\n`, bucket("invoices", true).repeat(5000) + "update storage.buckets set public = true;\n".repeat(2000), policy(`for select using (${"(".repeat(9000)}bucket_id = 'x'${")".repeat(9000)})`));
  expect(performance.now() - t).toBeLessThan(6000);
  expect(findings.length > 0 || incomplete.length > 0).toBe(true);
});
