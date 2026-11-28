#!/usr/bin/env node
/**
 * Fixture builder for the Supabase example in docs/use-cases/supabase-app-security.md.
 *
 * Writes a small Next.js + Supabase project into a directory you choose: one
 * migration with a table without row-level security, a policy open to
 * everyone, and a table that is set up right. It holds no keys. The files are
 * written at run time, so this repo's own scan does not report the migration
 * (as with tests/fixtures/deps/build.js).
 *
 *   node tests/fixtures/supabase/build.js /tmp/supabase-demo
 *   node bin/penthera.js --repo /tmp/supabase-demo
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const FILES = {
  "package.json": `${JSON.stringify({
    name: "fixture-supabase-app",
    version: "0.0.0",
    private: true,
    description: "A small Next.js + Supabase project for the docs. It holds no keys.",
    dependencies: { "@supabase/supabase-js": "2.45.0", next: "15.5.9" },
  }, null, 2)}\n`,

  "supabase/migrations/20261101000000_init.sql": `-- Fixture for docs/use-cases/supabase-app-security.md. No real project uses it.

-- No row-level security: anyone with the public key can read and write it.
create table public.profiles (
  id uuid primary key,
  email text not null,
  plan text default 'free'
);

-- Row-level security is on, but the policy lets everyone in.
create table public.notes (
  id bigint generated always as identity primary key,
  owner uuid not null,
  body text
);
alter table public.notes enable row level security;
create policy notes_readable on public.notes
  for select to anon, authenticated
  using (true);

-- Row-level security on, policy tied to the signed-in user: no finding.
create table public.invoices (
  id bigint generated always as identity primary key,
  owner uuid not null,
  amount_cents integer not null
);
alter table public.invoices enable row level security;
create policy invoices_owner_read on public.invoices
  for select to authenticated
  using (auth.uid() = owner);
`,

  "app/api/notes/route.ts": `import { createClient } from "@supabase/supabase-js";

// The public (anon) key is meant to reach the browser. Row-level security decides what it can read.
const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

export async function GET() {
  const { data } = await supabase.from("notes").select("id, body");
  return Response.json(data ?? []);
}
`,
};

/** Write the project into `out` and return its path. */
export function buildSupabaseFixture(out) {
  for (const [rel, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(out, rel)), { recursive: true });
    writeFileSync(join(out, rel), text);
  }
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const out = process.argv[2];
  if (!out) {
    console.error("usage: node tests/fixtures/supabase/build.js <output-dir>");
    process.exit(2);
  }
  console.log(`Fixture written to ${buildSupabaseFixture(out)}`);
  console.log(`  node bin/penthera.js --repo ${out}`);
}
