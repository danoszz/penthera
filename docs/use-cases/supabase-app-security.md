---
title: "Is my Supabase app secure?"
sidebarTitle: "Is my Supabase app secure?"
description: "One command reads your code, .env files and Supabase migrations for a service-role key that reaches the browser and tables without row-level security. Free, offline, no account."
---

> **Starter.** For "is my Supabase app secure?"

Run one command in your project folder. It reports a service-role key that
reaches the browser, and tables in your migrations without row-level security.
It reads files on your machine and never connects to your Supabase project.

```bash
npx penthera@2.5.0 --repo .
```

You need Node.js 22 or later. There is no account and no API key, and a repo
scan makes no outside connections.

## What it checks

In a Supabase app, two mistakes cause most leaks. The service-role key skips
row-level security, so it must never reach the browser. And the public (anon)
key is in every visitor's browser by design, so each table needs row-level
security with a policy that says who may read and write.

| Check | What it reports |
|---|---|
| Service-role key in browser code | A key in a `"use client"` file, a `pages/` page, a Vue or Svelte component, `public/`, or behind a public env name such as `NEXT_PUBLIC_` or `VITE_` |
| Service-role key in git | A key committed in server code, a migration or a doc |
| Tables without row-level security | A table created in `supabase/migrations/` or `supabase/schemas/` that no migration protects, or that a later migration opens again |
| Policies open to everyone | A policy for `anon`, `authenticated` or everyone whose `USING` or `WITH CHECK` is `true` |
| SQL it could not read | A migration that builds tables in a `DO` block or a function body is named, not passed as clean |

A key is recognized by its shape and its claims: a JWT whose payload says
`"role": "service_role"`, or an `sb_secret_` key. Reports show the claim, never
the key. The same scan also checks the rest of your code: other secrets, env
names that ship to the browser, Server Actions without an auth check, webhooks
without a signature check, and your framework version against published
advisories. [Scanning your app](../commands/scan.md#supabase-the-service-role-key-and-row-level-security)
has every rule and its severity.

## What it does not check

- **Your live database.** It reads migrations, not the project. Row-level
  security you turned on in the dashboard, without a migration, is reported as
  off. A table you made in the dashboard is not seen at all.
- **Whether a policy is right.** It reports a policy that checks `true`. It
  does not judge a condition such as `auth.uid() = owner`, so a policy that
  compares the wrong column passes.
- **Views, storage buckets and `security definer` functions.** Views skip
  row-level security by default. Check these three by hand in the dashboard.
- **Who can see what in your app.** Whether one user can read another user's
  data depends on your policies and your server code. Test it with two
  accounts.

Recall is measured only on our own test cases (`tests/supabase.test.js`). The
public datasets we benchmark on hold no Supabase app. A clean result means none
of these patterns was found in what it read.

## Example output

This is the scan of a small Next.js and Supabase project that the Penthera
repo builds for this page, with
[`tests/fixtures/supabase/build.js`](https://github.com/danoszz/penthera/blob/main/tests/fixtures/supabase/build.js).
Its migration creates one table without row-level security and one policy that
lets everyone read. It holds no keys. The output is the brief Penthera prints when a coding agent
or a pipe reads it; in a terminal you get the same findings as a report.

```
**Penthera: Fix now.** 6 problems (1 to act on, 5 to check first), 0 likely noise, 1 info in the full report. Scanned: repo.

**Do this first** (`supabase/migrations/20261101000000_init.sql:4`): Turn on row-level security for the table and add a policy that says who may read and write each row. Why it matters: With row-level security off, anyone with your public anon key can read and change this table straight from their browser.

### Act on

1. **Table `public.profiles` has no row-level security** [high] in `supabase/migrations/20261101000000_init.sql:4`. Fix: Add a migration with `alter table public.profiles enable row level security;` and policies for who may read and write. `supabase-rls-disabled`

### Check first

- **Policy "notes_readable" lets anyone read every row of `public.notes` (SELECT to anon…** [low, possible match] in `supabase/migrations/20261101000000_init.sql:17`. Why it matters: This policy lets every visitor through, so row-level security protects nothing on this table.
- **Missing Content-Security-Policy** [medium, possible match] in `next.config.mjs`. Why it matters: Without these headers, the browser has fewer guards against injected scripts and against your pages being framed by another site.
- **Missing Strict-Transport-Security** [low, possible match] in `next.config.mjs`.

### Not checked

- Secret scan: 1 file of a file type the scan does not read was not read.
```

The run exits 1, because one finding is high. The third table in that
migration has row-level security and a policy tied to `auth.uid()`, and gets no
finding. The output above leaves out the progress lines, the hint about
setting a finding aside, and the Next section.

## Next

- Fix the findings, then run the command again. `penthera fix --plan` shows a
  diff for the ones that have a fix recipe and changes nothing until you
  approve it. See [Fixing what it finds](../commands/fix.md).
- Check the rest of the app with the
  [security checklist for a vibe-coded app](vibe-coded-app-checklist.md).

Only scan code you own or are authorized to test.
