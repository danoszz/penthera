---
title: "Security checklist for a vibe-coded app"
sidebarTitle: "Checklist for a vibe-coded app"
description: "Seven checks for an app an AI tool wrote, on Next.js, Supabase and Vercel: keys, database access, server code, packages, AI tooling, the live site, and what to test by hand. Each has its command and its limit."
---

> **Starter.** For "an AI tool wrote most of my app. What should I check before
> people use it?"

Run the three commands below in your project folder, then test login, access
and payments by hand. Penthera finds known kinds of mistakes with written
rules. It does not prove the app is secure.

```bash
npx penthera@2.5.0 --repo .
```

```bash
npx penthera@2.5.0 deps
```

```bash
npx penthera@2.5.0 agents .
```

You need Node.js 22 or later. There is no account, and these three commands
make no outside connections. The examples assume Next.js, Supabase and Vercel;
the same commands work for other JavaScript and TypeScript projects, and
`deps` also reads Python lockfiles.

## The checklist

| # | Check | Command | What it does not check |
|---|---|---|---|
| 1 | **No secret keys in the code or the browser.** API keys, AI provider keys and database URLs in files, and server secrets behind a `NEXT_PUBLIC_` name | `npx penthera@2.5.0 --repo .` | A key split across strings or built at run time. A key that is only in your Vercel settings is not in the repo, so it is not read |
| 2 | **The database is closed by default.** Every Supabase table has row-level security and a policy that names who may read it | The same scan. See [Is my Supabase app secure?](supabase-app-security.md) | Your live database, and whether a policy's condition is right |
| 3 | **Server code checks who is calling.** Server Actions that write data, webhooks that verify a signature, amounts and roles that come from the server | The same scan | A check in a helper it does not know by name. These findings are leads to confirm, marked `potential` |
| 4 | **The framework has no published bug.** Your Next.js or React version against known advisories | The same scan | Advisories newer than your Penthera version. Rules ship in releases |
| 5 | **Packages do only what you expect.** Install scripts, network and shell use, lookalike names, known-malicious versions | `npx penthera@2.5.0 deps` | Known vulnerabilities (CVEs). Run `npm audit` too |
| 6 | **Your AI tools are not a way in.** MCP servers, skills, hooks and permissions in the project | `npx penthera@2.5.0 agents .` | What an MCP server does once it runs. Servers are not started |
| 7 | **The live site sends the right signals.** HTTPS, security headers, cookie flags, CORS, files left public | `npx penthera@2.5.0 https://your-app.com` | Anything behind login, unless you pass a session with `--auth-cookie` |

Step 7 contacts your site, so use your own domain. The default scan sends no
attack payloads. For a Vercel preview behind Deployment Protection, see
[Scanning your app](../commands/scan.md#behind-vercel-deployment-protection).

## What to test by hand

No scanner in this list can answer these. Do them before launch:

- **Two accounts.** Sign in as user A, copy a link or an id, and open it as
  user B. User B should see nothing of user A's.
- **Signed out.** Call each API route and Server Action without a session.
- **Payments.** Change the price in the request and see whether your server
  accepts it.
- **Supabase dashboard.** Tables, views and storage buckets made in the
  dashboard are in no migration, so no file scan sees them.
- **Vercel environment variables.** Check that server secrets have no
  `NEXT_PUBLIC_` prefix and that preview deployments do not use production
  keys.

## Example output

This is the start of the brief for `penthera --repo` on a small Next.js app in
the Penthera repo,
[`tests/fixtures/fix/next`](https://github.com/danoszz/penthera/tree/main/tests/fixtures/fix/next).
It has a signing secret in a route file and a session cookie without flags.

```
**Penthera: Fix now.** 8 problems (3 to act on, 5 to check first), 0 likely noise, 1 info in the full report. Scanned: repo.

**Do this first** (`app/api/login/route.ts:3`): Revoke the key where it was issued, then load it from an environment variable. Why it matters: Anyone who can read this repo, or any copy of it, can use this key as you.

### Act on

1. **JWT secret assignment in source** [high] in `app/api/login/route.ts:3`. `secrets`
2. **Cookie "session" missing HttpOnly, missing Secure, missing SameSite** [medium] in `app/api/login/route.ts:11`. Why it matters: A session cookie without these flags can be read by an injected script or sent over plain HTTP, and then someone can take over the session. Fix: Set Secure, HttpOnly and SameSite on the session cookie. `cookie`
```

The brief goes on with a third item to act on (CORS open to any origin), five
to check first (a login route without a rate limit, four missing headers), a
Not checked section and the next command. The run exits 1, because one finding
is high. Exit 0 means no critical or high rule fired. It does not mean login,
access rules or payments are right.

## Keep it checked

- `npx penthera@2.5.0 hook install` adds a pre-commit hook for staged secrets,
  agent config and lockfile changes. See [the pre-commit hook](../commands/hook.md).
- `penthera diff` in CI reports only what a branch added, against main. See
  [Only what this branch added](../commands/diff.md) and
  [Penthera in CI](../commands/action.md).
- [Before you publish](../before-you-publish.md) lists what Lovable, Base44,
  Replit and Netlify already check for you.

Only scan systems you own or are authorized to test.
