section: Docs

- **Four pages that each answer one question people search for.** "Is my
  Supabase app secure?", "Security checklist for a vibe-coded app", "Check an
  MCP server or skill before you install it" and "Are my npm dependencies
  safe?", under `docs/use-cases/`. Each gives the commands, what Penthera
  checks, what it does not, and output from a run on a fixture in this repo.
  They are in the docs navigation and the docs index.
- **`llms.txt` on penthera.org opens with jobs.** A new Jobs section lists
  those four pages, the pre-commit hook and `penthera diff` in CI, each with
  the question it answers and its pinned command. The pages are also in
  `llms-full.txt` and the sitemap.
- **A builder for a small Supabase fixture**, `tests/fixtures/supabase/build.js`.
  It writes a project with one migration: a table without row-level security
  and a policy open to everyone. It holds no keys, and it is written at run
  time so the repo's own scan stays as it was. The Supabase page's example
  output comes from it.
