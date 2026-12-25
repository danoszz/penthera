section: Added

- **Route checks now read SvelteKit and the Next.js Pages Router.** Routes in
  `+server.ts`, `+page.server.ts` and `pages/api` were not seen before, so the
  route checks did not run there. `pages/api` next to an `app` folder is read too.
- **A route finding points at its file.** In a Next.js project with a route
  handler outside `app/api` the path began with `../app/`, and in SARIF a route
  finding was placed at its URL (`api/profile`) instead of its file. GitHub code
  scanning may close those alerts once and open them again at the right file. A
  finding under `../app/` that you set aside in a baseline comes back once.
- A route file of a few hundred kilobytes, written to slow the scan down, is read
  in well under a second instead of several.
