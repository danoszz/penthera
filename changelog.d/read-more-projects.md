section: Added

- **Route checks now read SvelteKit and the Next.js Pages Router.** Routes in
  `+server.ts`, `+page.server.ts` and `pages/api` were not seen before, so the
  route checks did not run there. `pages/api` next to an `app` folder is read too.
- **A code finding in a route points at its file.** In a Next.js project with a
  route handler outside `app/api` the path began with `../app/`, and in SARIF such
  a finding was placed at its URL (`api/profile`) instead of its file. GitHub code
  scanning may close those alerts once and open them again at the right file.
- Three patterns that made a large, hostile route file take seconds to read now
  take time in line with its size.
