section: Added

- **Route checks now read SvelteKit and the Next.js Pages Router.** Routes in
  `+server.ts`, `+page.server.ts` and `pages/api` were not seen before, so the
  route checks did not run there. `pages/api` next to an `app` folder is read too.
- **Route checks read a server's entry file in more places.** `server/index.js`,
  `src/server.ts`, `backend/app.ts` and the like, when they use Express, Hono or
  Fastify, and the route folders under `backend` and `server/src`. Routes such a file
  mounts now carry their prefix (`/api/groups`, not `/groups`), so a route finding
  can get a new title once, and show as new next to a baseline.
- **A code finding in a route points at its file.** In a Next.js project with a
  route handler outside `app/api` the path began with `../app/`, and in SARIF such
  a finding was placed at its URL (`api/profile`) instead of its file. GitHub code
  scanning may close those alerts once and open them again at the right file.
- Three patterns that made a large, hostile route file take seconds to read now
  take time in line with its size.
