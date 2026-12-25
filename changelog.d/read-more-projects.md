section: Added

- **Route checks now read SvelteKit and the Next.js Pages Router.** Routes in
  `+server.ts`, `+page.server.ts` and `pages/api` were not seen before, so the
  route checks did not run there. `pages/api` next to an `app` folder is read too.
- **Findings point at the right file in a Next.js project with a route handler
  outside `app/api`.** The path began with `../app/`. If you set such a finding
  aside with a suppression or a baseline, it comes back once under its real path.
