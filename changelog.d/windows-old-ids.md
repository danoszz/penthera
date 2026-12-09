section: Fixed
docs: none, old suppressions and baselines keep working, so there is nothing new to do

- **On Windows, the id of a secret finding in a subfolder changes, and your old
  suppressions and baselines keep working.** A finding id is made from the
  file path. Secret findings now use forward slashes on Windows
  (`src/config.js`, where it was `src\config.js`), so their ids there now match
  Linux and macOS. An entry made with the older id still reaches its finding:
  `penthera memory suppress`, `penthera.suppress.json` (by `id` or by
  `fingerprint`) and a `--baseline` report written before the upgrade. It
  matches the same rule in the same file, on Windows only, and keeps its
  severity limit and expiry. Files at the root keep their id. Two limits: the
  audit history counts each of these findings once as resolved and once as new,
  and the pre-commit hook is unchanged, since it always used the forward-slash
  id. Route findings get no such bridge: their older form
  (`/api/session\route.ts`) was wrong, so a suppression made for one needs the
  new id.
