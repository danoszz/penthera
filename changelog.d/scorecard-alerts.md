section: Security
docs: none, dependency pins and a test fixture name; nothing changes for users

- **The linter's `minimatch` moves to a patched version** (GHSA-3924-r96c-gp9w,
  low). It is a development dependency and never ships in the package.
- **A test fixture is a text file now.** It holds one `curl | sh` line that no
  test ever runs, and OpenSSF Scorecard read it as a script of ours.
- **The CodeQL steps, and the Action's SARIF upload, move to 4.39.7.** That
  release fixes a leak of registry and external-repository tokens
  (GHSA-r4rr-x8p7-qv2x). Penthera never passes either, so no token of ours or
  yours was exposed through it.
