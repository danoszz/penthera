section: Fixed
docs: none, tests only

- **Two timing tests no longer fail on a busy CI runner.** The 16 MiB pipe tests in
  `tests/pipe-shell-superset.test.js` give the test the same 120 s that their child process
  already had (their limits are CPU time and stay as strict), and the server.js doubling check
  in `tests/settings-checks.test.js` measures CPU time instead of wall clock.
