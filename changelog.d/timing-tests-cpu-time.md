section: Fixed
docs: none, tests only

- **The remaining timing tests count CPU time, not wall-clock time.** A busy CI runner no longer fails the linear-time guards (sink regexes, settings checks, maker rules and 12 more files), and each still fails on a quadratic or exponential regression.
- **Absolute "under N ms" limits scale with the machine's CPU speed.** `cpuScale()` in
  `tests/fixtures/cpu-time.js` times a fixed string-scanning workload and gives a factor of at
  least 1; the 4 MiB sink tests and the env -S test multiply their absolute limits by it (a CI
  runner did 1 s of local work in 5.3 s of CPU). Doubling ratios stay as they are, and the
  env -S ratio now takes the fastest of 5 runs.
