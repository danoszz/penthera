section: Fixed
docs: none, tests only

- **The env -S timing test reads growth past V8's string step.** It compared 50k with 200k
  repeats, across a one-time step V8 shows between 50k and 100k (32 ms, then 90, 192, 420),
  so a linear scan read as 11x on slow runners. It now compares 100k with 400k.
- **Every CPU-time limit in the tests holds on a slow runner.** The timing helper measures the
  machine's speed once per process and reports milliseconds as they would be on the maintainer's
  Mac, so the fixed limits in 25 test files no longer fail on a CI runner about five times slower
  (1033 ms against a 1000 ms limit, 20 Dec). Ratio checks are unchanged.
