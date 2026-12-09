section: Fixed
docs: none, tests only

- **The remaining timing tests count CPU time, not wall-clock time.** A busy CI runner no longer fails the linear-time guards (sink regexes, settings checks, maker rules and 12 more files), and each still fails on a quadratic or exponential regression.
