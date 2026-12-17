section: Fixed
docs: none, tests only

- **The env -S timing test reads growth past V8's string step.** It compared 50k with 200k
  repeats, across a one-time step V8 shows between 50k and 100k (32 ms, then 90, 192, 420),
  so a linear scan read as 11x on slow runners. It now compares 100k with 400k.
