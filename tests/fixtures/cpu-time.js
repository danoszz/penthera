function rawCpuMs(fn, runs) {
  let best = Infinity;
  for (let i = 0; i < runs; i++) {
    const start = process.cpuUsage();
    fn();
    const { user, system } = process.cpuUsage(start);
    best = Math.min(best, (user + system) / 1000);
  }
  return best;
}

/**
 * CPU time spent running `fn`, in milliseconds.
 *
 * For "stays linear on hostile input" (ReDoS) guards. Wall-clock time counts
 * every moment the worker is descheduled, so on a loaded laptop a linear
 * function can blow a 200 ms budget; CPU time only counts work this process
 * did, so a real regression (seconds of backtracking) still fails and load
 * does not. vitest's default pool runs each file in its own process.
 *
 * The process's CPU time also includes V8's own threads (garbage collection,
 * the compiler), so one run on a busy CI machine can come out slow. With
 * `runs` above 1 the fastest run counts: background work drops out, while real
 * backtracking is slow on every run. (CI, 2026-10-25: 1500.2 ms against a
 * 1500 ms budget for a function that takes 1 to 3 ms.)
 *
 * The result is in the maintainer's Mac's milliseconds: divided by `cpuScale()`.
 */
export function cpuMs(fn, { runs = 1 } = {}) {
  const scale = cpuScale(); // measured before the clock starts, once per process
  return rawCpuMs(fn, runs) / scale;
}

/**
 * The process's CPU time so far, in milliseconds. A drop-in for
 * `performance.now()` in a "start, work, subtract" timer: the difference counts
 * only the CPU this process spent, not the time it sat descheduled. Prefer
 * `cpuMs(fn, { runs })` when you can wrap the work in a function.
 */
export function cpuNow() {
  const scale = cpuScale(); // measured before the reading, once per process
  const { user, system } = process.cpuUsage();
  return (user + system) / 1000 / scale;
}

/**
 * How much slower this machine's CPU is than the one the absolute limits were
 * set on, as a factor of at least 1. CPU time removes waiting, not slow cores:
 * a GitHub runner did the same linear work in 5.3 s that takes about 1 s on the
 * maintainer's Mac (9 Dec 2026), and a 1000 ms limit failed at 1033 ms (20 Dec).
 * `cpuMs` and `cpuNow` already divide by this factor, so their milliseconds are
 * the maintainer's Mac's and every "under N ms" limit holds on any machine;
 * doubling ratios are unchanged. Never multiply a limit by it again.
 * Measured once per process, on fixed string scanning, the same kind of work
 * the scanners do. Never below 1, so a fast machine is held to the same limits.
 */
export const REFERENCE_MS = 47; // measured on the maintainer's Mac, 9 Dec 2026
let measured;
export function cpuScale() {
  if (measured === undefined) {
    const text = "const { a } = b; curl x | env -S bash\n".repeat(40000);
    const ms = rawCpuMs(() => {
      let n = 0;
      for (let i = 0; i < 30; i++) n += (text.match(/[{}|]/g) || []).length + text.split("\n").length;
      return n;
    }, 5);
    measured = Math.max(1, ms / REFERENCE_MS);
  }
  return measured;
}
