// Preload for a spawned child (`node --import tests/fixtures/cpu-report.mjs ...`):
// on exit it writes the child's own CPU time, in milliseconds, to the file named
// by CPU_REPORT_FILE. The parent reads it, so a test that spawns the CLI can
// assert on the CPU the child spent, not on how long a busy runner took.
import { writeFileSync } from "node:fs";

process.on("exit", () => {
  const { user, system } = process.cpuUsage();
  try { writeFileSync(process.env.CPU_REPORT_FILE, String((user + system) / 1000)); } catch { /* no report file: the parent reports it */ }
});
