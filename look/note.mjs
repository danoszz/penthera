/**
 * From a Penthera report to the short note we receive. Runs in the customer's own GitHub.
 *
 *   looked:   { v, engine, outcome: "looked", read: [parts], partly, missed, aside, unread, database, kinds: { id: [problems, fix-now] } }
 *   couldn't: { v, engine, outcome: "couldnt", why }
 *
 * `missed` is one number from 0 to 255 that stands for everything this look didn't read. It tells us
 * only whether two looks missed the same things, never what. When it changed, a problem that is gone
 * from the list isn't proven to be closed.
 * `aside` counts serious findings in test, vendored and generated files. When it went up, a problem
 * may only have moved there.
 * `unread` counts the files where we didn't look for keys because of their type, `database` the
 * database files we did read. A key that is gone while `unread` went up may sit in a file we skip. A
 * table that is gone while `database` went down is still in the live database.
 * `partly` is true when some of the app's own code is in a language or folder we don't read.
 *
 * Known limit: one in 256 changes in what we missed keeps the same number. More room would tell us
 * more about somebody's files, so we don't take it.
 */
import { createHash } from "node:crypto";
import { kindOf } from "./kinds.mjs";

const cap = (n) => Math.min(9999, n);
const PARTS = ["secrets", "routes", "runtime-pins", "code-sinks", "app-settings", "supabase"];
const NOT_READ = /\b(not (fully )?(read|checked|parsed)|could not be (read|checked|parsed)|did not run|phase failed|loading failed|not read in full|check stopped at)\b/i;
// Files a check skips because they aren't its kind of file. Everything else it skipped counts as missed.
const NOT_ITS_KIND = new Set(["type-not-read", "no-api-surface", "language-not-supported", "not-a-route"]);
// Without one of these there was no code of the app itself to look at, only keys and settings.
const OWN_CODE = ["routes", "code-sinks", "app-settings", "supabase"];
const failed = (report, mode) => report.findings.some((f) => f?.source === `${mode}-scan` && f.category === "config" && / could not be checked$/.test(f.title ?? ""));

function missedBy(report) {
  const c = report.coverage, list = (v) => (Array.isArray(v) ? v : []);
  const steady = (s) => String(s ?? "").replace(/@\d[\w.+-]*/g, "").replace(/\d+/g, "#"); // a version or a line number may change
  const lines = [
    ...list(report.incomplete).map((x) => `${x?.file}|${steady(x?.reason)}`),
    ...report.findings.filter((f) => NOT_READ.test(f.title ?? "") || f.templateId === "agents/config-unparsed").map((f) => `${f.file ?? ""}|${steady(f.title)}`),
    ...list(report.agents?.notRead).map((x) => JSON.stringify(x)), `unparsed ${report.agents?.unparsed ?? 0}`,
    ...[c.excludedDirs, c.rootOutputDirs, c.nestedRepos?.paths, c.unreadOutput?.paths].flatMap((l, i) => list(l).map((x) => `${i} ${x}`)),
    `code ${c.unreadCode?.count ?? 0}`,
    ...c.families.flatMap((f) => Object.entries(f?.skipped ?? {}).filter(([why]) => !NOT_ITS_KIND.has(why)).map(([why, n]) => `${f.id} ${why} ${n}`)),
    ...["deps", "agents"].filter((m) => !report.modes.includes(m)).map((m) => `without ${m}`),
  ];
  return createHash("sha256").update([...new Set(lines)].sort().join("\n")).digest()[0];
}

export function buildNote(report, { engine, bucketOf, exitCode }) {
  const version = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(engine) ? engine : "0.0.0";
  const couldnt = (why) => ({ v: 1, engine: version, outcome: "couldnt", why });
  if (typeof bucketOf !== "function" || ![0, 1, 2].includes(exitCode)) return couldnt("engine");
  if (!report || typeof report !== "object" || !Array.isArray(report.findings) || !Array.isArray(report.modes)) return couldnt("report");
  if (!report.modes.includes("repo") || !Array.isArray(report.coverage?.families) || report.findings.some((f) => !f || typeof f !== "object")) return couldnt("report");
  if (report.errors?.length || failed(report, "repo")) return couldnt("incomplete");
  if (report.coverage.truncated !== false) return couldnt("too-big");

  const examined = new Set(report.coverage.families.filter((f) => f?.ran === true && f.examined > 0).map((f) => f.id));
  const read = PARTS.filter((id) => examined.has(id));
  if (!read.some((id) => OWN_CODE.includes(id)) || ["none", "unread"].includes(report.brief?.verdict_id)) return couldnt("nothing");
  if (report.modes.includes("deps") && !failed(report, "deps")) read.push("packages");
  if (report.modes.includes("agents") && !failed(report, "agents")) read.push("agents");

  const secrets = report.coverage.families.find((f) => f?.id === "secrets"), tables = report.coverage.families.find((f) => f?.id === "supabase");
  const unread = cap(secrets?.skipped?.["type-not-read"] ?? 0), database = cap(tables?.examined ?? 0);
  const partly = Boolean(report.coverage.unreadCode?.count || report.coverage.unreadOutput?.count || report.incomplete?.length);

  let aside = 0;
  const kinds = {};
  for (const f of report.findings) {
    const { bucket } = bucketOf(f);
    if (bucket === "noise" && ["critical", "high"].includes(f.severity)) aside = cap(aside + 1);
    if (bucket !== "act" && bucket !== "check") continue;
    const n = (kinds[kindOf(f)] ??= [0, 0]);
    n[0] = cap(n[0] + 1);
    if (bucket === "act") n[1] = cap(n[1] + 1);
  }
  return { v: 1, engine: version, outcome: "looked", read, partly, missed: missedBy(report), aside, unread, database, kinds };
}
