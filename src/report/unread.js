/**
 * Whether a run read the site it was pointed at. A firewall that answered, an address nothing
 * answered at and a server error all leave nothing to judge, so no surface may grade that or call
 * it clean. Every surface says these same words.
 */
import { uncheckedDeps } from "../../lib/deps/report.js";
import { LOCK_FILENAME } from "../../lib/agents/lock.js";
import { MAX_FILES as MAX_COUNTED } from "../../lib/coverage.js";
import { cleanText } from "../mcp/results.js";

export const SITE_NOT_READ = "We couldn't see your site.";
const NO_CLAIM = "so this says nothing about it, good or bad.";

/** What stopped the run reading the site, or null. A report from before `reachable` existed claims nothing. */
export function siteUnread(result) {
  const modes = result?.modes || [result?.mode];
  if (!modes.includes("url")) return null;
  if (result.challenge) return { text: `${result.challenge.provider} answered instead of the site, ${NO_CLAIM}` };
  if (result.reachable !== false) return null;
  return { text: result.httpStatus ? `It answered HTTP ${result.httpStatus}, ${NO_CLAIM}` : `Nothing answered at that address, ${NO_CLAIM}` };
}

/** A run with nothing to read: no agent config, no package code, or an empty folder. It has no grade, and no finding there is no result. */
export function readNothing(result) {
  const modes = (result?.modes || [result?.mode]).flatMap((m) => String(m).split("+"));
  if (modes.length === 1 && modes[0] === "repo") {
    const families = result.coverage?.families || [];
    return families.length > 0 && families.every((f) => !f.examined);
  }
  // Code, packages and agent config in one run: empty only when each part was.
  if (modes.includes("repo") && modes.every((m) => ["repo", "deps", "agents"].includes(m))) {
    const families = result.coverage?.families || [];
    if (!families.length || families.some((f) => f.examined)) return false;
  } else if (!modes.every((m) => m === "deps" || m === "agents")) return false;
  const audits = [result.agents && result.agents.grade === null && !result.agents.unparsed, result.deps && uncheckedDeps(result.deps)?.none === true].filter((x) => x !== undefined);
  return audits.length > 0 && audits.every(Boolean);
}

/**
 * Why a run can't be graded or called clean, as a short title and a sentence, or null when it read
 * what it was pointed at. Every grade and success sentence asks this first, and
 * tests/never-reads-clean.test.js holds them to it.
 */
export function notRead(result) {
  const site = siteUnread(result);
  if (site) return { title: SITE_NOT_READ, text: site.text };
  const broken = result?.agents?.grade === null ? result.agents.unparsed : 0;
  if (broken) return { partly: true, title: `${broken} config ${broken === 1 ? "file" : "files"} couldn't be read.`, text: "Penthera couldn't parse it, so this says nothing about what's in it." };
  if (readNothing(result)) return { title: "Nothing to assess.", text: "The check read nothing here, so this is not a clean result." };
  const deps = result?.deps ? uncheckedDeps(result.deps) : null;
  if (deps) return { partly: true, title: `${deps.total - deps.missing} of ${deps.total} packages read.`, text: "The rest weren't installed, so this says nothing about them." };
  if (result?.httpStatus === 403 && !result.challenge) return { title: "It answered HTTP 403.", text: "That may be a firewall's page, so this may say nothing about the site." };
  return null;
}

/** notRead as one line, for a report or a run's ending. */
export function nothingClaim(result) {
  const n = notRead(result);
  return n ? `${n.title} ${n.text}` : null;
}

const list = (parts) => (parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`);

/** A name from the repo in its own code span, short enough that the sentence around it always fits the line. */
const nameSpan = (name) => `\`${cleanText(String(name).replaceAll("`", ""), 60)}\``;

/**
 * What a passing run left unchecked although the project has it, as short
 * phrases for the verdict line: code in a language no rule reads, packages, AI
 * setup. "Nothing to fix now" may never cover these by silence.
 * @param {object[]} results
 * @param {{ paths?: boolean }} [opts] paths: name the files (off for a public card)
 */
export function gapsOf(results, { paths = true } = {}) {
  const all = [results].flat().filter(Boolean);
  const modes = new Set(all.flatMap((r) => r.modes || [r.mode]).flatMap((m) => String(m).split("+")));
  const out = [];
  for (const r of all) {
    const u = r.coverage?.unreadCode;
    if (Number.isInteger(u?.count) && u.count > 0) {
      // Text from the repo, or from a report file: held to what a language name is, and a path to its own code span.
      const languages = (u.languages || []).map((l) => String(l.language).replace(/[^\w#+ ]/g, "").slice(0, 20));
      const names = languages.length > 2 ? "" : `${languages.join(" and ")} `;
      const where = paths && u.paths?.length ? ` (${nameSpan(u.paths[0])}${u.count > 1 ? `, and ${u.count - 1} more` : ""})` : "";
      // The XML rule reads Java, so beside its finding the verdict says what is left.
      const partly = languages.length === 1 && languages[0] === "Java" && (r.findings || []).some((f) => f.templateId === "xml-external-entities" && /\.java$/i.test(String(f.file || f.url || "")));
      out.push(`${partly ? "the rest of the code" : "the code"} in ${u.count} ${names}${u.count === 1 ? "file" : "files"}${where}`);
    }
    const output = r.coverage?.unreadOutput;
    if (Number.isInteger(output?.count) && output.count > 0) {
      const more = output.count > 1 ? ` and ${output.count - 1} more output ${output.count === 2 ? "folder" : "folders"}` : "";
      out.push(paths && output.paths?.length ? `the code in ${nameSpan(output.paths[0])}${more}` : `the code in ${output.count} output ${output.count === 1 ? "folder" : "folders"}`);
    }
    const repos = r.coverage?.nestedRepos;
    if (Number.isInteger(repos?.count) && repos.count > 0) {
      const first = paths && repos.paths?.length ? nameSpan(repos.paths[0]) : null;
      if (repos.count === 1) out.push(first ? `the separate git project in ${first}` : "1 separate git project inside it");
      else out.push(`${repos.count} separate git projects inside it${first ? ` (${first} and ${repos.count - 1} more)` : ""}`);
    }
    if (r.coverage?.truncated) out.push(`the files past the first ${MAX_COUNTED.toLocaleString("en-US")}`);
    for (const n of r.coverage?.notRun || []) {
      const what = n.id === "deps" ? "packages" : "AI tool setup";
      if (n.nestedOnly) {
        // A project inside the project, with its own lockfile or .claude folder: only the root was checked.
        const count = Number.isInteger(n.nestedCount) ? n.nestedCount : n.nested?.length || 0;
        const more = count > 1 ? ` and ${count - 1} more ${count === 2 ? "folder" : "folders"}` : "";
        if (count > 0) out.push(`the ${what} in ${paths && n.nested?.length ? `${nameSpan(n.nested[0])}${more}` : `${count} nested ${count === 1 ? "folder" : "folders"}`}`);
      } else if (n.present && !modes.has(n.id)) out.push(`your ${what}`);
    }
    // Settings with broken JSON pass (the tool may not load them either), but nothing in them was
    // read. The same goes for a tool Penthera has no rules for; alone, `penthera agents` lists those.
    const broken = [...new Set((r.findings || []).filter((f) => f.templateId === "agents/config-unparsed" && f.url !== LOCK_FILENAME).map((f) => String(f.url || "")).concat(modes.size > 1 ? (r.agents?.notRead || []).map(String) : []))];
    if (broken.length) {
      const where = paths ? ` in ${nameSpan(broken[0])}${broken.length > 1 ? ` and ${broken.length - 1} more` : ""}` : "";
      out.push(`the AI tool settings${where}`);
    }
    // Beside other checks. On its own, `penthera deps` already says "Nothing to assess" here.
    const missing = modes.size > 1 && r.deps ? uncheckedDeps(r.deps) : null;
    if (missing) out.push(missing.none ? "the code of your packages (not installed)" : `the code of ${missing.missing} of ${missing.total} packages (not installed)`);
  }
  return [...new Set(out)];
}

/** The gaps as the end of a verdict sentence, or "" when there are none. */
export function gapsText(gaps) {
  if (!gaps?.length) return "";
  const one = gaps.length === 1 && !/^(?:your packages$|the packages in |the AI tool settings|the files past |\d+ separate git projects)/.test(gaps[0]);
  return `, but ${list(gaps)} ${one ? "was" : "were"} not checked`;
}
