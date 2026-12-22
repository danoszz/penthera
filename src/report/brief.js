/**
 * The agent brief (docs/research/spec-agent-brief.md): one short, fixed-shape
 * summary an AI assistant can pass on as it is. Rules fill every section:
 *
 *   Verdict       Fix now | Review | Nothing to fix now | Nothing to fix | Nothing to assess | Site not read | N suppressed, with the counts behind it; `verdict_id` names it without string matching;
 *                 then the one thing to do first (`first`), when there is anything to act on or check
 *   Act on        findings that need a change, grouped by place and fix
 *   Check first   heuristic, low or dependency-capability findings
 *   Likely noise  findings demoted by a deterministic reason, one line per group
 *   Not checked   what the scan did not read (always shown)
 *   Next          exact commands, at most three
 *
 * No model is involved: a finding's bucket comes from fields the engines set
 * (severity, confidence, localOnly, path, source). Every finding lands in
 * exactly one bucket or group count. The "why it matters" line and the first
 * step come from a fixed table in plain words (src/report/plain.js), keyed on
 * the rule; they explain a finding and never move it.
 */
import { cleanText } from "../mcp/results.js";
import { scrubDeep } from "../../lib/scrub.js";
import { mdInline } from "./md-escape.js";
import { footerLines } from "./footer.js";
import { exitCodeOf, exitReason, isSevere } from "./exit.js";
import { hintCommand } from "../utils/invocation.js";
import { notRead, readNothing, siteUnread, SITE_NOT_READ, gapsOf, gapsText } from "./unread.js";
import { unreachableText } from "./reach.js";
import { bucketOf, pathOf, plural, problemsText, isHostile } from "./counts.js";
import { exploitabilityFor, matchLabel } from "../../lib/provenance.js";
import { plainWords } from "./plain.js";

export { bucketOf };

export const BRIEF_SCHEMA = "penthera.brief/1";
// Exit 0 is not "safe to publish". Penthera tests these from outside; a pass shows
// only that no rule matched, with or without a session cookie.
export const NOT_PROVEN_NOTE = "This run does not prove login, access rules or payments are right.";

// check: only things to check first (a header read from code, which the host
// may still add) and nothing to act on: not a problem yet, and not clean either.
export const VERDICTS = { fix: "Fix now", review: "Review", check: "Nothing to fix now", clean: "Nothing to fix", none: "Nothing to assess", unread: "Site not read" };

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
// A confidence the table does not know reads as "likely", the default every item shows.
const CONF_ORDER = { confirmed: 0, likely: 1, potential: 2, "needs-human-review": 3 };
const MAX_EXAMPLES = 3;
const MAX_NEXT = 3;

/**
 * What the agent brief (formatBrief) shows at most. The counts on the verdict
 * line always cover every finding; what the budget leaves out, the brief's
 * last line names and says where to read it. `chars` is a hard cap on the
 * brief's text, the product footer of a report file aside.
 */
export const BRIEF_BUDGET = Object.freeze({ act: 5, check: 3, notChecked: 3, next: 3, chars: 2000 });

const sevRank = (f) => SEV_ORDER[f.severity] ?? 9;
const confRank = (f) => CONF_ORDER[f.confidence] ?? 1;

/**
 * Worst first, for single findings: severity, then confidence. The MCP
 * findings list sorts with it too, so a cut list and a cut brief keep the same kind.
 */
export function worseFinding(a, b) {
  return sevRank(a) - sevRank(b) || confRank(a) - confRank(b);
}

// ── Ranking (Mythos F, 12 Nov 2026) ──────────────────────────────────────────
// Lexicographic, no weights to tune: hostile code first; then critical, then high,
// then the rest, so no number of highs or mediums in route files can push a critical
// below the visible top (blind review of batch 3); then reach (an entry
// point, other server code, config and CI, prose); then input (taken from the
// request, unknown, constant); then severity, confidence, the smaller group
// first, and path and line. "Larger group first" put twenty sample keys in docs/
// above one request-tainted command injection (the E9 brief).
const ENTRY_FILE = /(?:^|\/)(?:src\/)?(?:app|pages)\/(?:.*\/)?(?:route|page|layout)\.[cm]?[jt]sx?$|(?:^|\/)(?:pages\/)?api\/|(?:^|\/)(?:src\/)?(?:middleware|proxy)\.[cm]?[jt]s$|webhook|(?:^|\/)(?:routes|controllers|handlers|functions|server\/api|actions)\/|(?:^|\/)actions?\.[cm]?[jt]sx?$/i;
const ENTRY_RULES = /^(?:server-action-no-auth|webhook-signature-missing|next-middleware-no-auth|jwt-decode-unverified|client-trusted-value|cron-route-no-secret)$/;
const CONFIG_FILE = /(?:^|\/)\.github\/|(?:^|\/)(?:Dockerfile|docker-compose[^/]*|vercel\.json|netlify\.toml|\.gitlab-ci\.yml)$|\.(?:ya?ml|toml|ini|conf|cfg)$|(?:^|\/)\.(?:claude|cursor|vscode|mcp)[^/]*\/|\.mcp\.json$/i;
const PROSE_FILE = /\.(?:md|mdx|markdown|rst|adoc|txt)$/i;
const REQUEST_RULES = /^(?:client-trusted-value|credential-in-url)$/;
const REACH_NAMES = ["entry", "code", "config", "prose"];
const INPUT_NAMES = ["request", "unknown", "constant"];

// Exposed wherever they sit: a committed key, an open database rule, an exposed file,
// a vulnerable dependency, the live site's TLS, headers and cookies. Reach ranks only
// code findings and config (a CI workflow), by where the file sits.
// A live site's headers, TLS and cookies rank like other server code, so a web scan's
// mediums do not sit above the repo's code findings.
const EXPOSED_ANYWHERE = /^(?:secrets?|auth-bypass|exposure|dependency-vuln|dependency-risk|cve|js-vulnerability)$/;

/** 0 entry point, 1 other server code, 2 config and CI, 3 prose. A finding with no file (a live URL) is an entry point. */
function reachOf(f) {
  if (ENTRY_RULES.test(ruleOf(f))) return 0;
  if (EXPOSED_ANYWHERE.test(String(f.category || ""))) return PROSE_FILE.test(pathOf(f) || "") ? 3 : 0;
  const p = pathOf(f);
  if (!p) return f.url ? 0 : 1;
  if (PROSE_FILE.test(p)) return 3;
  if (ENTRY_FILE.test(p)) return 0;
  if (CONFIG_FILE.test(p)) return 2;
  return 1;
}
/** 0 the value comes from the request, 1 unknown, 2 a constant. */
function inputOf(f) {
  if (f.tainted === true || REQUEST_RULES.test(ruleOf(f))) return 0;
  if (f.tainted === false && f.constant === true) return 2;
  return 1;
}
const firstLine = (g) => g.reduce((m, f) => { const w = whereOf(f) || ""; return m === null || w < m ? w : m; }, null) || "";

/** A group's sort key. */
function groupKey(g) {
  // reduce, not Math.min(...g): a group can hold more findings than a call takes arguments.
  const hostile = g.some(isHostile) ? 0 : 1;
  const reach = g.reduce((m, f) => Math.min(m, reachOf(f)), 9);
  const input = g.reduce((m, f) => Math.min(m, inputOf(f)), 9);
  const sev = g.reduce((m, f) => Math.min(m, sevRank(f)), 9);
  const conf = g.reduce((m, f) => (sevRank(f) === sev ? Math.min(m, confRank(f)) : m), 9);
  return { hostile, tier: sev <= 1 ? sev : 2, reach, input, sev, conf, size: g.length, where: firstLine(g), title: String(g[0].title || "") };
}

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const orderKeys = (x, y) => x.hostile - y.hostile || x.tier - y.tier || x.reach - y.reach || x.input - y.input || x.sev - y.sev || x.conf - y.conf || x.size - y.size || cmp(x.where, y.where) || cmp(x.title, y.title);

/**
 * Worst first, for groups, by the ranking above. Every cut (the brief's budget,
 * the terminal's first screen) keeps the top of this order, never the first
 * groups by file order.
 */
function worstFirst(groups) {
  return groups.map((g) => [groupKey(g), g]).sort((a, b) => orderKeys(a[0], b[0])).map(([, g]) => g);
}

/** Why an item sits where it does, for the JSON: the ranking's fields, in its order. */
function rankReasons(group) {
  const k = groupKey(group);
  return { hostile: k.hostile === 0, reach: REACH_NAMES[k.reach] || "code", input: INPUT_NAMES[k.input] || "unknown", severity: group[0].severity, confidence: group[0].confidence || "likely", group_size: k.size };
}

/** The top three hold at most one line per rule; the rest keep their order. */
// The rule for the spread: the sink pattern or template first, since many engines
// share one category ("code-pattern", "secrets").
const spreadKey = (f) => String(f.pattern || f.templateId || f.rule || f.title || f.category || "");
function spreadTop(pairs, n = 3) {
  // Within one severity tier only: a second critical of the same rule never drops below a medium.
  const tierOf = (p) => groupKey(p[1]).tier;
  const out = [], deferred = [], seen = new Set();
  for (let k = 0; k < pairs.length; k++) {
    const p = pairs[k];
    // Deferred items come back before anything of a worse tier.
    while (deferred.length && tierOf(deferred[0]) < tierOf(p)) out.push(deferred.shift());
    const r = spreadKey(p[1][0]);
    if (out.length < n && seen.has(r)) { deferred.push(p); continue; }
    seen.add(r);
    out.push(p);
  }
  return [...out, ...deferred];
}

// An info finding that says something was not found or not run belongs under Not checked.
const GAP = /^no\b|not (?:found|run|read|checked|supported)|did not|skipped|unreachable/i;

const NOISE_REASONS = {
  "local-only": "in files git ignores, never committed",
  generated: "in generated build output",
  fixture: "in test fixtures",
  "test-file": "in test files",
  vendored: "in vendored or minified third-party files",
  example: "in examples, demos or samples",
};

const SKIP_LABELS = {
  "skipped-folder": "in folders the scan skips (virtualenvs, caches, folders git ignores)",
  "type-not-read": "of a file type the scan does not read",
  "too-large": "over the size limit",
  "sink-file-cap": "past the eval and exec check's 5,000-file limit",
  "no-api-surface": "not analysed because no API routes were found",
  "language-not-supported": "in a language route analysis does not support",
  "settings-file-cap": "past the settings check's 5,000-file limit",
  refused: "refused (a link out of the project, a device or a FIFO)",
  unreadable: "that could not be read",
};

const text = (s, max = 300) => cleanText(String(s ?? ""), max);

function whereOf(f) {
  const p = pathOf(f);
  if (p) return Number.isInteger(f.line) && f.line > 0 ? `${p}:${f.line}` : p;
  return f.url ? String(f.url) : null;
}

/** A title with its own path taken out, so one rule across many files reads as one line. */
function genericTitle(f) {
  const p = pathOf(f);
  let t = String(f.title || "Finding");
  if (p && t.includes(p)) {
    t = t.replace(p, "").trimEnd();
    const tail = /\s(?:in|at|from)$/i.exec(t); // a dangling "in", "at" or "from", found without a regex that rescans the run
    if (tail) t = t.slice(0, tail.index);
    t = t.trim();
  }
  return t;
}

function firstSentence(s, max = 220) {
  const t = String(s ?? "").replace(/\s+/g, " ").trim();
  const m = /^(.+?[.!?])(?:\s|$)/.exec(t);
  return text(m ? m[1] : t, max);
}

/** Group findings: same place and same fix, or same rule and same generic title. */
function groupFindings(list, keyOf) {
  const groups = new Map();
  for (const f of list) {
    const k = keyOf(f);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(f);
  }
  return worstFirst([...groups.values()]);
}

const ruleOf = (f) => String(f.rule || f.templateId || f.category || "unknown");

/** "critical 1, high 2" for a group of mixed severity, so its count does not read as all critical. */
function severityMix(group) {
  const counts = {};
  for (const g of group) counts[g.severity] = (counts[g.severity] || 0) + 1;
  const names = Object.keys(counts).sort((a, b) => (SEV_ORDER[a] ?? 9) - (SEV_ORDER[b] ?? 9));
  return names.length > 1 ? names.map((n) => `${n} ${counts[n]}`).join(", ") : null;
}

export const SUPPRESS_COMMAND = 'penthera memory suppress <fid> --reason "<why>"';
const SUPPRESS_WHY = "It sets the finding aside on this machine; add the fid and reason to penthera.suppress.json to share that with your team. Both apply to scans with --memory, and the report lists what they hide. The fid is next to each finding in the JSON and Markdown reports";

function item(group) {
  const f = group[0];
  const plain = plainWords(f);
  const paths = [...new Set(group.map(whereOf).filter(Boolean))];
  const titles = [...new Set(group.map((g) => text(g.title, 200)))];
  const sameWhere = paths.length === 1;
  return {
    title: text(sameWhere && titles.length > 1 ? `${paths[0]}: ${titles.length} findings` : group.length > 1 ? genericTitle(f) : f.title, 300),
    severity: f.severity,
    mix: severityMix(group),
    confidence: f.confidence || "likely",
    exploitability: f.exploitability || exploitabilityFor(f),
    count: group.length,
    where: paths.slice(0, MAX_EXAMPLES).map((p) => text(p, 300)),
    more: Math.max(0, paths.length - MAX_EXAMPLES),
    why: sameWhere && titles.length > 1 ? titles.join("; ") : firstSentence(f.description),
    fix: fixOf(group),
    // Added in 2.5.0: what could happen, in words a non-security reader follows, and the first step.
    why_it_matters: plain ? plain.why : null,
    first_step: plain ? plain.act : null,
    rules: [...new Set(group.map(ruleOf))].map((r) => text(r, 120)),
    // Added in 2.5.0: why the item sits where it does (reach, input, severity, confidence, group size).
    rank_reasons: rankReasons(group),
  };
}

/**
 * The one thing to do first: the top of Act on and Check first merged, at high
 * or above (a high in Check first beats a medium in Act on); else the top Act on
 * item, else the top Check first item. Null when there is neither.
 */
function firstOf(act, check, actGroups = [], checkGroups = []) {
  const pairs = [...act.map((i, k) => [i, actGroups[k], "act_on"]), ...check.map((i, k) => [i, checkGroups[k], "check_first"])];
  const severe = pairs.filter(([i, g]) => g && (i.severity === "critical" || i.severity === "high"));
  severe.sort((a, b) => orderKeys(groupKey(a[1]), groupKey(b[1])));
  const pick = severe[0] || (act[0] ? [act[0], null, "act_on"] : check[0] ? [check[0], null, "check_first"] : null);
  if (!pick) return null;
  const [i, , from] = pick;
  const where = i.where[0] || null;
  const action = i.first_step || i.fix || (from === "act_on" ? `Fix ${i.title}${where ? ` in ${where}` : ""}.` : `Check ${i.title}${where ? ` in ${where}` : ""}.`);
  return { title: i.title, where, action: text(action, 300), why_it_matters: i.why_it_matters, from };
}

/** Merge rule groups that all sit in one file and share a category. */
function regroupByFile(groups) {
  const merged = new Map();
  for (const g of groups) {
    const paths = new Set(g.map(pathOf));
    const k = paths.size === 1 && pathOf(g[0]) ? `file|${pathOf(g[0])}|${g[0].category}` : `rule|${ruleOf(g[0])}|${genericTitle(g[0])}`;
    merged.set(k, [...(merged.get(k) || []), ...g]);
  }
  return worstFirst([...merged.values()]);
}

function fixOf(group) {
  const r = group.find((g) => g.remediation)?.remediation;
  return r ? firstSentence(r, 300) : null;
}

function noiseGroup(group, reason) {
  const f = group[0];
  const paths = [...new Set(group.map(whereOf).filter(Boolean))];
  const titles = [...new Set(group.map(genericTitle))];
  const label = titles.length === 1 ? titles[0] : `${f.category || "other"} findings (${titles.slice(0, MAX_EXAMPLES).join(", ")}${titles.length > MAX_EXAMPLES ? ", …" : ""})`;
  return {
    reason,
    label: text(label, 200),
    text: NOISE_REASONS[reason],
    count: group.length,
    severe: group.filter(isSevere).length,
    where: paths.slice(0, MAX_EXAMPLES).map((p) => text(p, 300)),
    more: Math.max(0, paths.length - MAX_EXAMPLES),
    rules: [...new Set(group.map(ruleOf))].map((r) => text(r, 120)),
  };
}

const rootOutputRead = (dirs) => `The secret scan ran only its fixed-shape rules (key prefixes, private keys) in ${dirs.map((d) => `${d}/`).join(", ")} at the repo root (env files and shell scripts there got every rule), and none in such a folder git ignores. Below the root, folders with these names get every rule.`;

const filesText = (n) => `${n} file${n === 1 ? "" : "s"}`;

function coverageLines(coverage) {
  if (!coverage) return [];
  const out = [];
  for (const fam of coverage.families || []) {
    if (!fam.ran) {
      const why = Object.entries(fam.skipped || {}).map(([k, n]) => `${filesText(n)} ${SKIP_LABELS[k] || k.replace(/-/g, " ")}`).join("; ");
      out.push(`${fam.label} did not run${why ? `: ${why}` : ""}.`);
      continue;
    }
    for (const [k, count] of Object.entries(fam.skipped || {})) {
      // A file that is not a route but was read by the settings check was read.
      const n = k === "not-a-route" ? count - (fam.notRouteReadBySettings || 0) : count;
      if (n > 0) out.push(`${fam.label}: ${filesText(n)} ${SKIP_LABELS[k] || k.replace(/-/g, " ")} ${n === 1 ? "was" : "were"} not read.`);
    }
  }
  if (coverage.rootOutputDirs?.length) out.push(rootOutputRead(coverage.rootOutputDirs));
  if (coverage.truncated) out.push(`The file count stopped at ${coverage.files}; files past that were not counted.`);
  return out;
}

/** A command a finding's own text tells the user to run (`penthera agents --pin`). */
function commandIn(f) {
  const m = /`(penthera [^`]{1,120})`/.exec(`${f.description || ""} ${f.remediation || ""}`);
  return m ? m[1] : null;
}

/**
 * Build the brief from one or more Penthera results (a repo, deps and agents
 * scan merge into one brief).
 * @param {object|object[]} results
 * @param {{ reports?: string[], notRunCommand?: (n: object) => string }} [opts]
 *   reports: paths of the full reports, for Next; fixes: what `penthera fix`
 *   could do ({ count, command }); limits: what this kind of scan
 *   never checks, for Not checked; moreNext: extra Next items; notRunCommand: how to name a
 *   scan that did not run (the MCP server names its tool instead of the CLI)
 */
export function buildBrief(results, { reports = [], fixes = null, limits = [], moreNext = [], notRunCommand = (n) => String(n.command).replace("<path>", ".") } = {}) {
  const list = (Array.isArray(results) ? results : [results]).filter(Boolean);
  const findings = list.flatMap((r) => r.findings || []);
  const modes = [...new Set(list.flatMap((r) => r.modes || (r.mode ? [r.mode] : [])))];
  const targets = [...new Set(list.map((r) => r.target).filter(Boolean))];

  const by = { act: [], check: [], noise: [], info: [] };
  const noiseReason = new Map();
  for (const r of list) for (const f of r.findings || []) {
    const b = bucketOf(f, { skillTarget: !!r.agents?.skillTarget });
    by[b.bucket].push(f);
    if (b.reason) noiseReason.set(f, b.reason);
  }

  // One line per file and kind of problem (two advisories for one pin, three
  // sinks in one route file); without a file, one line per rule.
  const actGroups = regroupByFile(groupFindings(by.act, (f) => `${ruleOf(f)}|${genericTitle(f)}`));
  const checkGroups = groupFindings(by.check, (f) => `${f.category}|${ruleOf(f)}|${genericTitle(f)}`);
  // Items and their groups stay paired through the top-three spread, for `first`.
  const actPairs = spreadTop(actGroups.map((g) => [item(g), g]));
  const act = actPairs.map(([i]) => i);
  const actOrderedGroups = actPairs.map(([, g]) => g);
  const check = checkGroups.map(item);
  const noise = groupFindings(by.noise, (f) => `${noiseReason.get(f)}|${f.category}`)
    .map((g) => noiseGroup(g, noiseReason.get(g[0])));

  const notChecked = [...limits];
  for (const r of list) for (const t of r.giants?.tools || []) if (t.status !== "ran") notChecked.push(`${t.id}: ${t.status}`);
  for (const r of list) notChecked.push(...(r.notChecked || []).map((l) => text(l, 300)), ...coverageLines(r.coverage), ...(r.agents?.notChecked || []).map((l) => text(l, 300)));
  const next = [];
  if (fixes) {
    const problems = by.act.length + by.check.length;
    // How many a recipe matches; `penthera fix --plan` says how many fixes it plans for them.
    const lead = fixes.count ? `A fix recipe matches ${fixes.count} of the ${plural(problems, "problem")}. ` : "Plans a fix for each problem it can. ";
    next.push({ command: text(fixes.command, 200), why: `${lead}It shows each diff and changes nothing until you approve one` });
  }
  for (const f of by.info) {
    const cmd = commandIn(f);
    if (cmd) next.push({ command: text(cmd, 200), why: text(f.title, 200) });
    else if (GAP.test(f.title || "")) notChecked.push(`${text(f.title, 200)}${f.description ? `: ${firstSentence(f.description)}` : ""}`);
  }
  // Scans that were not part of this run, unless another result in the brief covers them.
  for (const r of list) {
    for (const n of r.coverage?.notRun || []) {
      if (!modes.includes(n.id) && !n.unreadable) next.push({ command: text(notRunCommand(n), 200), why: `${text(n.label, 100)} was not part of this run` });
    }
  }
  next.push(...moreNext);
  // How to set aside a problem you checked: by its fid (in the JSON and the
  // Markdown report), with a reason. Only where the findings carry one.
  const setAside = (act.length || check.length) && findings.some((f) => typeof f.fid === "string")
    ? { command: SUPPRESS_COMMAND, why: SUPPRESS_WHY }
    : null;
  for (const r of list) if (r.challenge) notChecked.unshift(`${SITE_NOT_READ} ${siteUnread(r).text}`);
  if (!notChecked.length) notChecked.push("The scan reported nothing it skipped. No finding is still not proof of safety: Penthera reports what its rules match.");

  const actHigh = act.some((i) => i.severity === "critical" || i.severity === "high");
  if (!actHigh && modes.some((m) => m === "repo" || m === "url")) notChecked.unshift(NOT_PROVEN_NOTE);
  const nothingRead = list.length > 0 && findings.every((f) => f.severity === "info") && list.every(readNothing);
  // A 403 with no firewall's name on it may still be a firewall's page, so it can't read as clean.
  const forbidden = list.filter((r) => r.httpStatus === 403 && !r.challenge);
  const partly = list.some((r) => notRead(r)?.partly);
  for (const r of forbidden) notChecked.unshift(`${r.target} answered HTTP 403, which may be a firewall's page, so a clean result may say nothing about the site.`);
  // The verdict never reads as clean on a run that fails: it and the exit code agree.
  const exitCode = Math.max(0, ...list.map(exitCodeOf));
  // A firewall answered instead of the site, so nothing here describes it. The exit code doesn't move.
  const unread = list.some(siteUnread);
  // A target that was down or answered with a server error says nothing about the site either.
  const unreachable = list.flatMap((r) => (r.siteUnread ? [r.siteUnread] : r.mode === "url" && r.reachable === false ? [r] : []));
  for (const r of unreachable) notChecked.unshift(`${unreachableText(r, r.target)} The site was not checked.`);
  // A suppressed finding still exists, so an empty list here is not a clean one.
  const hidden = list.flatMap((r) => r.suppressed || []);
  const hiddenSevere = hidden.filter(isSevere).length;
  const hiddenText = `${hidden.length} suppressed${hiddenSevere ? ` (${hiddenSevere} critical or high)` : ""}`;
  // First in the list, because the brief prints only the first few.
  if (hidden.length) notChecked.unshift(`${hiddenText}: not counted here. Review them with \`penthera memory show --repo .\` and penthera.suppress.json.`);
  const quiet = hidden.length ? hiddenText : VERDICTS.clean;
  // Only things to check first, on a run that passes: "Nothing to fix now". Anything to act
  // on, a failing exit code, a 403 or a partly read site still reads as Review.
  // Suppressed findings keep their own verdict ("N suppressed"): they may hide something serious.
  const onlyCheck = !act.length && check.length && !exitCode && !forbidden.length && !partly && !hidden.length;
  const verdict = actHigh ? VERDICTS.fix : unread ? VERDICTS.unread : onlyCheck ? VERDICTS.check : act.length || check.length || exitCode || forbidden.length || partly ? VERDICTS.review : nothingRead ? VERDICTS.none : quiet;

  // A run that passes says what it does not cover (2.6.0). A failing one already asks for work.
  const gaps = !exitCode && !unread && verdict !== VERDICTS.fix && verdict !== VERDICTS.none ? gapsOf(list).map((g) => text(g, 200)) : [];

  return {
    schema: BRIEF_SCHEMA,
    verdict,
    ...(gaps.length ? { gaps } : {}),
    // Added in 2.4.0: a stable name for the verdict (fix, review, check, clean, none, unread, suppressed).
    verdict_id: Object.keys(VERDICTS).find((k) => VERDICTS[k] === verdict) || "suppressed",
    exit_code: exitCode,
    exit_reason: exitCode === 2 || !actHigh ? exitReason(list) : null,
    target: text(targets.join(", "), 500),
    scanned: unread ? modes.filter((m) => m !== "url") : modes,
    counts: {
      // Problems: act on plus check first, the number every surface shows (src/report/counts.js).
      problems: by.act.length + by.check.length,
      act: by.act.length,
      check: by.check.length,
      noise: by.noise.length,
      suppressed: hidden.length,
      info: by.info.length,
      total: findings.length,
    },
    // Added in 2.5.0: the single most important step, from the top Act on (or Check first) item.
    first: firstOf(act, check, actOrderedGroups, checkGroups),
    act_on: act,
    check_first: check,
    likely_noise: noise,
    not_checked: [...new Set(notChecked)],
    next: dedupeNext(next).slice(0, MAX_NEXT),
    // Added in 2.4.1: how to suppress a problem you checked, by fid with a reason.
    ...(setAside ? { set_aside: setAside } : {}),
    reports: reports.map((p) => text(p, 300)),
  };
}

function dedupeNext(list) {
  const seen = new Set();
  return list.filter((n) => (seen.has(n.command) ? false : seen.add(n.command)));
}

/** "Nothing to fix now, but your packages were not checked." or "Review. Your packages were not checked." */
function verdictLine(b) {
  // The gaps are built in unread.js, with every name held inside a code span: escaping them again would show.
  const tail = clip(gapsText(b.gaps), 700);
  const verdict = fit(b.verdict, 120);
  if (!tail || b.verdict !== VERDICTS.review) return `${verdict}${tail}.`;
  const gap = tail.slice(", but ".length);
  return `${verdict}. ${gap[0].toUpperCase()}${gap.slice(1)}.`;
}

const MODE_NAMES = { url: "live URL", repo: "repo", deps: "dependencies", agents: "agent config" };
const md = mdInline;
const code = (s) => `\`${String(s ?? "").replace(/[`\r\n]/g, " ")}\``;

/**
 * Text cut to `max` characters with an ellipsis, at a word where one is near.
 * It never cuts a surrogate pair in half. Callers scrub first (formatBrief
 * scrubs the whole brief), so a cut never shows half of a key in clear.
 */
export function clip(s, max) {
  const t = String(s ?? "").replace(/\s+/g, " ").trim();
  if (t.length <= max) return t;
  let cut = t.slice(0, Math.max(1, max - 1));
  if (/[\uD800-\uDBFF]$/.test(cut)) cut = cut.slice(0, -1);
  const space = cut.lastIndexOf(" ");
  if (space > max * 0.6) cut = cut.slice(0, space);
  let end = cut.length;
  while (end > 1 && " .,;:".includes(cut[end - 1])) end--;
  cut = cut.slice(0, end);
  // A cut inside `code` closes the span, so the rest of the line does not read as code.
  const ticks = cut.split("`").length - 1;
  return `${cut}…${ticks % 2 ? "`" : ""}`;
}

// The longest each piece of a brief line may be, after Markdown escaping. The
// plain-words lines (src/report/plain.js, 144 characters at most) fit whole.
const LEN = { title: 90, path: 100, report: 300, rule: 50, why: 150, fix: 150, reason: 240, action: 200, firstWhy: 160, line: 180, next: 130 };

/** Untrusted text, escaped for Markdown and held to `max` characters after the escape. */
function fit(s, max) {
  let n = max;
  let out = md(clip(s, n));
  while (out.length > max && n > 1) {
    n = Math.max(1, Math.floor(n * 0.8));
    out = md(clip(s, n));
  }
  return out;
}

const fitCode = (s, max) => code(clip(s, max));

function whereText(i, examples = 2) {
  if (!i.where.length) return "";
  const shown = i.where.slice(0, examples);
  const more = i.more + i.where.length - shown.length;
  return `${shown.map((p) => fitCode(p, LEN.path)).join(", ")}${more ? ` and ${more} more` : ""}`;
}

function rulesText(rules) {
  const shown = rules.slice(0, 2).map((r) => fitCode(r, LEN.rule));
  return `${shown.join(", ")}${rules.length > 2 ? ` and ${rules.length - 2} more` : ""}`;
}

/**
 * An item's why and fix, without what the Do this first line above it already
 * says: on the top item those two are often the same words.
 */
function whyAndFix(i, first, said) {
  const top = first && first.title === i.title && first.where === (i.where[0] || null);
  // A plain line already said above (in Do this first, or an earlier item of the
  // same section, which the cap never drops before this one) is not said again.
  const repeat = i.why_it_matters && said.has(i.why_it_matters);
  if (i.why_it_matters) said.add(i.why_it_matters);
  const why = repeat ? null
    : i.why_it_matters ? `Why it matters: ${fit(i.why_it_matters, LEN.why)}` : i.why ? fit(i.why, LEN.why) : null;
  const step = i.fix || i.first_step;
  const fix = step && !(top && step === first.action) ? `Fix: ${fit(step, LEN.fix)}` : null;
  return { why, fix };
}

function actLine(i, n, first, said) {
  const where = whereText(i);
  const count = i.count > 1 && i.where.length > 1 ? ` (${i.count} findings)` : "";
  const { why, fix } = whyAndFix(i, first, said);
  const tail = [why, fix, rulesText(i.rules)].filter(Boolean).join(" ");
  return `${n}. **${fit(i.title, LEN.title)}**${count} [${i.mix || i.severity}]${where ? ` in ${where}` : ""}. ${tail}`;
}

function checkLine(i, first, said) {
  const where = whereText(i);
  const { why } = whyAndFix(i, first, said);
  return `- **${fit(i.title, LEN.title)}**${i.count > 1 ? ` (${i.count})` : ""} [${i.mix || i.severity}, ${matchLabel(i.confidence)}]${where ? ` in ${where}` : ""}.${why ? ` ${why}` : ""}`;
}

/** Likely noise in one line: one group as it is, several summed by reason. */
function noiseLine(groups) {
  if (groups.length === 1) {
    const g = groups[0];
    const where = whereText(g);
    const severe = g.severe ? ` (${g.severe} critical or high)` : "";
    return `- ${g.count} × ${fit(g.label, LEN.title)}${severe}, ${g.text}${where ? `: ${where}` : ""}.`;
  }
  const by = new Map();
  for (const g of groups) by.set(g.text, (by.get(g.text) || 0) + g.count);
  const total = groups.reduce((n, g) => n + g.count, 0);
  const severe = groups.reduce((n, g) => n + g.severe, 0);
  const parts = [...by].map(([t, n]) => `${n} ${t}`).join(", ");
  return `- ${plural(total, "finding")}${severe ? ` (${severe} critical or high)` : ""}: ${parts}.`;
}

// The JSON keeps set_aside.why in full; the brief says only what the agent needs to run it.
const SET_ASIDE_SHORT = "sets it aside on this machine; penthera.suppress.json shares it. The fid is in the JSON report";

function defaultFull(b) {
  return b.reports.length
    ? `All of it: the full report under Next, or the \`brief\` field of the same scan with \`--json\`.`
    : "All of it: the `brief` field of the same scan with `--json`.";
}

/** The last line: what the budget left out, counted exactly, and where to read it. */
function pointerLine(left, full) {
  const parts = [];
  if (left.act) parts.push(`${left.act} more ${left.act === 1 ? "group" : "groups"} to act on`);
  if (left.check) parts.push(`${left.check} more ${left.check === 1 ? "group" : "groups"} to check first`);
  if (left.noise) parts.push(`the paths of ${left.noise} likely-noise groups`);
  if (left.notChecked) parts.push(`${left.notChecked} more Not checked ${left.notChecked === 1 ? "line" : "lines"}`);
  if (left.next) parts.push(`${left.next} Next ${left.next === 1 ? "command" : "commands"}`);
  if (left.setAside) parts.push("how to set a finding aside");
  if (!parts.length) return null;
  const list = parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : parts[0];
  return `**Not shown here:** ${list}. ${full}`;
}

/**
 * The agent brief as Markdown, under a fixed budget (BRIEF_BUDGET): the
 * verdict and every count, Do this first, the 5 worst groups to act on and the
 * 3 worst to check first, one line of likely noise, 3 Not checked lines and 3
 * Next commands, and at most `budget.chars` characters. What the budget leaves
 * out, the last line counts and says where to read it; that line, the verdict,
 * the reason under it, Do this first and the first Not checked line are never
 * dropped. Past the character cap the least important lines go first, and a
 * line goes whole: long text is cut with an ellipsis inside its line.
 *
 * The product footer only goes on a report file (--audience agent); stdout
 * and MCP results leave it off. `full` says where the whole brief is (the MCP
 * server names its structured result; the CLI default names `--json`).
 */
export function formatBrief(raw, { footer = false, full = null, budget = BRIEF_BUDGET } = {}) {
  const b = scrubDeep(raw); // the brief's own fields are scrubbed; this covers a brief read back from a file
  const c = b.counts;
  const parts = [problemsText({ problems: c.problems ?? c.act + c.check, act: c.act, check: c.check }), `${c.noise} likely noise`];
  if (c.info) parts.push(`${c.info} info in the full report`);
  const scanned = b.scanned.length ? ` Scanned: ${b.scanned.map((m) => MODE_NAMES[m] || m).join(", ")}.` : "";

  // Each row: its section, its rank (0 is never dropped) and its text, in display order.
  const rows = [];
  const add = (sec, rank, line) => rows.push({ sec, rank, line });
  add("head", 0, `**Penthera: ${verdictLine(b)}** ${parts.join(", ")}.${scanned}`);
  if (b.exit_reason) add("head", 0, fit(b.exit_reason, LEN.reason));
  if (b.first) {
    const where = b.first.where ? ` (${fitCode(b.first.where, LEN.path)})` : "";
    add("head", 0, `**Do this first**${where}: ${fit(b.first.action, LEN.action)}${b.first.why_it_matters ? ` Why it matters: ${fit(b.first.why_it_matters, LEN.firstWhy)}` : ""}`);
  }
  const said = () => new Set(b.first?.why_it_matters ? [b.first.why_it_matters] : []);
  const saidAct = said();
  const saidCheck = said();
  b.act_on.slice(0, budget.act).forEach((i, n) => add("act", n < 3 ? 1 : 3, actLine(i, n + 1, b.first, saidAct)));
  b.check_first.slice(0, budget.check).forEach((i, n) => add("check", n < 1 ? 2 : 3, checkLine(i, b.first, saidCheck)));
  // Plain, like the brief's other in-text commands: the same words however Penthera was started.
  if (b.set_aside) add("aside", 2, `Checked one and it is not a problem? ${code(b.set_aside.command)} ${SET_ASIDE_SHORT}.`);
  if (b.likely_noise.length) add("noise", 2, noiseLine(b.likely_noise));
  b.not_checked.slice(0, budget.notChecked).forEach((s, n) => add("not", n < 1 ? 0 : 3, `- ${fit(s, LEN.line)}`));
  b.next.slice(0, budget.next).forEach((n, i) => add("next", i ? 4 : 1, `- ${code(hintCommand(n.command))}: ${fit(hintCommand(n.why), LEN.next)}`));

  const heads = { act: "### Act on", check: "### Check first", noise: "### Likely noise", not: "### Not checked", next: "### Next" };
  const fullText = full || defaultFull(b);
  const render = (kept, reportsShown) => {
    const has = (sec) => kept.filter((r) => r.sec === sec);
    const left = {
      act: b.act_on.length - has("act").length,
      check: b.check_first.length - has("check").length,
      noise: b.likely_noise.length > 1 ? b.likely_noise.length : has("noise").length ? 0 : b.likely_noise.length,
      notChecked: b.not_checked.length - has("not").length,
      next: Math.min(b.next.length, budget.next) - has("next").length,
      setAside: b.set_aside && !has("aside").length,
    };
    const pointer = pointerLine(left, fullText);
    const L = [];
    for (const r of has("head")) L.push(r.line, "");
    for (const sec of ["act", "check", "aside", "noise", "not", "next"]) {
      const lines = has(sec);
      if (!lines.length) continue;
      if (heads[sec]) L.push(heads[sec], "");
      L.push(...lines.map((r) => r.line), "");
    }
    // Next ends with the report path, as it always did; it is never dropped.
    if (b.reports.length) {
      if (!has("next").length) L.push(heads.next, "");
      else L.pop();
      const paths = b.reports.slice(0, reportsShown).map((p) => fitCode(p, LEN.report)).join(", ");
      const more = b.reports.length - Math.min(reportsShown, b.reports.length);
      L.push(`- Full report${b.reports.length > 1 ? "s" : ""}: ${paths}${more ? ` and ${more} more` : ""}`, "");
    }
    if (pointer) L.push(pointer, "");
    return L.join("\n");
  };

  // Past the cap, drop the least important line, the last one first, until it
  // fits; with only the lines that always stay left, name one report path.
  let kept = rows;
  let reportsShown = 3;
  let out = render(kept, reportsShown);
  while (out.length > budget.chars) {
    let drop = -1;
    for (let n = 0; n < kept.length; n++) if (kept[n].rank > 0 && (drop < 0 || kept[n].rank >= kept[drop].rank)) drop = n;
    if (drop >= 0) kept = kept.filter((_, n) => n !== drop);
    else if (reportsShown > 1) reportsShown = 1;
    else break;
    out = render(kept, reportsShown);
  }
  if (footer) out += ["", "---", "", ...footerLines({ footer })].join("\n");
  return out;
}
