/**
 * Compare scan findings against a previous JSON report.
 */
import { readFileSync } from "node:fs";
import { fingerprintFinding, legacyWindowsFinding } from "../../lib/audit-loop.js";
import { tagSalt, useTagSalt } from "../../lib/secret-tags.js";
import { scrubDeep } from "../../lib/scrub.js";
import { notCheckedAgain } from "../utils/action-path.js";

// Shared with dedupe and the audit loop so one finding has one identity
// everywhere. It excludes severity: a finding whose severity is re-rated is
// the same finding, and keying on it made every re-rating show up as one
// resolved plus one new.
const findingKey = fingerprintFinding;

const RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
// An unknown severity counts as the most severe: never unchanged by accident.
const rank = (s) => RANK[s] ?? -1;

// Supabase key findings carry value tags too (Vercel 01M72EX57HP1N9DR8ZWGTR9Z2K): compared like secrets.
const isSecret = (f) => f.source === "secret-scan" || (f.source === "supabase-scan" && /^supabase-service-role-(exposed|committed)$/.test(f.templateId || ""));
const isSink = (f) => f.source === "static-analysis" && f.category === "code-pattern" && !!f.pattern;
// The rules that report one finding per file (Server Actions, tokens, cookies, client-chosen
// values, ...): the finding names what it found, so a second case in the same file is new.
const isPerFile = (f) => f.source === "static-analysis" && !!f.templateId && !!f.file;

/**
 * What one finding holds beyond its key: for a secret, the masked value
 * reports show, how many lines hold it and the salted tags of every value it
 * holds (`valueTags`, lib/secret-tags.js); for an eval or exec sink, the
 * calls it lists (line numbers dropped, so an edit above them is no change);
 * for a rule that reports once per file, the names it lists and how many
 * lines it points at (final review of 2.5.0: a second Server Action without
 * an auth check, added to a file that had one, was "unchanged").
 * One rule's secrets in one file, and one kind of sink in one file, are one
 * finding, so a second key or a second call would otherwise hide behind the
 * first (Vercel review, B03).
 */
function sitesOf(f) {
  if (isSecret(f)) {
    const value = /Possible secret in `[^`]*`: `([^`]*)`/.exec(String(f.description || ""))?.[1] ?? "";
    const tags = Array.isArray(f.valueTags) ? f.valueTags.map(String) : null;
    return { count: Array.isArray(f.lines) && f.lines.length ? f.lines.length : 1, values: [value], tags };
  }
  if (isSink(f)) {
    const calls = [...String(f.description || "").matchAll(/(?<![\w.$])([\w.$]+) on line \d+((?: \([^)]*\))?)/g)].map((m) => `${m[1]}${m[2]}`);
    return { count: Math.max(1, calls.length), values: calls };
  }
  if (isPerFile(f)) {
    // The names the finding lists in backticks, and how many lines it points at ("line 4",
    // "lines 4, 9 and 12", "and 3 more"). Line numbers themselves are dropped: an edit above
    // them is no change.
    const d = String(f.description || "");
    const names = [...d.matchAll(/`([^`\n]{1,200})`/g)].map((m) => m[1]);
    let count = 0;
    for (const m of d.matchAll(/\blines? (\d{1,7}(?:(?:, | and )\d{1,7}){0,64})/g)) count += m[1].split(/\D+/).length;
    const more = /\band (\d{1,7}) more\b/.exec(d);
    if (more) count += Number(more[1]);
    return { count: Math.max(1, count), values: names, tags: null };
  }
  return null;
}

/**
 * Before a scan with --baseline: take the baseline's tag salt, so this run's
 * secret tags compare with the baseline's. A baseline without one (written
 * before 2.3.2, or unreadable: compareWithBaseline says so) changes nothing.
 */
export function useBaselineSalt(baselinePath) {
  try {
    return useTagSalt(JSON.parse(readFileSync(baselinePath, "utf-8"))?.secretTagSalt);
  } catch {
    return false;
  }
}

export function compareWithBaseline(currentFindings, baselinePath, opts = null) {
  let baseline;
  try {
    baseline = JSON.parse(readFileSync(baselinePath, "utf-8"));
  } catch (e) {
    throw new Error(`Cannot read baseline report: ${baselinePath} (${e.message})`);
  }
  return compareFindings(currentFindings, baseline, baselinePath, opts);
}

/**
 * The same comparison against a report held in memory (`penthera diff` scans
 * the merge-base itself). `label` is what stats.path names.
 *
 * On Windows a baseline written before secret paths used forward slashes holds
 * `src\config.js` where this run has `src/config.js`. A finding the baseline
 * lacks under its own key is looked up under that older one too
 * (legacyWindowsFinding), so it is compared with its own earlier entry, by the
 * same severity, count and value checks, instead of showing as one new and one
 * resolved. `platform` is a parameter for the tests.
 */
export function compareFindings(currentFindings, baseline, label = null, opts = null) {
  const platform = opts?.platform ?? process.platform;
  const prev = baseline?.findings || [];
  // Tags compare only when both runs used one salt; else the masked value and count decide, as before.
  const tagged = typeof baseline.secretTagSalt === "string" && baseline.secretTagSalt === tagSalt();
  // Per key: the most severe baseline severity, and what the findings held.
  const before = new Map();
  for (const f of prev) {
    const k = findingKey(f);
    const b = before.get(k) || { rank: Infinity, count: 0, values: new Set(), tags: null };
    b.rank = Math.min(b.rank, rank(f.severity));
    const s = sitesOf(f);
    if (s) {
      b.count = Math.max(b.count, s.count);
      for (const v of s.values) b.values.add(v);
      if (tagged && s.tags) {
        b.tags ??= new Set();
        for (const t of s.tags) b.tags.add(t);
      }
    }
    before.set(k, b);
  }
  // Keyed as the JSON report holds them: a baseline file went through the
  // secret scrubber (lib/scrub.js), so this run's findings are keyed through it too.
  const viewOf = new Map((currentFindings || []).map((f) => [f, scrubDeep(f)]));
  const keyOf = (f) => findingKey(viewOf.get(f) || f);
  // The key the baseline's writer gave this finding, when that was another one.
  // When a baseline holds a finding under both keys, the new one decides and
  // the older entry is not listed as resolved: the finding is still there.
  const oldKeys = new Map();
  const oldKeyOf = (f) => {
    if (!oldKeys.has(f)) {
      const old = legacyWindowsFinding(f, platform);
      oldKeys.set(f, old ? findingKey(scrubDeep(old)) : null);
    }
    return oldKeys.get(f);
  };
  const beforeOf = (f) => {
    const b = before.get(keyOf(f));
    if (b) return b;
    const oldKey = oldKeyOf(f);
    return oldKey === null ? undefined : before.get(oldKey);
  };
  const currKeys = new Set((currentFindings || []).map(keyOf));
  for (const f of currentFindings || []) {
    const oldKey = oldKeyOf(f);
    if (oldKey !== null) currKeys.add(oldKey);
  }

  // New: a key the baseline lacks, a severity above the baseline's for that
  // key (a low that became critical is not "unchanged"), or a secret or sink
  // finding that now holds more than it did.
  const isNew = (f) => {
    const b = beforeOf(f);
    if (!b) return true;
    if (rank(f.severity) < b.rank) return true;
    const s = sitesOf(viewOf.get(f) || f);
    if (!s) return false;
    if (s.count > b.count) return true;
    // A secret with tags on both sides: new when it holds a value the baseline did not.
    if (b.tags && s.tags) return s.tags.some((t) => !b.tags.has(t));
    return s.values.some((v) => !b.values.has(v));
  };

  const newFindings = [];
  const unchangedFindings = [];
  for (const f of currentFindings || []) (isNew(f) ? newFindings : unchangedFindings).push(f);
  const gone = prev.filter((f) => !currKeys.has(findingKey(f)));
  const resolvedFindings = gone.filter((f) => !notCheckedAgain(f, opts?.result));

  return {
    newFindings,
    resolvedFindings,
    unchangedFindings,
    stats: {
      path: label,
      newCount: newFindings.length,
      resolvedCount: resolvedFindings.length,
      unchangedCount: unchangedFindings.length,
      ...(gone.length > resolvedFindings.length ? { notCheckedCount: gone.length - resolvedFindings.length } : {}),
    },
  };
}
