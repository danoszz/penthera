/**
 * Each rule in the brief shows its own "why it matters" line. On
 * tests/fixtures/fix/next the CORS item ("cors-wildcard in /api/session")
 * carried the eval line: every code-pattern finding without a line of its own
 * fell back to the eval text of the "code-pattern" category.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { cpSync, mkdtempSync, rmSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { scanRepo } from "../src/scan-repo.js";
import { buildBrief, formatBrief } from "../src/report/brief.js";
import { plainWords, CODE_PATTERN_LINES } from "../src/report/plain.js";

const f = (o = {}) => ({ severity: "high", confidence: "likely", source: "static-analysis", category: "code-pattern", title: "Finding", url: "src/app/api/x/route.ts", ...o });

// Every `pattern` a code-pattern finding can carry: the route checks
// (src/scan-repo.js sevMap), the sink scans (lib/whitebox/code-sinks.js,
// py-sinks.js).
const PATTERNS = ["eval", "innerHTML", "command-injection", "error-leak", "cors-wildcard", "json-parse-unguarded", "sql-injection", "path-traversal", "deserialization", "ssrf", "open-redirect"];

describe("each code pattern maps to its own line", () => {
  it("every pattern the engines emit has a line", () => {
    for (const p of PATTERNS) expect(plainWords(f({ pattern: p })), p).toBeTruthy();
  });

  it("no two patterns share a why or a first step", () => {
    const whys = new Map();
    const acts = new Map();
    for (const p of PATTERNS) {
      const { why, act } = plainWords(f({ pattern: p }));
      expect(whys.get(why), `${p} shares its why with ${whys.get(why)}`).toBeUndefined();
      expect(acts.get(act), `${p} shares its first step with ${acts.get(act)}`).toBeUndefined();
      whys.set(why, p);
      acts.set(act, p);
    }
  });

  it("the table holds no line for a pattern nobody emits", () => {
    expect(Object.keys(CODE_PATTERN_LINES).sort()).toEqual([...PATTERNS].sort());
  });

  it("a code-pattern finding the table does not know gets no line, never the eval line", () => {
    expect(plainWords(f({ pattern: "brand-new-pattern" }))).toBeNull();
    expect(plainWords(f({ title: "Code-execution check stopped at 5000 files" }))).toBeNull();
    expect(plainWords(f({ pattern: "constructor" }))).toBeNull();
    expect(plainWords(f({ pattern: "toString" }))).toBeNull();
  });

  it("a rule id or category named like an Object property gets no line", () => {
    for (const k of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
      expect(plainWords({ rule: k, category: "x", title: "t" }), k).toBeNull();
      expect(plainWords({ category: k, title: "t" }), k).toBeNull();
    }
  });

  it("the CORS wildcard says CORS, not eval", () => {
    const cors = plainWords(f({ pattern: "cors-wildcard", severity: "medium" }));
    expect(cors.why).toMatch(/website/);
    expect(cors.why).not.toMatch(/run their own code/);
    expect(cors.act).not.toMatch(/eval/);
  });

  it("the brief puts each item's own line on it", () => {
    const findings = PATTERNS.map((p, i) => f({ pattern: p, title: `${p} in /api/r${i}`, url: `src/app/api/r${i}/route.ts`, tainted: true }));
    const b = buildBrief({ mode: "repo", findings });
    const items = [...b.act_on, ...b.check_first];
    expect(items).toHaveLength(PATTERNS.length);
    for (const it of items) {
      const p = PATTERNS.find((x) => it.title.startsWith(`${x} in `));
      expect(it.why_it_matters, it.title).toBe(CODE_PATTERN_LINES[p].why);
      expect(it.first_step, it.title).toBe(CODE_PATTERN_LINES[p].act);
    }
  });
});

describe("tests/fixtures/fix/next: the CORS item", () => {
  let root;
  let brief;
  beforeAll(async () => {
    root = realpathSync(mkdtempSync(join(tmpdir(), "penthera-brief-rule-text-")));
    const app = join(root, "app");
    cpSync(resolve("tests/fixtures/fix/next"), app, { recursive: true });
    const result = await scanRepo(app, { quiet: true });
    brief = buildBrief(result);
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("carries the CORS line, not the eval line", () => {
    const items = [...brief.act_on, ...brief.check_first];
    const cors = items.find((i) => /cors-wildcard/.test(i.title));
    expect(cors, JSON.stringify(items.map((i) => i.title))).toBeTruthy();
    expect(cors.why_it_matters).toBe(CODE_PATTERN_LINES["cors-wildcard"].why);
    expect(cors.first_step).toBe(CODE_PATTERN_LINES["cors-wildcard"].act);
    const text = formatBrief(brief);
    const line = text.split("\n").find((l) => l.includes("cors-wildcard"));
    expect(line).not.toMatch(/run their own code|eval, Function/);
  });

  it("no two items with different rules show the same line", () => {
    const items = [...brief.act_on, ...brief.check_first, ...(brief.likely_noise || [])];
    const byWhy = new Map();
    for (const i of items) {
      if (!i.why_it_matters) continue;
      // A code-pattern item's rule is its pattern (the title's first word); other
      // items share a line by design when they share a rule (the five headers).
      const rule = i.rules.join(",") === "code-pattern" ? `code-pattern|${i.title.split(" in ")[0]}` : i.rules.join(",");
      const seen = byWhy.get(i.why_it_matters);
      if (seen) expect(seen, `${rule} and ${seen} share "${i.why_it_matters}"`).toBe(rule);
      byWhy.set(i.why_it_matters, rule);
    }
  });
});
