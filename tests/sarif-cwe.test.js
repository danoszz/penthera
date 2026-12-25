/**
 * Each SARIF result names its weakness by CWE, so code scanning can group it and
 * another scanner's results can be compared. Found on 25 Dec 2026: a public
 * benchmark's SARIF reader could place none of Penthera's findings.
 */
import { describe, it, expect } from "vitest";
import { formatSarif } from "../src/reporter.js";
import { cweFor, cweTag } from "../lib/cwe.js";

const run = (findings) => formatSarif({ target: "/home/me/app", findings }).runs[0];

describe("cweFor", () => {
  it("reads the rule id first, then the category, then the code pattern", () => {
    expect(cweFor({ templateId: "public-env-secret", category: "secrets" })).toEqual(["CWE-522"]);
    expect(cweFor({ category: "secrets" })).toEqual(["CWE-798"]);
    expect(cweFor({ category: "code-pattern", pattern: "sql-injection-narrowed" })).toEqual(["CWE-89"]);
    expect(cweFor({ category: "code-pattern", title: "error-leak in /api/profile" })).toEqual(["CWE-209"]);
  });

  it("keeps the CWE a rule gives itself, and drops a malformed one", () => {
    expect(cweFor({ cwe: "CWE-352", category: "auth" })).toEqual(["CWE-352"]);
    expect(cweFor({ cwe: ["CWE-89", "cwe-89"] })).toEqual(["CWE-89"]);
    expect(cweFor({ cwe: "CWE-x", category: "sqli" })).toEqual(["CWE-89"]);
  });

  it("tells an amount from a role, and labels innerHTML and wildcard CORS", () => {
    const own = { templateId: "client-trusted-value", category: "auth" };
    expect(cweFor({ ...own, title: "Payment amount taken from the client in a.ts" })).toEqual(["CWE-472"]);
    expect(cweFor({ ...own, title: "Role, plan or account fields taken from the client in app/api/prices/route.ts" })).toEqual(["CWE-915"]);
    expect(cweFor({ category: "code-pattern", title: "innerHTML in /api/x" })).toEqual(["CWE-79"]);
    expect(cweFor({ category: "code-pattern", title: "cors-wildcard in /api/x" })).toEqual(["CWE-942"]);
  });

  it("names each cookie flag that is missing", () => {
    expect(cweFor({ category: "cookie", title: 'Cookie "s" missing HttpOnly, missing Secure, missing SameSite' })).toEqual(["CWE-1004", "CWE-614", "CWE-1275"]);
  });

  it("gives none when it isn't clear, for a model's proposal, and for a name from Object.prototype", () => {
    for (const f of [undefined, {}, { category: "config" }, { category: "constructor" }, { templateId: "toString" }, { category: "cve" }, { category: "code-pattern", title: "odd" }, { templateId: "llm-audit/sqli", category: "sqli" }]) {
      expect(cweFor(f)).toEqual([]);
    }
  });

  it("writes the tag the way code scanning reads it", () => {
    expect(cweTag("CWE-89")).toBe("external/cwe/cwe-089");
    expect(cweTag("CWE-1336")).toBe("external/cwe/cwe-1336");
  });
});

describe("SARIF CWE tags", () => {
  it("tags a rule that covers one weakness, and its results", () => {
    const r = run([{ severity: "high", title: "AWS access key in source", category: "secrets", url: "a.js", line: 1 }]);
    expect(r.tool.driver.rules[0].properties.tags).toContain("external/cwe/cwe-798");
    expect(r.results[0].properties).toMatchObject({ cwe: ["CWE-798"], tags: ["external/cwe/cwe-798"] });
  });

  it("leaves a rule that covers several untagged, and tags each result", () => {
    const r = run([
      { severity: "high", title: "sql-injection in a.js", pattern: "sql-injection", category: "code-pattern", url: "a.js", line: 1 },
      { severity: "high", title: "path-traversal in b.js", pattern: "path-traversal", category: "code-pattern", url: "b.js", line: 1 },
    ]);
    expect(r.tool.driver.rules).toHaveLength(1);
    expect(r.tool.driver.rules[0].properties.tags.join(" ")).not.toContain("cwe");
    expect(r.results.map((x) => x.properties.cwe[0])).toEqual(["CWE-89", "CWE-22"]);
  });

  it("tags a rule the same way whatever else the scan found", () => {
    const r = run([{ severity: "critical", title: "command-injection in a.js", pattern: "command-injection", category: "code-pattern", url: "a.js", line: 1 }]);
    expect(r.tool.driver.rules[0].properties.tags.join(" ")).not.toContain("cwe");
    expect(r.results[0].properties.cwe).toEqual(["CWE-78"]);
  });

  it("puts a route's finding in its file, not at its URL", () => {
    const r = run([{ severity: "low", title: "error-leak in /api/x", category: "code-pattern", url: "/api/x", file: "app/api/x/route.ts" }]);
    expect(r.results[0].locations[0].physicalLocation.artifactLocation.uri).toBe("app/api/x/route.ts");
  });

  it("adds nothing to a finding with no clear CWE", () => {
    const r = run([{ severity: "info", title: "No API routes found", category: "config" }]);
    expect(r.results[0].properties).not.toHaveProperty("cwe");
    expect(r.results[0].properties).not.toHaveProperty("tags");
  });
});
