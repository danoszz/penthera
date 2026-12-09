/**
 * Old finding ids on Windows.
 *
 * A secret finding's path used backslashes on Windows (`src\config.js`) and
 * uses forward slashes now, as on Linux and macOS. The finding id is made from
 * the path, so it changed there. A suppression or a baseline written before
 * that must still reach its finding on Windows, and must never reach another
 * one: on Linux and macOS `a\b.js` is a file of its own.
 *
 * The platform is passed in, so every case runs on every system.
 */
import { describe, it, expect, afterAll } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { scanSecrets } from "../lib/whitebox/secrets.js";
import { fingerprintFinding, legacyWindowsFinding } from "../lib/audit-loop.js";
import { buildViews, isSuppressed, withRepoSuppressions, findingId } from "../lib/memory/views.js";
import { parseRepoSuppressions } from "../lib/memory/repo-suppress.js";
import { compareWithBaseline, compareFindings } from "../src/cli/baseline.js";
import { tagSalt } from "../lib/secret-tags.js";

const dirs = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const temp = () => { const d = mkdtempSync(join(tmpdir(), "penthera-oldids-")); dirs.push(d); return d; };

// Built in pieces so no scanner reads this file as holding a key.
const j = (...p) => p.join("");
const stripe = (tail) => j("sk_", "live_", "51NfakefakefakefakefakefakeAB", tail);
const RSA = j("-----BEGIN RSA ", "PRIVATE KEY-----\n", "MIIEowIBAAKCAQEAfakeTestKeyBodyForPentheraUnitTestsOnly0123456789", "\nAbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdEfGhIjKlMnOp\n-----END RSA ", "PRIVATE KEY-----\n");
const line = (key) => `module.exports = "${key}";\n`;

const WIN = { platform: "win32" };
const LINUX = { platform: "linux" };
const MAC = { platform: "darwin" };

/** The secret findings of a small repo, as this version reports them. */
function scan(files) {
  const dir = temp();
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  }
  return scanSecrets(dir).filter((f) => f.severity !== "info");
}
const at = (findings, url, title = null) => {
  const hit = findings.filter((f) => f.url === url && (!title || f.title === title));
  expect(hit).toHaveLength(1);
  return hit[0];
};

/** The finding as Windows reported it before the change: the path with backslashes, everywhere it shows. */
const asOldWindows = (f) => {
  const old = f.url.replaceAll("/", "\\");
  return { ...f, url: old, description: f.description.replaceAll(f.url, old) };
};

/** Suppressions as a scan loads them from penthera.suppress.json. */
function repoFile(entries) {
  const r = parseRepoSuppressions(Buffer.from(JSON.stringify({ version: 1, suppress: entries })));
  expect(r.warnings).toEqual([]);
  return withRepoSuppressions({ suppressions: [] }, r.entries);
}

/** A baseline report on disk, as --json wrote it. */
function baselineFile(findings) {
  const path = join(temp(), "baseline.json");
  writeFileSync(path, JSON.stringify({ findings }));
  return path;
}

describe("the older Windows name of a finding", () => {
  const [f] = scan({ "src/config.js": line(stripe("CD")) });

  it("exists on Windows only, with only the separators changed", () => {
    expect(f.url).toBe("src/config.js");
    expect(legacyWindowsFinding(f, "win32")).toEqual({ ...f, url: "src\\config.js" });
    expect(legacyWindowsFinding(f, "linux")).toBeNull();
    expect(legacyWindowsFinding(f, "darwin")).toBeNull();
    expect(legacyWindowsFinding(f, undefined)).toBeNull();
  });

  it("keeps source, category and title, so the id differs by the path alone", () => {
    const old = legacyWindowsFinding(f, "win32");
    expect(fingerprintFinding(old)).toBe(fingerprintFinding(f).replace("src/config.js", "src\\config.js"));
    expect(findingId(old)).toBe(findingId(asOldWindows(f)));
    expect(findingId(old)).not.toBe(findingId(f));
  });

  it("is only for secret findings", () => {
    for (const other of [
      { ...f, source: "static-analysis" },
      { ...f, category: "code-pattern" },
      { ...f, source: "supabase-scan" },
      { source: "attack-surface", category: "routes", url: "/api/session/route.ts", title: "t", severity: "high" },
      { ...f, url: null },
      { ...f, url: 7 },
      null,
    ]) expect(legacyWindowsFinding(other, "win32")).toBeNull();
  });

  it("has none for a file at the root, or for a path that already holds a backslash", () => {
    expect(legacyWindowsFinding({ ...f, url: "config.js" }, "win32")).toBeNull();
    expect(legacyWindowsFinding({ ...f, url: "src/we\\ird.js" }, "win32")).toBeNull();
    expect(legacyWindowsFinding({ ...f, url: "src\\config.js" }, "win32")).toBeNull();
    // Not a path inside the repo.
    expect(legacyWindowsFinding({ ...f, url: "https://x.test/app.js" }, "win32")).toBeNull();
    expect(legacyWindowsFinding({ ...f, url: "/etc/app/config.js" }, "win32")).toBeNull();
    expect(legacyWindowsFinding({ ...f, url: "C:/app/config.js" }, "win32")).toBeNull();
  });
});

describe("an old suppression", () => {
  const findings = scan({
    "src/config.js": line(stripe("CD")) + RSA,
    "src/other.js": line(stripe("EF")),
    "src/123/keys.js": line(stripe("GH")),
    "root.js": line(stripe("IJ")),
  });
  const TITLE = "Private key block in source";
  const stripeIn = (url) => findings.find((x) => x.url === url && x.title !== TITLE);
  const f = stripeIn("src/config.js");
  const pem = at(findings, "src/config.js", TITLE);
  const other = stripeIn("src/other.js");
  const numbered = stripeIn("src/123/keys.js");
  const root = stripeIn("root.js");
  const oldId = findingId(asOldWindows(f));
  const entry = (extra) => ({ reason: "a test fixture", severity: "critical", ...extra });

  it("has the fixtures it needs", () => {
    for (const x of [f, pem, other, numbered, root]) expect(x).toBeTruthy();
    expect(f.title).not.toBe(pem.title);
    expect(oldId).toMatch(/^[0-9a-f]{16}$/);
  });

  it("by id still matches on Windows, and on no other system", () => {
    const v = repoFile([entry({ id: oldId })]);
    expect(isSuppressed(f, v, WIN)).toMatchObject({ id: oldId, source: "repo-file" });
    expect(isSuppressed(f, v, LINUX)).toBeNull();
    expect(isSuppressed(f, v, MAC)).toBeNull();
  });

  it("by fingerprint still matches on Windows, and on no other system", () => {
    const v = repoFile([entry({ fingerprint: fingerprintFinding(asOldWindows(f)) })]);
    expect(isSuppressed(f, v, WIN)).toMatchObject({ source: "repo-file" });
    expect(isSuppressed(f, v, LINUX)).toBeNull();
  });

  it("from `penthera memory suppress` still matches on Windows, and on no other system", () => {
    const v = buildViews([{ type: "fp_suppressed", ts: "2026-10-01T00:00:00Z", data: { id: oldId, reason: "fixture", actor: "user", severity: "critical" } }], { now: "2026-12-01T00:00:00Z" });
    expect(isSuppressed(f, v, WIN)).toMatchObject({ source: "memory", reason: "fixture" });
    expect(isSuppressed(f, v, LINUX)).toBeNull();
  });

  it("covers a folder whose name is a number", () => {
    // The fingerprint turns a numeric folder into `#` only when the path
    // splits on `/`, so the older id kept the number.
    const id = findingId(asOldWindows(numbered));
    expect(fingerprintFinding(numbered)).toContain("src/#/keys.js");
    expect(fingerprintFinding(asOldWindows(numbered))).toContain("src\\123\\keys.js");
    expect(isSuppressed(numbered, repoFile([entry({ id })]), WIN)).toMatchObject({ id });
    expect(isSuppressed(numbered, repoFile([entry({ id })]), LINUX)).toBeNull();
  });

  it("covers only its own rule in its own file", () => {
    const v = repoFile([entry({ id: oldId })]);
    expect(isSuppressed(pem, v, WIN)).toBeNull();   // same file, another rule
    expect(isSuppressed(other, v, WIN)).toBeNull(); // same rule, another file
    expect(isSuppressed(root, v, WIN)).toBeNull();
    // Another scan's finding with the same path and title is not a secret finding.
    expect(isSuppressed({ ...f, source: "static-analysis" }, v, WIN)).toBeNull();
    expect(isSuppressed({ ...f, category: "code-pattern" }, v, WIN)).toBeNull();
  });

  it("keeps its severity limit", () => {
    // An entry without a severity covers up to medium; one for low does not cover a critical.
    expect(f.severity).toBe("critical");
    expect(isSuppressed(f, repoFile([{ id: oldId, reason: "old entry" }]), WIN)).toBeNull();
    expect(isSuppressed(f, repoFile([entry({ id: oldId, severity: "low" })]), WIN)).toBeNull();
    expect(isSuppressed({ ...f, severity: "unknown" }, repoFile([entry({ id: oldId })]), WIN)).toBeNull();
  });

  it("that has expired stays expired", () => {
    const r = parseRepoSuppressions(Buffer.from(JSON.stringify({ version: 1, suppress: [entry({ id: oldId, expires: "2026-01-01" })] })), { now: "2026-12-01T00:00:00Z" });
    expect(isSuppressed(f, withRepoSuppressions({ suppressions: [] }, r.entries), WIN)).toBeNull();
  });

  it("is never made up: no entry, no suppression", () => {
    expect(isSuppressed(f, repoFile([]), WIN)).toBeNull();
    expect(isSuppressed(f, { suppressions: [] }, WIN)).toBeNull();
    expect(isSuppressed(f, repoFile([entry({ id: findingId(asOldWindows(other)) })]), WIN)).toBeNull();
  });

  it("leaves a file at the root as it was, on every system", () => {
    const v = repoFile([entry({ id: findingId(root) })]);
    expect(findingId(asOldWindows(root))).toBe(findingId(root));
    for (const p of [WIN, LINUX, MAC]) {
      expect(isSuppressed(root, v, p)).toMatchObject({ id: findingId(root) });
      expect(isSuppressed(f, v, p)).toBeNull();
    }
  });

  it("leaves an entry with the new id working, on every system", () => {
    const v = repoFile([entry({ id: findingId(f) })]);
    for (const p of [WIN, LINUX, MAC]) expect(isSuppressed(f, v, p)).toMatchObject({ id: findingId(f) });
  });

  it("uses this system's platform when none is passed", () => {
    const v = repoFile([entry({ id: oldId })]);
    if (process.platform === "win32") expect(isSuppressed(f, v)).not.toBeNull();
    else expect(isSuppressed(f, v)).toBeNull();
  });
});

describe("a file whose name holds a backslash (Linux and macOS)", () => {
  // The two findings as a Linux scan reports them: one file `b.js` in folder
  // `a`, and one file at the root named `a\b.js`.
  const inFolder = { severity: "critical", title: "Stripe live secret key in source", description: "Possible secret in `a/b.js`: `sk_l…ABCD`", url: "a/b.js", line: 1, category: "secrets", source: "secret-scan" };
  const literal = { ...inFolder, description: "Possible secret in `a\\b.js`: `sk_l…ABCD`", url: "a\\b.js" };
  const entry = (f) => ({ id: findingId(f), reason: "a test fixture", severity: "critical" });

  it("is not silenced by an entry for the file in the folder", () => {
    const v = repoFile([entry(inFolder)]);
    expect(isSuppressed(inFolder, v, LINUX)).not.toBeNull();
    expect(isSuppressed(literal, v, LINUX)).toBeNull();
    expect(isSuppressed(literal, v, MAC)).toBeNull();
  });

  it("and its entry does not silence the file in the folder", () => {
    const v = repoFile([entry(literal)]);
    expect(isSuppressed(literal, v, LINUX)).not.toBeNull();
    expect(isSuppressed(inFolder, v, LINUX)).toBeNull();
    expect(isSuppressed(inFolder, v, MAC)).toBeNull();
  });

  it("stays apart in a baseline too", () => {
    for (const p of [LINUX, MAC]) {
      const a = compareFindings([inFolder], { findings: [literal] }, null, p);
      expect([a.stats.newCount, a.stats.resolvedCount, a.stats.unchangedCount]).toEqual([1, 1, 0]);
      const b = compareFindings([literal], { findings: [inFolder] }, null, p);
      expect([b.stats.newCount, b.stats.resolvedCount, b.stats.unchangedCount]).toEqual([1, 1, 0]);
    }
  });

  it.skipIf(process.platform === "win32")("is scanned as its own file, with its own id", () => {
    const found = scan({ "a/b.js": line(stripe("CD")), "a\\b.js": line(stripe("CD")) });
    expect(found.map((f) => f.url).sort()).toEqual(["a/b.js", "a\\b.js"]);
    const [one, two] = found;
    expect(findingId(one)).not.toBe(findingId(two));
    expect(isSuppressed(two, repoFile([entry(one)]))).toBeNull();
    expect(isSuppressed(one, repoFile([entry(two)]))).toBeNull();
  });
});

describe("an old baseline", () => {
  const now = scan({ "src/config.js": line(stripe("CD")), "root.js": line(stripe("IJ")) });
  const f = at(now, "src/config.js");
  const root = at(now, "root.js");
  const counts = (c) => [c.stats.newCount, c.stats.resolvedCount, c.stats.unchangedCount];

  it("with backslash paths still matches on Windows", () => {
    const path = baselineFile([asOldWindows(f), root]);
    const c = compareWithBaseline(now, path, WIN);
    expect(counts(c)).toEqual([0, 0, 2]);
    expect(c.unchangedFindings).toEqual(now);
  });

  it("and does not match on Linux or macOS, where that path is another file", () => {
    const path = baselineFile([asOldWindows(f), root]);
    for (const p of [LINUX, MAC]) {
      const c = compareWithBaseline(now, path, p);
      expect(counts(c)).toEqual([1, 1, 1]);
      expect(c.newFindings).toEqual([f]);
      expect(c.resolvedFindings.map((x) => x.url)).toEqual(["src\\config.js"]);
      expect(c.unchangedFindings).toEqual([root]);
    }
  });

  it("leaves a file at the root unchanged on every system", () => {
    const path = baselineFile([root]);
    for (const p of [WIN, LINUX, MAC]) expect(counts(compareWithBaseline([root], path, p))).toEqual([0, 0, 1]);
  });

  it("still shows a second key in the file as new", () => {
    const [more] = scan({ "src/config.js": line(stripe("CD")) + line(stripe("ZZ")) });
    expect(more.lines).toHaveLength(2);
    expect(counts(compareWithBaseline([more], baselineFile([asOldWindows(f)]), WIN))).toEqual([1, 0, 0]);
  });

  it("still shows a swapped key as new", () => {
    const [swapped] = scan({ "src/config.js": line(stripe("QR")) });
    expect(swapped.title).toBe(f.title);
    expect(counts(compareWithBaseline([swapped], baselineFile([asOldWindows(f)]), WIN))).toEqual([1, 0, 0]);
  });

  it("still compares value tags, so a key swapped in the middle is new", () => {
    // Same first and last four characters: only the tags tell them apart.
    const [swapped] = scan({ "src/config.js": line(stripe("CD").replace("fakefakefake", "fakeFAKEfake")) });
    expect(swapped.valueTags).toHaveLength(1);
    expect(swapped.valueTags).not.toEqual(f.valueTags);
    const tagged = (findings) => ({ findings, secretTagSalt: tagSalt() });
    expect(counts(compareFindings([swapped], tagged([asOldWindows(f)]), null, WIN))).toEqual([1, 0, 0]);
    expect(counts(compareFindings([f], tagged([asOldWindows(f)]), null, WIN))).toEqual([0, 0, 1]);
  });

  it("still shows a finding that became more severe as new", () => {
    const path = baselineFile([{ ...asOldWindows(f), severity: "low" }]);
    expect(counts(compareWithBaseline([f], path, WIN))).toEqual([1, 0, 0]);
  });

  it("matches only its own rule in its own file", () => {
    const [moved] = scan({ "src/other.js": line(stripe("CD")) });
    expect(counts(compareWithBaseline([moved], baselineFile([asOldWindows(f)]), WIN))).toEqual([1, 1, 0]);
    const renamed = { ...f, title: "Another rule in source" };
    expect(counts(compareWithBaseline([renamed], baselineFile([asOldWindows(f)]), WIN))).toEqual([1, 1, 0]);
    const notSecret = { ...f, source: "static-analysis", category: "code-pattern" };
    expect(counts(compareFindings([notSecret], { findings: [asOldWindows(notSecret)] }, null, WIN))).toEqual([1, 1, 0]);
  });

  it("is never made up: an empty baseline leaves everything new", () => {
    expect(counts(compareWithBaseline(now, baselineFile([]), WIN))).toEqual([2, 0, 0]);
  });

  it("reports a finding that is gone as resolved", () => {
    expect(counts(compareWithBaseline([root], baselineFile([asOldWindows(f), root]), WIN))).toEqual([0, 1, 1]);
  });

  it("takes a null for its options", () => {
    expect(() => compareFindings([f], { findings: [f] }, null, null)).not.toThrow();
    expect(isSuppressed(f, { suppressions: [{ id: findingId(f), reason: "r", severity: "critical" }] }, null)).not.toBeNull();
  });

  it("prefers the entry under the new path when the baseline has both, and lists neither as resolved", () => {
    // The old entry held one key; the new one holds this run's. The new one decides.
    const stale = { ...asOldWindows(f), severity: "low" };
    expect(counts(compareFindings([f], { findings: [stale, f] }, null, WIN))).toEqual([0, 0, 1]);
  });
});
