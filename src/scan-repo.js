/**
 * Penthera, Repo Scanner (white-box)
 *
 * Analyzes source code for security patterns:
 *   1. Auto-detect API route directory (Next.js App/Pages Router)
 *   2. Discover attack surface from filesystem
 *   3. Classify trust boundaries
 *   4. Detect risky code patterns
 */
import { existsSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { discoverAttackSurface, groupByTrustBoundary, findRiskyRoutes, findRouteFiles, routeRecord } from "../lib/attack-surface.js";
import { scanSecrets } from "../lib/whitebox/secrets.js";
import { gitIgnored } from "../lib/git.js";
import { scanCodeSinks } from "../lib/whitebox/code-sinks.js";
import { scanWorkflows } from "../lib/whitebox/workflows.js";
import { scanSupabase } from "../lib/whitebox/supabase.js";
import { detectLibrary } from "../lib/whitebox/library.js";
import { discoverFrameworkRoutes } from "../lib/whitebox/frameworks.js";
import { discoverFileRoutes } from "../lib/whitebox/file-routes.js";
import { runtimeAdvisoriesForRepo } from "../lib/advisories/index.js";
import { frameworkAdvisoriesForRepo } from "../lib/whitebox/framework-advisories.js";
import { scanPublicEnv } from "../lib/whitebox/public-env.js";
import { scanServerActions } from "../lib/whitebox/server-actions.js";
import { scanMissingChecks } from "../lib/whitebox/missing-checks.js";
import { scanCronRoutes } from "../lib/whitebox/cron-routes.js";
import { scanSessionAuth } from "../lib/whitebox/session-auth.js";
import { scanCryptoInventory } from "../lib/whitebox/crypto-inventory.js";
import { scanXxe } from "../lib/whitebox/xxe.js";
import { buildCoverage } from "../lib/coverage.js";
import { readRepoFile, isRefused } from "../lib/fs-safe.js";
import { whyAndFix } from "../lib/text-encoding.js";
import { probeRepoDetailed, findingKey } from "../lib/fix/index.js";

/** A Next.js App Router route file: every exported handler is a public entry point. */
const NEXT_ROUTE_FILE = /(?:^|\/)api\/(?:.*\/)?route\.[cm]?[jt]s$/;

/** Source and config files the route scan reads are capped at 5 MiB. */
const SOURCE_MAX_BYTES = 5 * 1024 * 1024;

/**
 * Append findings one by one. A spread (push(...list)) passes every item as an argument, and
 * a list an attacker can grow (200k findings from one crafted file) passes V8's argument limit
 * and aborts the scan with no report (Vercel, PR 312).
 */
function append(target, items) {
  for (const item of items) target.push(item);
}

/**
 * A Supabase service-role key under a public name is found by two rules. Where the
 * Supabase finding says it for the same name in the same file, at the same severity
 * and confidence, the general one only repeats it. In any other case both stay.
 */
function dropSameKey(result, supabase) {
  const said = (f) => supabase.some((s) => s.templateId === "supabase-service-role-exposed" && s.file === f.file
    && s.severity === f.severity && s.confidence === f.confidence && s.title.includes(`\`${f.variable}\``));
  result.findings = result.findings.filter((f) => f.templateId !== "public-env-secret" || !said(f));
}

/** A file a check would have read but refused: a link out, a device, a FIFO, UTF-16, too large. */
export function refusedFileFinding(e, repoPath) {
  const name = relative(resolve(repoPath), resolve(repoPath, e.path)).split(sep).join("/") || e.path;
  if (e.partial) {
    return {
      severity: "info",
      title: `File not fully checked: ${name}`,
      description: `\`${name}\` was read, but ${e.reason}. The scan is incomplete and exits 2.`,
      url: name,
      file: name,
      category: "config",
      source: "repo-scan",
    };
  }
  const { why, fix } = whyAndFix(e.reason);
  return {
    severity: "info",
    title: `File not read: ${name}`,
    description: `\`${name}\` was not read because ${why}, so what it holds was not checked. The scan is incomplete and exits 2. ${fix}`.trim(),
    url: name,
    file: name,
    category: "config",
    source: "repo-scan",
  };
}

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/**
 * Add the settings checks' findings to the scan's. A wildcard CORS hit the
 * route scan already reported for the same file is the same problem: the route
 * scan's finding stays (baselines and suppressions know it), unless the
 * settings check rates it worse. In a file only route-checked since 2.7
 * (pages/api, SvelteKit) it is the settings finding they know, and that one
 * has the line, so it stays there. Repeats within the checks go too.
 */
function mergeSettings(result, findings, newlyRouted) {
  const corsFiles = new Map();
  for (const f of result.findings) {
    if (f.category === "code-pattern" && f.pattern === "cors-wildcard" && f.file) corsFiles.set(f.file, f);
  }
  const seen = new Set(result.findings.map(findingKey));
  for (const f of findings) {
    const same = f.category === "cors" ? corsFiles.get(f.file) : null;
    if (same && newlyRouted.has(f.file)) {
      result.findings = result.findings.filter((x) => x !== same);
      corsFiles.delete(f.file);
    } else if (same && (SEV_RANK[same.severity] ?? 5) <= (SEV_RANK[f.severity] ?? 5)) continue;
    const k = findingKey(f);
    if (seen.has(k)) continue;
    seen.add(k);
    result.findings.push(f);
  }
}

/**
 * A Next.js app folder with a route handler outside app/api, such as
 * app/auth/confirm/route.ts: then the whole app folder is the API root.
 */
function nextAppRoot(repoPath) {
  for (const app of ["app", "src/app"]) {
    const dir = join(repoPath, app);
    const api = join(dir, "api") + sep;
    if (findRouteFiles(dir).some((f) => !f.startsWith(api))) return dir;
  }
  return null;
}

/**
 * A Worker's or Bun's `export default { fetch }` entry: one route that answers every path.
 * The entry is wrangler's `main`, or a usual entry file.
 */
function workerRoutes(repoPath, refused = []) {
  const entries = ["src/index.ts", "src/index.js", "src/worker.ts", "src/worker.js", "index.ts", "index.js"];
  const read = (rel) => {
    try {
      return readRepoFile(join(repoPath, rel), { root: repoPath, label: rel, maxBytes: SOURCE_MAX_BYTES });
    } catch (e) {
      if (isRefused(e)) refused.push(e);
      return null; // absent
    }
  };
  for (const name of ["wrangler.jsonc", "wrangler.json", "wrangler.toml"]) {
    const text = read(name);
    const main = text == null ? null : /["']?main["']?\s*[:=]\s*["']([^"']+)["']/.exec(text)?.[1];
    if (main) entries.unshift(main.replace(/^\.\//, ""));
  }
  for (const entry of entries) {
    const source = read(entry);
    if (source == null) continue;
    if (/export\s+default\s*\{[\s\S]*?\bfetch\s*(?:\(|:|=)/.test(source)) return [{ ...routeRecord("/*", entry, source, ["ALL"]), framework: "fetch" }];
  }
  return [];
}

/** Auto-detect API routes directory (Next.js, Express-style, etc.). */
function findApiRoot(repoPath) {
  const candidates = [
    "app/api",
    "src/app/api",
    "pages/api",
    "src/pages/api",
    "routes",
    "src/routes",
    "server/routes",
    "api",
    "src/api",
    "src/server/routes",
  ];
  for (const candidate of candidates) {
    const full = join(repoPath, candidate);
    if (existsSync(full)) return full;
  }
  return null;
}

/**
 * Run a white-box scan against a local repository.
 *
 * @param {string} repoPath - Path to the repository root
 * @param {object} opts - { apiRoot, onPhase, library }; library: true (--library),
 *   false (--no-library), or undefined to decide from package.json
 * @returns {object} Scan result with findings
 */
export async function scanRepo(repoPath, opts = {}) {
  if (!existsSync(repoPath)) throw new Error(`Path not found: ${repoPath}`);
  const progress = opts.onPhase || (() => {});
  const startTime = Date.now();

  const result = {
    target: repoPath,
    mode: "repo",
    timestamp: new Date().toISOString(),
    duration: 0,
    apiRoot: null,
    attackSurface: [],
    boundaries: {},
    executedProbes: [],
    findings: [],
  };
  // What git ignores here: the secret scan skips ignored folders and marks
  // hits in ignored files as local only, and the ledger says so.
  const ignored = gitIgnored(repoPath);
  // Every return goes through here: the ledger says what was read, including
  // when route analysis found nothing to read.
  // A refused file (a link out, a device, a FIFO, over the size cap) is an info
  // finding and makes the run incomplete, so it exits 2 (src/report/exit.js):
  // a route file too large to read must never pass as clean.
  const named = new Set();
  const noteRefused = (e) => {
    const f = refusedFileFinding(e, repoPath);
    if (named.has(f.file)) return;
    named.add(f.file);
    result.findings.push(f);
    (result.incomplete ||= []).push({ file: f.file, reason: e.reason || e.message });
  };

  let settings = null;
  let fileRoutes = [];
  const finish = () => {
    if (settings) mergeSettings(result, settings.findings, new Set(fileRoutes.map((r) => r.filePath)));
    result.coverage = buildCoverage(repoPath, result, { ignored });
    delete result.sinkMinified; // in the coverage ledger now
    result.duration = Date.now() - startTime;
    return result;
  };

  // ── Phase 1: Secret scanning (whole repo) ─────────────────────────────
  progress("Scanning for hardcoded secrets...");
  // So is a file the secret scan could not read (a FIFO, a device, over 512 MiB).
  const secretRefused = [];
  append(result.findings, scanSecrets(repoPath, { ignored, refused: secretRefused }));
  for (const e of secretRefused) noteRefused(e);
  result.executedProbes.push("secret-scanning");

  // ── Phase 1b: Runtime pins (Dockerfile, .tool-versions, ...) vs advisories
  progress("Checking pinned runtime versions against advisories...");
  const refusedPins = [];
  append(result.findings, runtimeAdvisoriesForRepo(repoPath, { refused: refusedPins }));
  for (const e of refusedPins) noteRefused(e);
  result.executedProbes.push("runtime-advisories");

  // A file one of the checks below had to read but refused (a link out, a
  // device, a lockfile that does not parse) is named once (noteRefused keeps
  // the set, so a server file the route scan also refuses is not named twice)
  // and makes the scan incomplete (exit 2).
  const nameRefused = (list) => { for (const e of list.splice(0)) noteRefused(e); };

  // ── Phase 1b2: Framework versions (next, React Server Components) vs advisories
  progress("Checking framework versions in the lockfile against advisories...");
  const refusedLock = [];
  for (const f of frameworkAdvisoriesForRepo(repoPath, { refused: refusedLock })) result.findings.push(f);
  nameRefused(refusedLock);
  result.executedProbes.push("framework-advisories");

  // ── Phase 1b3: Server secrets behind a public env prefix (NEXT_PUBLIC_, VITE_, ...)
  progress("Checking env names that ship to the browser...");
  const refusedEnv = [];
  for (const f of scanPublicEnv(repoPath, { refused: refusedEnv, ignoredDirs: ignored?.dirs })) result.findings.push(f);
  nameRefused(refusedEnv);
  result.executedProbes.push("public-env");

  // ── Phase 1b4: Server Actions that write without an auth check ────────
  progress("Checking Server Actions for an auth check...");
  const refusedActions = [];
  for (const f of scanServerActions(repoPath, { refused: refusedActions, ignoredDirs: ignored?.dirs })) result.findings.push(f);
  nameRefused(refusedActions);
  result.executedProbes.push("server-actions");

  // ── Phase 1b5: missing checks (webhook signatures, jwt.decode, timing-safe
  // compares, reset-token expiry, client-chosen amounts and roles)
  progress("Checking webhooks, tokens and client-chosen values...");
  const refusedChecks = [];
  for (const f of scanMissingChecks(repoPath, { refused: refusedChecks, ignoredDirs: ignored?.dirs })) result.findings.push(f);
  for (const f of scanCronRoutes(repoPath, { refused: refusedChecks })) result.findings.push(f);
  nameRefused(refusedChecks);
  result.executedProbes.push("missing-checks");
  // ── Phase 1b6: Middleware without a session check, credentials in URLs,
  // encrypted passwords, session cookie options, OAuth callbacks without state
  progress("Checking middleware, sessions, passwords and OAuth callbacks...");
  const refusedSession = [];
  for (const f of scanSessionAuth(repoPath, { refused: refusedSession, ignoredDirs: ignored?.dirs })) result.findings.push(f);
  nameRefused(refusedSession);
  result.executedProbes.push("session-auth");
  // ── Phase 1b7: crypto inventory (short RSA keys, SHA-1/MD5 signatures,
  // classical key exchange, TLS groups pinned without a post-quantum hybrid)
  progress("Taking a crypto inventory (post-quantum readiness)...");
  const refusedCrypto = [];
  for (const f of scanCryptoInventory(repoPath, { refused: refusedCrypto, ignoredDirs: ignored?.dirs })) result.findings.push(f);
  nameRefused(refusedCrypto);
  result.executedProbes.push("crypto-inventory");

  // ── Phase 1b8: XML parsers that load external entities (XXE) ──
  progress("Checking XML parsers for external entities...");
  const refusedXxe = [];
  for (const f of scanXxe(repoPath, { refused: refusedXxe, ignoredDirs: ignored?.dirs })) result.findings.push(f);
  nameRefused(refusedXxe);
  result.executedProbes.push("xxe");

  // ── Phase 1c: Code-execution sinks (all server code, not just routes) ──
  progress("Looking for eval, vm and exec sinks...");
  // Library mode: a publishable package's exported parameters are sources too.
  const library = detectLibrary(repoPath, opts.library);
  result.library = { enabled: library.enabled, reason: library.reason };
  if (library.refused) noteRefused(library.refused);
  // A code file the sink check could not read is named and makes the run incomplete.
  const sinkRefused = [];
  // Minified files are checked too; the coverage ledger notes how many.
  result.sinkMinified = [];
  append(result.findings, scanCodeSinks(repoPath, { library, ignored, refused: sinkRefused, minified: result.sinkMinified }));
  for (const e of sinkRefused) noteRefused(e);
  result.executedProbes.push("code-sinks");

  // ── Phase 1d: GitHub Actions workflows (.github/workflows) ────────────
  progress("Checking GitHub Actions workflows...");
  const refusedWorkflows = [];
  append(result.findings, scanWorkflows(repoPath, { refused: refusedWorkflows }));
  nameRefused(refusedWorkflows);
  result.executedProbes.push("ci-workflows");

  // Files a check would have read but refused: one info finding per file, and
  // the run is incomplete (noteRefused). Never a silent pass.
  const refused = [];
  const reportRefused = () => {
    for (const e of refused.splice(0)) noteRefused(e);
  };

  // ── Phase 1e: the fix planner's static checks ─────────────────────────
  // Headers, cookie flags, CORS and login rate limits, read from the code. The
  // fix plan reads the same findings from this scan, so both count the same.
  progress("Checking headers, cookies, CORS and login rate limits...");
  settings = probeRepoDetailed(repoPath, undefined, { ignored });
  // A code file this check could not read, or never reached past its cap, was
  // not checked: the run is incomplete (exit 2), as for the route scan's files.
  for (const n of settings.notRead) noteRefused({ path: n.file, reason: n.reason });
  // A file it read but could not fully check (the cookie check's read budget) too.
  for (const f of settings.findings) if (f.incomplete) (result.incomplete ||= []).push({ file: f.incomplete.file, reason: f.incomplete.reason });
  if (settings.coverage.over) {
    const { over, firstOver, cap } = settings.coverage;
    const first = String(firstOver).split(sep).join("/");
    result.findings.push({
      severity: "info",
      title: `Settings check stopped at ${cap.toLocaleString("en-US")} code files`,
      description: `${over} more code ${over === 1 ? "file was" : "files were"} not checked for headers, cookie flags, CORS or login rate limits, starting with \`${first}\`. The scan is incomplete and exits 2. Scan each app folder on its own with \`--repo <folder>\`.`,
      category: "config",
      source: "repo-scan",
    });
    (result.incomplete ||= []).push({ file: first, reason: `past the settings check's ${cap}-file limit (${over} not read)` });
  }
  // Kept off the JSON report (it lists every file read); the ledger reads it.
  Object.defineProperty(result, "settingsCoverage", { value: settings.coverage, enumerable: false });
  result.executedProbes.push("app-settings");
  if (library.enabled) {
    result.executedProbes.push("library-mode");
    result.findings.push({
      severity: "info",
      title: "Library mode: exported functions' parameters count as untrusted",
      description: `Scanned as a library (${library.reason}). A shell command built from a parameter of an exported function is reported at potential confidence, since the caller decides what it holds.${library.reason === "--library" ? "" : " Use --no-library to scan it as an app."}`,
      category: "config",
      source: "repo-scan",
    });
  }

  // ── Phase 1e: Supabase: service-role key in client code, tables without RLS
  progress("Checking Supabase keys and row-level security...");
  const supabase = scanSupabase(repoPath, { ignored });
  dropSameKey(result, supabase.findings);
  append(result.findings, supabase.findings);
  // The SQL files it read, so Coverage reports what was read, not what exists (row 23).
  result.supabase = { migrations: supabase.migrations, read: supabase.read };
  // What it couldn't read whole (a refused, oversized or over-budget
  // migration) makes the scan incomplete: exit 2, never a silent pass.
  // noteRefused names each file once: the secret or route scan may refuse the same one.
  for (const inc of supabase.incomplete) noteRefused({ path: inc.file, reason: inc.reason, partial: inc.partial });
  result.executedProbes.push("supabase");

  // ── Phase 2: Locate API root ───────────────────────────────────────────
  progress("Locating API routes directory...");
  const appRoot = opts.apiRoot ? null : nextAppRoot(repoPath);
  const apiRoot = opts.apiRoot || appRoot || findApiRoot(repoPath);

  if (opts.apiRoot && !existsSync(apiRoot)) {
    result.findings.push({
      severity: "info",
      title: `API root not found: ${apiRoot}`,
      description: "The specified --api-root path does not exist.",
      category: "config",
      source: "repo-scan",
    });
    return finish();
  }

  if (apiRoot) {
    // ── Phase 2: Discover attack surface ───────────────────────────────────
    progress("Discovering attack surface from filesystem...");
    result.apiRoot = apiRoot;
    // URLs come from the folders of a Next.js app folder. File paths are the repo's, except
    // under --api-root, which may point outside it.
    if (!opts.apiRoot) result.routeFilesFrom = repoPath;
    result.attackSurface = appRoot
      ? discoverAttackSurface(apiRoot, { appDir: appRoot, repoRoot: repoPath, refused })
      : discoverAttackSurface(apiRoot, opts.apiRoot ? { refused } : { repoRoot: repoPath, refused });
    reportRefused();
  }

  // The Next.js Pages Router and SvelteKit name a route by its file. An app folder and
  // pages/api can live side by side, so these are added to what was found.
  if (!opts.apiRoot) {
    const have = new Set(result.attackSurface.map((r) => r.filePath));
    fileRoutes = discoverFileRoutes(repoPath, { refused }).filter((r) => !have.has(r.filePath));
    reportRefused();
    if (have.size > 0) result.attackSurface.push(...fileRoutes);
  }

  // An auto-detected routes/ or api/ folder without route.js/ts is an Express-style
  // app, not a Next.js one: fall back to the framework scan. --api-root is taken as given.
  if (result.attackSurface.length === 0 && !opts.apiRoot) {
    progress("Scanning for Express/Hono/Fastify routes...");
    // How many routes it found, or that it found none, is coverage (lib/coverage.js), not a finding.
    const fwRoutes = discoverFrameworkRoutes(repoPath, { refused });
    // A Worker's entry is read whenever no server routes were found: a file route next to it
    // must not hide it. In a file route's own file, only a named framework's routes add to it.
    const known = new Set(fileRoutes.map((r) => r.filePath));
    const server = fwRoutes.length ? fwRoutes : workerRoutes(repoPath, refused);
    const found = [...server.filter((r) => r.framework !== "node" || !known.has(r.filePath.split(sep).join("/"))), ...fileRoutes];
    reportRefused();
    if (found.length > 0) {
      result.apiRoot = null;
      result.attackSurface = found;
    } else if (!apiRoot) {
      return finish();
    }
  }

  if (result.attackSurface.length === 0) {
    result.findings.push({
      severity: "info",
      title: "No API routes found",
      description: `No route.js/ts files found under ${apiRoot}. Routes in Python are not listed; the code rules do read Python files.`,
      category: "config",
      source: "repo-scan",
    });
    return finish();
  }

  // ── Phase 3: Trust boundary analysis ───────────────────────────────────
  progress("Classifying trust boundaries...");
  result.boundaries = groupByTrustBoundary(result.attackSurface);

  // Flag public routes that call external services without rate limiting
  for (const route of result.boundaries.public || []) {
    if (route.externalCalls.length > 0 && !route.auth.includes("rate-limited")) {
      // A hardening hint, not a proven vulnerability: low, so it never fails CI on its own.
      result.findings.push({
        severity: "low",
        title: `Public endpoint without rate limiting: ${route.url}`,
        description: `This route's file calls ${route.externalCalls.join(", ")}, so abuse can cost you money.`,
        url: route.url,
        category: "rate-limiting",
        source: "trust-boundary",
      });
    }
  }

  // Flag routes with no auth that probably need it (heuristic: has user inputs)
  for (const route of result.boundaries.public || []) {
    if (route.inputs.length > 3) {
      result.findings.push({
        severity: "low",
        title: `Public route accepts many inputs: ${route.url}`,
        description: `Inputs: ${route.inputs.join(", ")} \u2014 verify auth is intentionally absent`,
        url: route.url,
        category: "auth",
        source: "trust-boundary",
      });
    }
  }

  // Route file paths are relative to the repo, and to apiRoot/../.. under --api-root;
  // findings carry the repo-relative path.
  const repoRelative = (filePath) => {
    const base = result.routeFilesFrom || (result.apiRoot ? resolve(result.apiRoot, "..", "..") : repoPath);
    const abs = resolve(base, filePath);
    return relative(resolve(repoPath), abs).split(sep).join("/");
  };

  // ── Phase 4: Risky pattern detection ───────────────────────────────────
  progress("Detecting risky code patterns...");
  const risky = findRiskyRoutes(result.attackSurface);

  // These patterns match a whole file, so a file with six routes gets one
  // finding, not six: nothing says which route holds the sink.
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const sevMap = {
    eval: "high",
    innerHTML: "high",
    "command-injection": "critical",
    "error-leak": "low",
    "cors-wildcard": "medium",
    "json-parse-unguarded": "low",
  };
  const perFile = new Map();
  // The sink scan reads these files too, and it can tell what reaches the sink.
  const sinks = new Map(result.findings.filter((f) => f.category === "code-pattern").map((f) => [`${f.file}|${f.pattern}`, f]));
  for (const route of risky) {
    for (const risk of route.securityPatterns.filter((p) => p.startsWith("RISK:"))) {
      const name = risk.replace("RISK:", "");
      const file = repoRelative(route.filePath);
      const key = `${file}|${name}`;
      if (perFile.has(key)) {
        perFile.get(key).routes.add(route.url);
        continue;
      }
      // No "fixed text" downgrade: three Vercel findings (12 Nov) showed request data
      // reaching a command that a constant-command check certified, in route files
      // the sink scan skips. A command in a route stays at its pattern's severity.
      const severity = sevMap[name] || "medium";
      // A sink finding stands in for the route's only if it says as much, or a real bug would lose its severity.
      if (sinks.has(key) && SEVERITIES.indexOf(sinks.get(key).severity) <= SEVERITIES.indexOf(severity)) {
        const sink = sinks.get(key);
        // Nor its confidence. The sink scan now reads App Router route files, which 2.4.0 left
        // to this check alone, and it calls a sink whose input it cannot trace (a handler's
        // `params`) a possible match. Every handler in such a file is an entry point, so the
        // finding keeps the likely match the route check gave it (final review of 2.5.0).
        if (NEXT_ROUTE_FILE.test(file) && sink.confidence === "potential") sink.confidence = "likely";
        perFile.set(key, { sink, routes: new Set([route.url]) });
        continue;
      }
      const finding = {
        severity,
        title: `${name} in ${route.url}`,
        url: route.url,
        file,
        pattern: name,
        category: "code-pattern",
        source: "static-analysis",
      };
      perFile.set(key, { finding, routes: new Set([route.url]), filePath: route.filePath });
      result.findings.push(finding);
    }
  }
  for (const { finding, sink, routes, filePath } of perFile.values()) {
    const list = `${routes.size} route${routes.size === 1 ? "" : "s"}: ${[...routes].slice(0, 10).join(", ")}`;
    if (sink) sink.description = `${sink.description} This file serves ${list}.`;
    else finding.description = routes.size > 1 ? `Detected in ${filePath}, which serves ${list}. The pattern matches the file, not one route.` : `Detected in ${filePath}`;
  }

  // Check: more public than admin routes is a smell
  const pub = (result.boundaries.public || []).length;
  const adm = (result.boundaries.adminAuth || []).length;
  if (pub > adm && adm > 0) {
    result.findings.push({
      severity: "info",
      title: `More public routes (${pub}) than admin routes (${adm})`,
      description: "Review if all public endpoints should truly be unauthenticated",
      category: "auth",
      source: "trust-boundary",
    });
  }

  // Route analysis and risky-pattern detection ran (this point is only reached
  // when an API surface was found; the no-routes paths return earlier).
  result.executedProbes.push("trust-boundary", "risky-patterns");

  return finish();
}
