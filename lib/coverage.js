/**
 * Coverage ledger for a repo scan: what each check family read, and what it
 * did not read and why.
 *
 * A clean report only means something next to a list of what was looked at.
 * The ledger walks the repo once (no file contents are read, only names and
 * sizes) and asks each family's own file filter whether it read the file:
 *
 * - secrets:      lib/whitebox/secrets.js (isSecretScanTarget, isSecretSkipDir,
 *                 isVirtualenv, MAX_SCAN_BYTES) plus the folders git ignores
 * - routes:       route discovery plus the trust-boundary and risky-pattern
 *                 checks over the discovered routes (src/scan-repo.js)
 * - runtime-pins: lib/advisories/evidence.js (isRuntimePinFile)
 * - code-sinks:   lib/whitebox/code-sinks.js (isSinkSkipDir, sinkFileStatus)
 * - supabase:     lib/whitebox/supabase.js: the SQL under supabase/migrations
 *                 and supabase/schemas (listed only when a repo has some)
 *
 * Source files that no code analysis read are the scan's blind spots. They are
 * listed (capped) so a reader, or a later model pass, knows where rules did not
 * look. Same repo and result in, same ledger out.
 */
import { readdirSync, lstatSync, existsSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { isSecretScanTarget, isSecretSkipDir, isRootOutputDir, isVirtualenv, MAX_SCAN_BYTES } from "./whitebox/secrets.js";
import { isRuntimePinFile, RUNTIME_PIN_SKIP_DIRS } from "./advisories/evidence.js";
import { isSinkSkipDir, isSinkLateDir, sinkFileStatus, SINK_MAX_FILES } from "./whitebox/code-sinks.js";
import { readRepoFile } from "./fs-safe.js";
import { MAX_SQL_BYTES } from "./whitebox/supabase.js";
import { isFileRoute } from "./whitebox/file-routes.js";

export const COVERAGE_SCHEMA = "penthera.coverage/1";

// Folders no family reads: dependencies, framework output, virtualenvs. Counted, not walked.
const EXCLUDED_DIRS = new Set([
  "node_modules", ".next", ".security-results",
  "venv", ".venv", "site-packages", "__pycache__", ".tox", ".nox",
]);
// Build output, coverage, vendored code and reports (isRootOutputDir): the
// secret scan reads them, every rule below the repo root and only the
// fixed-shape rules at the root, and skips them when git ignores them. The
// other families do not count them, as before.
export const MAX_FILES = 50_000;
const MAX_LISTED = 200;
const RUNTIME_PIN_MAX_BYTES = 256 * 1024;

// Source languages, by extension. Route analysis reads JS and TS only; the code-sink check also reads Python (E23).
const LANGUAGES = {
  ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
  ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
  ".py": "Python", ".rb": "Ruby", ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".php": "PHP",
  ".cs": "C#", ".rs": "Rust", ".swift": "Swift", ".scala": "Scala", ".ex": "Elixir", ".exs": "Elixir",
  ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++", ".hpp": "C++",
};
// Code no check reads, beside the languages above: named in the verdict, left out of the language table.
const UNREAD_ONLY = {
  ".phtml": "PHP", ".php3": "PHP", ".php4": "PHP", ".php5": "PHP", ".php7": "PHP", ".phps": "PHP", ".phar": "PHP", ".inc": "PHP", ".module": "PHP", ".tpl": "template", ".njk": "Nunjucks", ".mustache": "Mustache",
  ".vue": "Vue", ".svelte": "Svelte", ".astro": "Astro", ".mdx": "MDX", ".coffee": "CoffeeScript",
  ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".fish": "shell", ".ksh": "shell", ".ps1": "PowerShell", ".psm1": "PowerShell", ".bat": "batch", ".cmd": "batch",
  ".jsp": "Java", ".jspx": "Java", ".groovy": "Groovy", ".gradle": "Groovy", ".kts": "Kotlin", ".clj": "Clojure", ".cljs": "Clojure",
  ".pl": "Perl", ".pm": "Perl", ".cgi": "CGI", ".lua": "Lua", ".r": "R", ".jl": "Julia", ".dart": "Dart", ".zig": "Zig", ".nim": "Nim", ".cr": "Crystal",
  ".erl": "Erlang", ".hrl": "Erlang", ".hs": "Haskell", ".ml": "OCaml", ".fs": "F#", ".fsx": "F#", ".vb": "Visual Basic", ".aspx": "ASP.NET", ".ascx": "ASP.NET", ".asp": "ASP", ".cshtml": "C#", ".razor": "C#",
  ".cfm": "ColdFusion", ".cfc": "ColdFusion", ".m": "Objective-C", ".mm": "Objective-C", ".cxx": "C++", ".hh": "C++", ".sol": "Solidity", ".ipynb": "Jupyter", ".pyw": "Python", ".pyx": "Python",
  ".erb": "Ruby", ".rake": "Ruby", ".ejs": "EJS", ".hbs": "Handlebars", ".pug": "Pug", ".twig": "Twig", ".jinja": "Jinja", ".j2": "Jinja", ".liquid": "Liquid", ".heex": "Elixir",
};
const HTML = /\.(?:x?html?|svg)$/i;
// One attribute after `<script`: name, then a value in double, single or no quotes.
const ATTRIBUTE = /[\s/]*(?:([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?)/y;
const MAX_HTML_BYTES = 1024 * 1024;

const ROUTE_LANGUAGES = new Set(["JavaScript", "TypeScript"]);
const FRAMEWORK_ROUTE_DIRS = ["routes", "src/routes", "api", "src/api", "server/routes", "src/server/routes"];
const FRAMEWORK_ENTRY_FILES = new Set(["server.js", "server.ts", "index.js", "index.ts", "app.js", "app.ts", "src/index.ts"]);
const FRAMEWORK_SKIP = new Set(["node_modules", ".git", "dist", "build", ".next", "coverage", "vendor"]);

export const REASONS = {
  "too-large": "over the size limit",
  "skipped-folder": "in a folder the secret scan skips (a virtualenv, a tool cache or a folder git ignores)",
  "type-not-read": "file type not read",
  "no-api-surface": "no API routes found, so route analysis did not run",
  "outside-route-folders": "not in a route folder or server entry file",
  "not-a-route": "not a route file",
  "language-not-supported": "language not supported by route analysis",
  "sink-file-cap": "past the eval and exec check's 5,000-file limit",
  "sink-skipped-folder": "in a folder the eval and exec check skips (tests, scripts, static assets, build output or a folder git ignores)",
  "not-read": "could not be read (a link, a FIFO, or past a cap)",
  "settings-file-cap": "past the settings check's 5,000-file limit",
  refused: "refused (a link out of the project, a device or a FIFO)",
  unreadable: "could not be read",
};

const FAMILIES = [
  { id: "secrets", label: "Secret scan" },
  { id: "routes", label: "Route and code-pattern analysis" },
  { id: "runtime-pins", label: "Runtime versions vs advisories" },
  { id: "code-sinks", label: "eval, vm and exec sinks" },
  // The fix planner's static checks (lib/fix probeRepoDetailed), run by every repo scan.
  { id: "app-settings", label: "Headers, cookies, CORS and login rate limits" },
  { id: "supabase", label: "Supabase migrations (row-level security)" },
];
const SUPABASE_SQL = /(?:^|\/)supabase\/(?:migrations|schemas)\/.+\.sql$/i;

/**
 * Families a repo scan does not run; each has its own command. `files` spots a
 * repo that has some. `config` are the ones that check would act on, and `read`
 * the places it opens when it runs at the root (lib/agents/discover.js): any
 * other is a project inside the project, and a run at the root does not cover it.
 */
const DEP_FILES = /(?:^|\/)(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|uv\.lock|poetry\.lock|pdm\.lock|Pipfile(?:\.lock)?|pyproject\.toml|requirements[^/]*\.txt)$/i;
const AGENT_DIR = String.raw`\.(?:claude|cursor|codex|gemini|agents|windsurf|roo|vscode)`;
// On a disk that ignores case `.Claude` is `.claude`, so names match without case. A page about agents is no config.
const DOCS_PAGE = /(?:^|\/)docs?\/(?:.*\/)?(?:agents|gemini|claude|skill)\.md$/;
const AGENT_LINK = new RegExp(String.raw`/${AGENT_DIR}(?:/|$)|/(?:skills|plugins)$`, "i");
const NOT_RUN = [
  { id: "deps", label: "Dependency behaviour", command: "penthera deps <path>", files: DEP_FILES, config: DEP_FILES, read: /^[^/]+$/ },
  {
    id: "agents", label: "AI agent config", command: "penthera agents <path>",
    files: /(?:^|\/)(?:\.claude|\.cursor|\.codex|\.gemini|\.agents|\.windsurf|\.claude-plugin)\/|(?:^|\/)(?:\.mcp\.json|mcp\.json|CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md)$/i,
    config: new RegExp(String.raw`(?:^|/)(?:${AGENT_DIR}/(?:settings(?:\.local)?\.json|mcp\.json|hooks\.json|config\.toml|tasks\.json)|${AGENT_DIR}/(?:commands|agents|rules)/.+\.(?:mdc?|markdown|txt|toml)|\.windsurf/.+|hooks/hooks\.json|\.claude-plugin/[^/]+\.json|\.mcp\.json|CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md)$`, "i"),
    read: new RegExp("^(?:" + [
      String.raw`(?:CLAUDE(?:\.local)?|AGENTS|GEMINI|SKILL)\.md`, String.raw`\.mcp\.json`, String.raw`\.(?:cursor|windsurf)rules`,
      String.raw`\.claude/(?:settings(?:\.local)?\.json|CLAUDE\.md)`, String.raw`\.(?:cursor|vscode|roo)/mcp\.json`, String.raw`\.gemini/settings\.json`, String.raw`\.vscode/(?:settings|tasks)\.json`,
      // Every Markdown file in these folders is read as instructions, however deep.
      String.raw`\.claude/(?:commands|agents)/(?!.*/${AGENT_DIR}/).+`, String.raw`\.cursor/rules/(?!.*/${AGENT_DIR}/).+`,
      String.raw`\.github/(?:copilot-instructions\.md|instructions/.+\.md)`,
      // A skill is its whole folder, but settings inside it are only text there.
      String.raw`(?:plugins/[^/]+/)?(?:\.(?:claude|cursor|agents|codex)/)?skills/.+\.md`,
      String.raw`(?:plugins/[^/]+/)?(?:\.claude-plugin/(?:plugin|marketplace)\.json|hooks/hooks\.json)`, String.raw`plugins/[^/]+/(?:\.mcp\.json|(?:commands|agents)/.+\.md)`,
      // Listed by the agent check itself as config no rule reads (NOT_READ_REPO).
      String.raw`\.codex/config\.toml`, String.raw`\.cursor/hooks\.json`, String.raw`\.windsurf/.+`,
    ].join("|") + ")$", "i"),
  },
];
const MAX_UNREAD_NAMED = 3;

function languageOf(name) {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? LANGUAGES[name.slice(dot).toLowerCase()] || null : null;
}

/** The language of code no check reads, by name only, or null. HTML counts when it has a script in it. */
function unreadLanguageOf(name, full) {
  const dot = name.lastIndexOf(".");
  const known = dot > 0 ? UNREAD_ONLY[name.slice(dot).toLowerCase()] : null;
  if (known) return known;
  if (HTML.test(name)) return hasInlineScript(full) ? (/svg$/i.test(name) ? "SVG" : "HTML") : null;
  // `bin/deploy` with no extension: a script says so in its first two bytes.
  if (dot > 0) return null;
  try { return readRepoFile(full, { head: 2 }) === "#!" ? "script" : null; } catch { return null; }
}

/**
 * A page with code of its own: a script tag that is not just a link to a file or
 * a data block, an event handler, or a javascript: link. Reads attributes with
 * their quotes, so `title=" src="` is no src. A page it cannot read counts as code.
 */
function hasInlineScript(full) {
  let buf;
  try { buf = readRepoFile(full, { maxBytes: MAX_HTML_BYTES, encoding: null }); } catch { return true; }
  if (buf.includes(0)) return true; // UTF-16, or no page at all
  const html = buf.toString("utf-8").toLowerCase();
  if (/[\s"'/]on[a-z]{3,40}\s{0,200}=/.test(html) || /javascript:/.test(html)) return true;
  for (let at = html.indexOf("<script"); at !== -1; at = html.indexOf("<script", at)) {
    const attrs = new Map();
    let i = at + "<script".length;
    ATTRIBUTE.lastIndex = i;
    for (let m; (m = ATTRIBUTE.exec(html)) && m.index === i && m[0]; ATTRIBUTE.lastIndex = i) {
      i = ATTRIBUTE.lastIndex;
      if (m[1] && !attrs.has(m[1])) attrs.set(m[1], (m[2] ?? m[3] ?? m[4] ?? "").trim());
    }
    const open = html.indexOf(">", i);
    if (open === -1) return true; // broken: say it was not read
    const data = /^(?:application\/(?:ld\+)?json|importmap|speculationrules)$/.test(attrs.get("type") || "");
    // After a linked script, go on right behind the tag: it may sit in a comment. Looking
    // for its closing tag here would search the rest of the page once for every tag.
    if (!data && attrs.has("src")) { at = open; continue; }
    const end = html.indexOf("</script", open);
    if (!data && html.slice(open + 1, end === -1 ? undefined : end).trim()) return true;
    if (end === -1) return false;
    at = end;
  }
  return false;
}

/**
 * Every regular file under root: { rel, name, depth, size, secretSkip }. Same
 * skips as the scanners: no symlinks, no nested repos. secretSkip marks a file
 * in a folder the secret scan does not enter; `ignoredDirs` are the absolute
 * paths of the folders git ignores (gitIgnored().dirs), if known.
 */
function walk(root, ignoredDirs = new Set()) {
  const files = [];
  const excludedDirs = new Set();
  const rootOutputDirs = new Set();
  const links = [];
  const repos = [];
  let truncated = false;
  // nested: the build output or vendored folder below the root that holds this one (`src/vendor`), or null.
  const visit = (dir, depth, secretSkip, sinkSkip, outputDir = false, nested = null, late = false) => {
    if (truncated) return;
    if (dir !== root && existsSync(join(dir, ".git"))) {
      if (!secretSkip) repos.push(relative(root, dir).split(sep).join("/"));
      return;
    }
    let entries;
    try { entries = readdirSync(dir); } catch { return; }
    for (const name of entries.sort()) {
      if (name === ".git") continue;
      const full = join(dir, name);
      let st;
      try { st = lstatSync(full); } catch { continue; }
      if (st.isSymbolicLink()) {
        if (!secretSkip) links.push(relative(root, full).split(sep).join("/"));
        continue;
      }
      if (st.isDirectory()) {
        if (EXCLUDED_DIRS.has(name)) { excludedDirs.add(name); continue; }
        const output = isRootOutputDir(name);
        const skip = secretSkip || isSecretSkipDir(name) || ignoredDirs.has(full) || isVirtualenv(full, root);
        if (output && depth === 0 && !skip) rootOutputDirs.add(name);
        const sinkOff = isSinkSkipDir(name, full, ignoredDirs);
        const below = nested || (output && sinkOff && depth > 0 && !outputDir && !sinkSkip && !skip ? relative(root, full).split(sep).join("/") : null);
        visit(full, depth + 1, skip, sinkSkip || sinkOff, outputDir || output, below, late || isSinkLateDir(name, dir));
      } else if (st.isFile()) {
        if (files.length >= MAX_FILES) { truncated = true; return; }
        files.push({ rel: relative(root, full).split(sep).join("/"), name, depth, size: st.size, secretSkip, sinkSkip, outputDir, nested: secretSkip ? null : nested, late });
      }
    }
  };
  visit(root, 0, false, false);
  return { files, links, repos, excludedDirs: [...excludedDirs].sort(), rootOutputDirs: [...rootOutputDirs].sort(), truncated };
}

/** Repo-relative paths the route analysis read, and whether it ran at all. */
function routeReads(root, result) {
  const surface = result?.attackSurface || [];
  if (!surface.length) return { ran: false, read: new Set(), mode: null };
  if (result.apiRoot) {
    // Next.js: route.js / route.ts under the API root; filePath is relative to apiRoot/../..
    const base = result.routeFilesFrom || resolve(result.apiRoot, "..", "..");
    const read = new Set(surface.map((r) => relative(root, resolve(base, r.filePath)).split(sep).join("/")));
    return { ran: true, read, mode: "next" };
  }
  // Express / Hono / Fastify: every JS file in the route folders plus the server entry files
  // was read. Routes named by their file (pages/api, SvelteKit) are read one by one.
  return { ran: true, read: new Set(surface.filter(isFileRoute).map((r) => r.filePath)), mode: "framework" };
}

function frameworkReads(rel) {
  if (FRAMEWORK_ENTRY_FILES.has(rel)) return true;
  if (!/\.(js|ts|mjs|cjs)$/.test(rel)) return false;
  const inDir = FRAMEWORK_ROUTE_DIRS.find((d) => rel.startsWith(d + "/"));
  if (!inDir) return false;
  return !rel.slice(inDir.length + 1).split("/").slice(0, -1).some((d) => FRAMEWORK_SKIP.has(d));
}

/**
 * Per-file coverage: Map of repo-relative path → { language, secrets, routes, runtimePins }.
 * Each family value is "examined", a REASONS key, or null when the family does not apply.
 * `codeSinks` is null when the scan did not run the eval and exec check.
 * @param {string} repoPath
 * @param {object} result - the scanRepo result (attackSurface, apiRoot)
 */
export function fileCoverage(repoPath, result, { ignored = null, settings = result?.settingsCoverage || null } = {}) {
  const root = resolve(repoPath);
  const { files, excludedDirs, rootOutputDirs, truncated, repos } = walk(root, new Set([...(ignored?.dirs || [])].map((d) => resolve(d))));
  const routes = routeReads(root, result);
  const sinksRan = (result?.executedProbes || []).includes("code-sinks");
  const supabaseRan = (result?.executedProbes || []).includes("supabase");
  const supabaseRead = new Set(result?.supabase?.read || []);
  const settingsRead = settings ? new Set(settings.examined) : null;
  // Files a check named as not read: a version file among them was not examined.
  const notRead = new Set((result?.incomplete || []).map((x) => x.file));
  const map = new Map();
  // The sink check has one file limit for own code and one for generated output.
  let ownSinkFiles = 0;
  let lateSinkFiles = 0;
  // Code in `src/vendor/`, `app/dist/`: only the secret scan read it, so the verdict names the folder.
  const unreadOutput = new Set();
  const minifiedSet = new Set(result?.sinkMinified || []);
  for (const f of files) {
    const language = f.outputDir ? null : languageOf(f.name);
    const secrets = f.secretSkip ? "skipped-folder"
      : isSecretScanTarget(f.rel) ? (f.size > MAX_SCAN_BYTES ? "too-large" : "examined") : "type-not-read";
    const pinFolders = f.rel.split("/").slice(0, -1);
    const runtimePins = !f.outputDir && isRuntimePinFile(f.name, f.depth) && !pinFolders.some((d) => RUNTIME_PIN_SKIP_DIRS.has(d))
      ? (f.size > RUNTIME_PIN_MAX_BYTES ? "too-large" : notRead.has(f.rel) ? "unreadable" : "examined")
      : null;
    let routeStatus = null;
    if (language) {
      if (!ROUTE_LANGUAGES.has(language)) routeStatus = "language-not-supported";
      else if (!routes.ran) routeStatus = "no-api-surface";
      else if (routes.mode === "next") routeStatus = routes.read.has(f.rel) ? "examined" : "not-a-route";
      else routeStatus = routes.read.has(f.rel) || frameworkReads(f.rel) ? "examined" : "outside-route-folders";
    }
    const sinkStatus = sinksRan && !f.outputDir ? sinkFileStatus(f.name, f.size) : null;
    let codeSinks = sinkStatus && f.sinkSkip ? "sink-skipped-folder" : sinkStatus;
    if (codeSinks === "examined" && (f.late ? ++lateSinkFiles : ++ownSinkFiles) > SINK_MAX_FILES) codeSinks = "sink-file-cap";
    // Minified files are checked like any other (Red Team E23); they are only noted.
    const minified = codeSinks === "examined" && minifiedSet.has(f.rel);
    // Examined only if the Supabase check says it read the file; a refused one (a link, a FIFO) is "not-read".
    const supabase = !SUPABASE_SQL.test(f.rel) || f.secretSkip ? null
      : f.size > MAX_SQL_BYTES ? "too-large"
      : !supabaseRan || supabaseRead.has(f.rel) ? "examined" : "not-read";
    const appSettings = settingsRead?.has(f.rel) ? "examined" : null;
    if (f.nested && !(routes.mode === "next" && routes.read.has(f.rel)) && (languageOf(f.name) || unreadLanguageOf(f.name, join(root, f.rel)))) unreadOutput.add(f.nested);
    const unreadLanguage = f.outputDir || f.secretSkip || language ? null : unreadLanguageOf(f.name, join(root, f.rel));
    map.set(f.rel, { language, size: f.size, secrets, routes: routeStatus, runtimePins, codeSinks, appSettings, supabase, ...(unreadLanguage ? { unreadLanguage } : {}), ...(minified ? { minified: true } : {}) });
  }
  return { files: map, repos, excludedDirs, rootOutputDirs, unreadOutput: [...unreadOutput].sort(), truncated, routesRan: routes.ran, sinksRan, settingsRan: Boolean(settings), supabaseRan };
}

/**
 * The ledger for a repo scan result, as stored in the JSON report.
 * @param {string} repoPath
 * @param {object} result - the scanRepo result
 */
export function buildCoverage(repoPath, result, { ignored = null, settings = result?.settingsCoverage || null } = {}) {
  const { files, repos, excludedDirs, rootOutputDirs, unreadOutput, truncated, routesRan, sinksRan, settingsRan, supabaseRan } = fileCoverage(repoPath, result, { ignored, settings });
  const keyOf = { secrets: "secrets", routes: "routes", "runtime-pins": "runtimePins", "code-sinks": "codeSinks", "app-settings": "appSettings", supabase: "supabase" };
  const ranOf = { routes: routesRan, "code-sinks": sinksRan, "app-settings": settingsRan, supabase: supabaseRan };
  // The Supabase family is listed only in a repo with migrations: elsewhere it has nothing to say.
  const hasSql = [...files.values()].some((e) => e.supabase);
  const families = FAMILIES.filter(({ id }) => (id !== "app-settings" || settingsRan) && (id !== "supabase" || hasSql)).map(({ id, label }) => {
    const skipped = {};
    let examined = 0;
    let minified = 0;
    for (const entry of files.values()) {
      const s = entry[keyOf[id]];
      if (s === "examined") { examined++; if (id === "code-sinks" && entry.minified) minified++; }
      else if (s) skipped[s] = (skipped[s] || 0) + 1;
    }
    if (id === "app-settings") {
      // The walk's own counts: files it refused or never reached are not in the per-file map.
      for (const [k, n] of Object.entries(settings.skipped || {})) if (n) skipped[k] = (skipped[k] || 0) + n;
      if (settings.over) skipped["settings-file-cap"] = settings.over;
    }
    const family = { id, label, ran: ranOf[id] ?? true, examined, skipped, ...(minified ? { minified } : {}) };
    // A file that is not a route was still read by the settings check: say so, so a
    // brief does not list it as unread.
    if (id === "routes" && settingsRan) {
      let n = 0;
      for (const e of files.values()) if (e.routes === "not-a-route" && e.appSettings === "examined") n++;
      if (n) family.notRouteReadBySettings = n;
    }
    return family;
  });

  // Code in a language no code check reads (PHP, Go, ...): only the secret scan saw
  // it. The verdict line names it, so "nothing to fix" never covers it by silence.
  const unread = { count: 0, byLanguage: new Map(), paths: [] };
  for (const [rel, e] of files) {
    const unreadLanguage = e.unreadLanguage || (e.routes === "language-not-supported" && !e.codeSinks && e.secrets !== "skipped-folder" ? e.language : null);
    if (!unreadLanguage) continue;
    unread.count++;
    unread.byLanguage.set(unreadLanguage, (unread.byLanguage.get(unreadLanguage) || 0) + 1);
    if (unread.paths.length < MAX_UNREAD_NAMED) unread.paths.push(rel);
  }

  const languages = new Map();
  const blind = [];
  const blindByReason = {};
  for (const [rel, e] of files) {
    if (!e.language) continue;
    const l = languages.get(e.language) || { language: e.language, files: 0, analysed: 0 };
    l.files++;
    if (e.routes === "examined") l.analysed++;
    else {
      blind.push(rel);
      blindByReason[e.routes] = (blindByReason[e.routes] || 0) + 1;
    }
    languages.set(e.language, l);
  }
  const sourceFiles = [...languages.values()].reduce((n, l) => n + l.files, 0);

  return {
    schema: COVERAGE_SCHEMA,
    files: files.size,
    truncated,
    // Folders with a .git of their own (a submodule, a worktree): separate projects, not read.
    nestedRepos: { count: repos.length, paths: repos.slice(0, MAX_LISTED) },
    excludedDirs,
    rootOutputDirs,
    // Build output or vendored folders below the root that hold code no code check read.
    unreadOutput: { count: unreadOutput.length, paths: unreadOutput.slice(0, MAX_LISTED) },
    sourceFiles,
    sourceFilesAnalysed: sourceFiles - blind.length,
    families,
    // `present`: the repo has files that check would read.
    notRun: NOT_RUN.map(({ files: match, config: _config, read: _read, ...n }) => ({ ...n, present: [...files.keys()].some((rel) => match.test(rel)) })),
    unreadCode: {
      count: unread.count,
      languages: [...unread.byLanguage].map(([language, n]) => ({ language, files: n })).sort((a, b) => b.files - a.files || a.language.localeCompare(b.language)),
      paths: unread.paths,
    },
    languages: [...languages.values()].sort((a, b) => b.files - a.files || a.language.localeCompare(b.language)),
    blindSpots: { count: blind.length, byReason: blindByReason, paths: blind.slice(0, MAX_LISTED), listed: Math.min(blind.length, MAX_LISTED) },
  };
}

/**
 * The files in `repoPath` that a check run at the root does not open although it
 * would read them in a project of their own, for `penthera <folder>`: every one, uncut.
 * @returns {{ deps: string[], agents: string[] }}
 */
export function nestedInputs(repoPath, { ignored = null } = {}) {
  const { files, links } = walk(resolve(repoPath), new Set([...(ignored?.dirs || [])].map((d) => resolve(d))));
  // A link is not followed, so what it stands for was not read either: a linked lockfile, or a linked .claude folder.
  const found = [...files.filter((f) => !f.secretSkip).map((f) => f.rel), ...links];
  const linked = new Set(links);
  const out = {};
  for (const { id, config, read } of NOT_RUN) {
    out[id] = found.filter((rel) => !read.test(rel) && !DOCS_PAGE.test(rel) && (config.test(rel) || (id === "agents" && linked.has(rel) && AGENT_LINK.test(rel))));
  }
  return out;
}

/** One line per family and the blind-spot summary, for the terminal and Markdown. */
export function describeCoverage(cov) {
  const lines = [];
  for (const f of cov.families) {
    if (!f.ran) {
      lines.push({ family: f.label, text: f.id === "routes" ? "did not run (no API routes found)" : "did not run" });
      continue;
    }
    const skipped = Object.entries(f.skipped).map(([r, n]) => `${n} ${REASONS[r] || r}`).join(", ");
    lines.push({ family: f.label, text: `${f.examined} file${f.examined === 1 ? "" : "s"} read${skipped ? `; not read: ${skipped}` : ""}` });
  }
  if (cov.rootOutputDirs?.length) lines.push({ family: "Secret scan", text: `only the fixed-shape rules (key prefixes, private keys) in ${cov.rootOutputDirs.map((d) => d + "/").join(", ")} at the repo root; env files and shell scripts there got every rule` });
  return lines;
}
