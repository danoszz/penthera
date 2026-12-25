/**
 * Discover API routes in Express, Hono, and Fastify projects.
 */
import { readdirSync, lstatSync, statSync, realpathSync, existsSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { readRepoFile, isRefused } from "../fs-safe.js";
import { trimEndChars, asName } from "../linear-text.js";
import { codeMatcher, lexJs } from "./js-lex.js";
import { routeAuth } from "./auth-calls.js";
import { EVAL_ANY } from "./sink-names.js";

/** Source and manifest files are read up to 5 MiB, never through a link out, a device or a FIFO. */
const SOURCE_MAX_BYTES = 5 * 1024 * 1024;

/**
 * A file's text, or null when it is absent or refused. A refusal goes into
 * `refused` (a RefusedFileError naming the repo-relative path) for the caller
 * to report.
 */
export function readSource(full, repoPath, refused) {
  try {
    return readRepoFile(full, { root: repoPath, label: relative(repoPath, full).split(sep).join("/"), maxBytes: SOURCE_MAX_BYTES });
  } catch (e) {
    // Absent (gone since the walk): nothing to say. Refused, or any other read
    // error (no permission): named by the caller, and the run is incomplete.
    if (e.code === "ENOENT" || !refused) return null;
    const r = isRefused(e) ? e : notRead(relative(repoPath, full).split(sep).join("/"), e.code || e.message);
    if (!refused.some((x) => x.path === r.path)) refused.push(r);
    return null;
  }
}

const SKIP = new Set(["node_modules", ".git", "dist", "build", ".next", "coverage", "vendor"]);
const CODE_EXT = /\.(js|ts|mjs|cjs)$/;

export const ROUTE_DIRS = ["routes", "src/routes", "api", "src/api", "server/routes", "src/server/routes", "server/src/routes", "server/api", "backend/routes", "backend/src/routes", "api/src/routes"];
/** The file that starts the server: its own routes, and where it mounts the others (`app.use("/api", tools)`). */
export const SERVER_ENTRIES = ["", "src/", "server/", "server/src/", "backend/", "backend/src/", "api/src/"].flatMap((d) => ["server", "index", "app", "main"].flatMap((n) => ["js", "ts", "mjs"].map((e) => `${d}${n}.${e}`)));

// Express / Hono / Fastify route patterns. A registration passes a handler
// after the path, so the path must be followed by a comma: `map.get("/x")`
// and `params.delete("/x")` are lookups, not routes.
const ROUTE_RES = [
  /(?:app|router|server|api|hono)\.(get|post|put|patch|delete|options)\s*\(\s*['"`]([^'"`]+)['"`]\s*,/gi,
  /fastify\.(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]\s*,/gi,
  /\.(get|post|put|patch|delete)\s*\(\s*['"`](\/[^'"`]+)['"`]\s*,/gi,
  /method:\s*['"](GET|POST|PUT|PATCH|DELETE)['"]\s*,\s*url:\s*['"`]([^'"`]+)['"`]/gi,
];

/**
 * A shell exec: bare exec/execSync (destructured from child_process), a
 * child_process, cp or shelljs receiver, spawn, or execSync anywhere. Any other
 * `.exec(` is a method call, usually RegExp.prototype.exec, and not a shell.
 */
// A sink's name followed by its `(`, a `/` that may open a comment
// (`exec/**/(`, `eval//…\r(`), or the other ways JS calls it: `eval?.(`,
// `(0, eval)(`, `eval.call(`. No comment is parsed, so none can hide a call and
// none can make the scan slow (blind review, 12 Nov). Fails closed: `eval / 2`
// counts too, which costs noise, never a missed sink. A bare alias
// (`const e = eval`) is a known limit.
const CALL_NEXT = String.raw`(?=\s*[(/?.)])`;
export const SHELL_EXEC_RE = new RegExp(String.raw`(?<![\w.$])exec(?:Sync)?${CALL_NEXT}|\b(?:child_process|childProcess|cp|shell)\.exec\w*${CALL_NEXT}|require\(\s*['"](?:node:)?child_process['"]\s*\)\.exec\w*${CALL_NEXT}|(?<![\w$])spawn${CALL_NEXT}|(?<![\w$])execSync(?![\w$])`);

/**
 * A session check by name, for the route records. `getSession` counts, except
 * Supabase's `auth.getSession()`: it reads the session from the cookie without
 * asking the auth server, so on the server it proves nothing. Supabase's
 * `auth.getUser()` and `auth.getClaims()` verify it, and count. Linear: the
 * lookbehind runs only where `getSession` matched, over one whitespace run.
 */
export const SESSION_CHECK_RE = /getSession(?<!(?<![\w$])auth!?['"`]?[)\]]?\s*\??\.\s*getSession)|(?<![\w$])auth\??\s*\.\s*(?:getUser|getClaims)\s*\(/;

// The route RISK patterns; the serious ones are matched on raw text (riskPatterns), the low hints through codeMatcher in attack-surface.js.
export const RISK_RE = {
  errorLeak: /err\.message|error\.message/g,
  corsWildcard: /origin\s*\|\|\s*"\*"/g,
  jsonParse: /JSON\.parse/g,
  dotCatch: /\.catch/g,
  // A name boundary: `retrieval(` and `respawn(` are other names (Mythos B1, B2); `window.eval(` counts.
  // The shared table (sink-names.js): eval, `Function(`, `new Function(` and vm's runners (Mythos A6).
  eval: new RegExp(EVAL_ANY, "g"),
  innerHTML: /innerHTML/g,
  shell: new RegExp(SHELL_EXEC_RE.source, "g"),
};

/**
 * Code files under `dir`. Nested repos and worktrees are separate projects. A
 * code file is returned whatever it is: readSource (readRepoFile with the repo
 * as root) follows a link that stays in the project and refuses a link out or
 * a FIFO, so the scan names it and is incomplete. A broken link, and a linked
 * folder that leaves the project, go to `unread`; a linked folder inside it is
 * walked once (routes -> / would walk the disk). The top folder is never a link.
 */
/** A file the walk found but cannot read, shaped like a refusal (path, reason, message). */
export const notRead = (path, reason) => ({ path, reason, message: `${path} was not read: ${reason}`, code: "EREFUSED" });

export function walkCodeFiles(dir, files = [], root = dir, unread = null, seen = new Set(), project = root, { skip = SKIP, ext = CODE_EXT } = {}) {
  let top;
  try { top = lstatSync(dir); } catch { return files; }
  if ((dir === root && !top.isDirectory()) || (dir !== root && existsSync(join(dir, ".git")))) return files;
  let realRoot = project;
  try { realRoot = realpathSync(project); } catch { /* keep as given */ }
  try { seen.add(realpathSync(dir)); } catch { /* keep going */ }
  let entries;
  try { entries = readdirSync(dir); } catch (e) { unread?.push(notRead(dir, `the folder could not be listed (${e.code || e.message})`)); return files; }
  for (const entry of entries) {
    if (skip.has(entry)) continue;
    const full = join(dir, entry);
    let st;
    try { st = lstatSync(full); } catch { continue; }
    if (st.isSymbolicLink()) {
      let target = null;
      try { target = realpathSync(full); } catch { /* broken */ }
      if (!target) { if (ext.test(entry)) unread?.push(notRead(full, "it is a link to nothing")); continue; }
      let tst;
      try { tst = statSync(full); } catch { continue; }
      if (tst.isDirectory()) {
        if (!unread) continue; // the old walk: linked folders are not followed
        if (target !== realRoot && !target.startsWith(realRoot + sep)) { unread.push(notRead(full, "it is a linked folder outside the project")); continue; }
        if (!seen.has(target)) walkCodeFiles(full, files, root, unread, seen, project, { skip, ext });
      } else if (ext.test(entry)) {
        files.push(full);
      }
    } else if (st.isDirectory()) {
      walkCodeFiles(full, files, root, unread, seen, project, { skip, ext });
    } else if (ext.test(entry)) {
      files.push(full); // a regular file, or a FIFO readSource refuses: named, never silent
    }
  }
  return files;
}

function extractRoutesFromSource(source, filePath, repoPath) {
  const routes = [];
  const seen = new Set();
  // Read once per file, not once per route.
  let risk = null;
  const fileRisk = () => {
    if (risk) return risk;
    return (risk = { patterns: riskPatterns(source) });
  };

  for (const re of ROUTE_RES) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(source)) !== null) {
      const method = m[1].toUpperCase();
      let path = m[2];
      if (!path.startsWith("/")) path = `/${path}`;
      const key = `${method}:${path}`;
      if (seen.has(key)) continue;
      seen.add(key);

      routes.push({
        url: path,
        filePath: relative(repoPath, filePath),
        methods: [method],
        auth: classifyAuth(source),
        inputs: [],
        externalCalls: [],
        securityPatterns: [...fileRisk().patterns],
        hasParams: path.includes(":") || path.includes("*"),
        framework: detectFramework(source),
        sourceLength: source.length,
      });
    }
  }

  return routes;
}

export function detectFramework(source) {
  if (/from\s+['"]hono['"]|new Hono/.test(source)) return "hono";
  if (/from\s+['"]fastify['"]|fastify\(/.test(source)) return "fastify";
  if (/from\s+['"]express['"]|require\s*\(\s*['"]express['"]\)/.test(source)) return "express";
  return "node";
}

function classifyAuth(source) {
  const auth = [];
  // The shared auth reader on lexed code (Mythos B6).
  const { admin, user } = routeAuth(source, lexJs);
  if (admin) auth.push("admin");
  else if (user) auth.push("user");
  if (/CRON_SECRET|verifyCron/.test(source)) auth.push("cron");
  if (auth.length === 0) auth.push("public");
  return auth;
}

const MOUNT_RE = /\.(?:use|route)\s*\(\s*['"`](\/[^'"`]*)['"`]\s*,\s*(?:require\(\s*['"`](\.[^'"`]+)['"`]\s*\)|(\w+))/g;
const IMPORT_RES = [
  /import\s+(\w+)\s+from\s+['"`](\.[^'"`]+)['"`]/g,
  /(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"`](\.[^'"`]+)['"`]\s*\)/g,
];

const NAMED_IMPORT_RE = /import\s+(?:\w+\s*,\s*)?\{([^{}]{1,2048})\}\s+from\s+['"`](\.[^'"`]+)['"`]/g;

/** The file an import names: `./tools.js` may be tools.ts on disk, `./tools` may be tools/index.js. */
function resolveLocal(from, spec) {
  const base = resolve(dirname(from), spec);
  const bare = base.replace(/\.[cm]?[jt]s$/, "");
  return [base, ...[".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts"].map((e) => bare + e)].find((f) => CODE_EXT.test(f) && existsSync(f)) || null;
}

/** Routers a file mounts: `app.use("/api", tools)`, Hono's `app.route("/api", tools)`, each as [router file, prefix, mounting file]. */
function findMounts(source, file) {
  const imports = new Map();
  for (const re of IMPORT_RES) for (const m of source.matchAll(re)) imports.set(m[1], m[2]);
  for (const m of source.matchAll(NAMED_IMPORT_RE)) {
    for (const name of m[1].split(",")) imports.set(asName(name, "last"), m[2]);
  }
  const mounts = [];
  for (const m of source.matchAll(MOUNT_RE)) {
    const spec = m[2] || imports.get(m[3]);
    const target = spec && resolveLocal(file, spec);
    if (target) mounts.push([target, trimEndChars(m[1], "/"), resolve(file)]);
  }
  return mounts;
}

/** The full path of a route, with the prefixes of every router above it. */
function withMounts(route, file, mounts) {
  let url = route;
  const seen = new Set();
  for (let at = mounts.get(file); at && !seen.has(at.parent); at = mounts.get(at.parent)) {
    seen.add(at.parent);
    url = at.prefix + (url === "/" ? "" : url);
  }
  return url || "/";
}

/**
 * The RISK patterns both route readers share, for the serious sinks (eval,
 * innerHTML, exec and spawn). A superset of two views (bypass checklist rows
 * 16 and 18): the raw text, so a lexer trick that fakes a comment can't hide a
 * call (Vercel 01M77P03MJR568HXT0BKQZ1ZTE), and the code with comments blanked,
 * so a comment padded into a call (`eval/* x *\/(`) can't split it. A word in a
 * real comment costs only noise.
 */
const rawHas = (re, source) => new RegExp(re.source, re.flags.replace("g", "")).test(source);
export function riskPatterns(source, matcher = codeMatcher(source)) {
  const has = (re) => rawHas(re, source) || matcher.has(re);
  const patterns = [];
  if (has(RISK_RE.eval)) patterns.push("RISK:eval");
  if (has(RISK_RE.innerHTML)) patterns.push("RISK:innerHTML");
  if (has(RISK_RE.shell)) patterns.push("RISK:command-injection");
  return patterns;
}

/**
 * @param {string} repoPath
 * @param {{ refused?: Error[] }} [opts] - refused: collects the files that
 *   were not read (a link out of the repo, a device, a FIFO, too large)
 * @returns {object[]} routes in attack-surface shape
 */
export function discoverFrameworkRoutes(repoPath, { refused = [] } = {}) {
  const all = [];
  const seen = new Set();
  const mounts = new Map(); // router file -> { prefix, parent }
  const noteMounts = (source, file) => {
    for (const [target, prefix, parent] of findMounts(source, file)) {
      if (!mounts.has(target)) mounts.set(target, { prefix, parent });
    }
  };

  const scanFiles = (dir) => {
    const unread = [];
    const found = walkCodeFiles(dir, [], dir, unread, new Set(), repoPath);
    for (const u of unread) if (!refused.some((r) => r.path === u.path)) refused.push(u);
    for (const file of found) {
      const source = readSource(file, repoPath, refused);
      if (source == null) continue;
      if (!/(express|hono|fastify|Router|\.get\s*\(|\.post\s*\()/i.test(source)) continue;
      noteMounts(source, file);

      for (const route of extractRoutesFromSource(source, file, repoPath)) {
        const key = `${route.methods[0]}:${route.url}:${route.filePath}`;
        if (seen.has(key)) continue;
        seen.add(key);
        all.push(route);
      }
    }
  };

  for (const dir of ROUTE_DIRS) {
    scanFiles(join(repoPath, dir));
  }

  // Also scan top-level server entry files
  for (const entry of SERVER_ENTRIES) {
    const full = join(repoPath, entry);
    const source = readSource(full, repoPath, refused);
    if (source == null) continue;
    // `api.get("/users")` in a browser app's src/main.ts is a call, not a route.
    if (entry.includes("/") && entry !== "src/index.ts" && detectFramework(source) === "node") continue;
    noteMounts(source, full);
    for (const route of extractRoutesFromSource(source, full, repoPath)) {
      const key = `${route.methods[0]}:${route.url}:${route.filePath}`;
      if (seen.has(key)) continue;
      seen.add(key);
      all.push(route);
    }
  }

  for (const route of all) {
    route.url = withMounts(route.url, resolve(repoPath, route.filePath), mounts);
    route.hasParams = route.url.includes(":") || route.url.includes("*");
  }
  return all.sort((a, b) => a.url.localeCompare(b.url));
}

// Web frameworks by manifest dependency, most specific first (Next.js ships React,
// SvelteKit ships Vite). Python names are matched in requirements/pyproject text.
const NPM_FRAMEWORKS = [
  ["next", "Next.js"], ["nuxt", "Nuxt"], ["@remix-run/node", "Remix"], ["@sveltejs/kit", "SvelteKit"],
  ["astro", "Astro"], ["@nestjs/core", "NestJS"], ["hono", "Hono"], ["fastify", "Fastify"],
  ["express", "Express"], ["koa", "Koa"], ["vite", "Vite"],
];
const PY_FRAMEWORKS = [["django", "Django"], ["fastapi", "FastAPI"], ["flask", "Flask"]];
const SOURCE_NAMES = { express: "Express", hono: "Hono", fastify: "Fastify" };

/**
 * Name the project's web framework from its manifests, offline. Falls back to
 * detectFramework() on the server entry files.
 * @param {string} repoPath
 * @param {{ refused?: Error[] }} [opts] - refused: collects the files that were not read
 * @returns {string|null} e.g. "Next.js", "Express", "FastAPI"
 */
export function detectProjectFramework(repoPath, { refused = [] } = {}) {
  try {
    const pkg = JSON.parse(readSource(join(repoPath, "package.json"), repoPath, refused) ?? "null");
    const deps = { ...pkg?.dependencies, ...pkg?.devDependencies };
    for (const [dep, name] of NPM_FRAMEWORKS) if (deps[dep]) return name;
  } catch { /* unparseable package.json */ }
  let py = "";
  for (const f of ["requirements.txt", "pyproject.toml", "Pipfile"]) {
    py += (readSource(join(repoPath, f), repoPath, refused) ?? "").toLowerCase() + "\n";
  }
  for (const [dep, name] of PY_FRAMEWORKS) if (new RegExp(`(^|[^a-z0-9_-])${dep}([^a-z0-9_-]|$)`, "m").test(py)) return name;
  for (const entry of SERVER_ENTRIES) {
    const source = readSource(join(repoPath, entry), repoPath, refused);
    const name = source == null ? null : SOURCE_NAMES[detectFramework(source)];
    if (name) return name;
  }
  return null;
}
