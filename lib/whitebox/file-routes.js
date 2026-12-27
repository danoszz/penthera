/**
 * Routes named by their file, outside the Next.js App Router: the Next.js
 * Pages Router (`pages/api/users/[id].ts`) and SvelteKit (`+server.ts`, and the
 * form actions and load functions of `+page.server.ts`). Their folder is the URL.
 *
 * Without this a project of either kind had no routes, so the route checks did
 * not run (public benchmark, 25 Dec 2026).
 */
import { existsSync, realpathSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { routeRecord } from "../attack-surface.js";
import { notRead, readSource, walkCodeFiles } from "./frameworks.js";
import { codeMatcher } from "./js-lex.js";
import { readRepoFile } from "../fs-safe.js";

const PAGES_API = ["pages/api", "src/pages/api"];
const SVELTE_ROUTES = "src/routes";
const SVELTE_FILE = /^\+(?:server|(?:page|layout)\.server)\.[jt]s$/;
/** Next.js serves every code file in pages/api, tests too, but not a types file. */
const PAGES_FILE = /(?<!\.d)\.[jt]sx?$/;
/** A folder is a URL here, so `pages/api/vendor` is a route. Only installed and built code is not. */
const WALK = { skip: new Set(["node_modules", ".git", ".next", ".svelte-kit"]), ext: /\.[jt]sx?$/ };
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/** `[id]`, `[...rest]`, `[[opt]]`, `[[...rest]]` and SvelteKit's `[id=matcher]` as `:id` and `:rest*`. */
function segment(s) {
  const m = /^\[{1,2}(\.\.\.)?([^[\]=]+)(?:=[^[\]]*)?\]{1,2}$/.exec(s);
  return m ? `:${m[2]}${m[1] ? "*" : ""}` : s;
}

const url = (parts) => `/${parts.map(segment).join("/")}`;

/**
 * False only when package.json says the project is something else: a Vite app's
 * `src/pages/api/index.tsx` is a page about an API, not a route. Astro serves
 * `src/pages/api` too. With no package.json, or one that can't be read, it is read.
 */
function servesPagesApi(repoPath) {
  try {
    const pkg = JSON.parse(readRepoFile(join(repoPath, "package.json"), { root: repoPath }));
    const names = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies, ...pkg.peerDependencies });
    return names.includes("next") || names.includes("astro") || ["js", "mjs", "cjs", "ts", "mts"].some((e) => existsSync(join(repoPath, `next.config.${e}`)));
  } catch { return true; }
}

/** A Pages Router handler answers every method, unless its code names the ones it takes. */
function pagesMethods(source) {
  const code = codeMatcher(source);
  const named = METHODS.filter((m) => code.has(new RegExp(`\\bmethod\\s*[!=]==?\\s*["'\`]${m}["'\`]|\\bcase\\s+["'\`]${m}["'\`]`, "g")));
  return named.length ? named : ["ALL"];
}

function svelteMethods(name, source) {
  if (!name.startsWith("+server.")) return /\bactions\b/.test(source) ? ["GET", "POST"] : ["GET"];
  const found = METHODS.filter((m) => new RegExp(`\\bexport\\s+(?:async\\s+)?(?:function|const|let|var)\\s+${m}\\b|\\bexport\\s*\\{[^{}]{0,2048}\\b${m}\\b`).test(source));
  return found.length ? found : ["ALL"];
}

/**
 * @param {string} repoPath
 * @param {{ refused?: object[] }} [opts] - refused: collects the files that were not read
 * @returns {object[]} routes in attack-surface shape, `filePath` relative to the repo
 */
export function discoverFileRoutes(repoPath, { refused = [] } = {}) {
  const routes = [];
  const read = (dir, wanted, record) => {
    const top = join(repoPath, dir);
    if (!existsSync(top) || !statSync(top).isDirectory()) return;
    const unread = [];
    // The folder itself may be a link: followed inside the project, named when it leaves it.
    const project = realpathSync(repoPath);
    const target = realpathSync(top);
    if (target !== project && !target.startsWith(project + sep)) {
      if (!refused.some((r) => r.path === top)) refused.push(notRead(top, "it is a linked folder outside the project"));
      return;
    }
    for (const file of walkCodeFiles(top, [], null, unread, new Set(), repoPath, WALK)) {
      const rel = relative(top, file).split(sep);
      if (!wanted(rel.at(-1))) continue;
      const source = readSource(file, repoPath, refused);
      if (source != null) routes.push(record(rel, relative(repoPath, file).split(sep).join("/"), source));
    }
    for (const u of unread) if (!refused.some((r) => r.path === u.path)) refused.push(u);
  };

  for (const dir of servesPagesApi(repoPath) ? PAGES_API : []) {
    read(dir, (name) => PAGES_FILE.test(name), (rel, filePath, source) => {
      const last = rel.at(-1).replace(/\.[jt]sx?$/, "");
      const parts = ["api", ...rel.slice(0, -1), ...(last === "index" ? [] : [last])];
      return { ...routeRecord(url(parts), filePath, source, pagesMethods(source)), framework: "next-pages" };
    });
  }
  read(SVELTE_ROUTES, (name) => SVELTE_FILE.test(name), (rel, filePath, source) => {
    const parts = rel.slice(0, -1).filter((p) => !/^\(.*\)$/.test(p));
    return { ...routeRecord(url(parts), filePath, source, svelteMethods(rel.at(-1), source)), framework: "sveltekit" };
  });
  return routes.sort((a, b) => a.url.localeCompare(b.url));
}

/** True for a record this reader made: its file counts as read, whatever folder it is in. */
export const isFileRoute = (r) => r?.framework === "next-pages" || r?.framework === "sveltekit";
