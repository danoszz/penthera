/**
 * `penthera <folder>`: the code, the packages and the AI tool setup of one
 * project in one run and one verdict. The code scan is src/scan-repo.js; this
 * adds the other two, each the same check as `penthera deps` and
 * `penthera agents`, so a finding has the same id either way.
 */
import { existsSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { resolveLicensePolicy } from "./deps.js";
import { uncheckedDeps } from "../../lib/deps/report.js";
import { readRepoFile } from "../../lib/fs-safe.js";

// Lockfiles and manifests the package check does not read.
const OTHER_PACKAGES = ["yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "package.json", "pyproject.toml", "Pipfile"];

/** A part that broke is named and makes the run incomplete (exit 2); the other parts still report. */
function failedPart(mode, label, error) {
  const reason = String(error?.message || error).split("\n")[0];
  return {
    mode,
    local: true,
    timestamp: new Date().toISOString(),
    findings: [{ severity: "info", title: `${label} could not be checked`, description: `${reason}. The scan is incomplete and exits 2.`, category: "config", source: `${mode}-scan` }],
    incomplete: [{ file: label.toLowerCase(), reason }],
  };
}

async function scanPackages(root, { onPhase }) {
  const { scanDeps, hasDepsInput } = await import("../../lib/deps/index.js");
  if (!hasDepsInput(root)) {
    const found = OTHER_PACKAGES.find((f) => existsSync(join(root, f)));
    // Nothing to run. `notChecked` says so when the project does have packages.
    return found ? { notChecked: [`Packages: not checked. Penthera reads package-lock.json and Python lockfiles, and found only ${found} here.`] } : null;
  }
  try {
    const refused = [];
    const licensePolicy = await resolveLicensePolicy(root, null, { onRefused: (r) => refused.push(r) });
    const result = await scanDeps(root, { licensePolicy, onPhase });
    if (!uncheckedDeps(result.deps)?.none) result.executedProbes = ["dependency-scan"];
    if (refused.length) result.incomplete = [...(result.incomplete || []), ...refused];
    return result;
  } catch (e) {
    return failedPart("deps", "Packages", e);
  }
}

const MANIFEST_ONLY = /(?:^|\/)(?:package\.json|pyproject\.toml|Pipfile)$/;
const ALL_KINDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
const MAX_MANIFEST_BYTES = 1024 * 1024;

/**
 * The dependency files below the root that the root check really leaves out. A
 * workspace counts as covered when the root's lockfile lists it and every
 * package it names: the lockfile is the repo's own claim, so listing the folder
 * is not enough. A package.json that names no packages has nothing to check.
 * @param {string} root
 * @param {string[]} nested repo-relative paths, all of them (nestedInputs in lib/coverage.js)
 */
async function uncoveredPackages(root, nested) {
  if (!nested.some((rel) => MANIFEST_ONLY.test(rel))) return nested;
  const read = (rel, maxBytes) => readRepoFile(join(root, rel), { root, maxBytes });
  let lock = {};
  const lockName = ["package-lock.json", "npm-shrinkwrap.json"].find((f) => existsSync(join(root, f)));
  try { if (lockName) lock = JSON.parse(read(lockName, 64 * 1024 * 1024)).packages || {}; } catch { /* broken: the check itself says so */ }
  const { parseToml } = await import("../../lib/deps/python/toml.js");
  const { pyprojectDirect } = await import("../../lib/deps/python/lockfiles.js");
  let uv = [];
  try { if (existsSync(join(root, "uv.lock"))) uv = parseToml(read("uv.lock", 64 * 1024 * 1024)).package || []; } catch { /* the same */ }
  const uvNames = new Set(uv.map((p) => String(p.name)));
  const uvFolders = new Set(uv.map((p) => p.source?.editable ?? p.source?.virtual ?? p.source?.directory).filter(Boolean));

  return nested.filter((rel) => {
    if (!MANIFEST_ONLY.test(rel)) return true;
    const dir = rel.split("/").slice(0, -1).join("/");
    try {
      if (rel.endsWith("package.json")) {
        const pkg = JSON.parse(read(rel, MAX_MANIFEST_BYTES));
        const names = (kinds) => kinds.flatMap((k) => Object.keys(pkg?.[k] || {}));
        if (!names(ALL_KINDS).length) return false;
        const listed = (name) => Object.hasOwn(lock, `node_modules/${name}`) || Object.hasOwn(lock, `${dir}/node_modules/${name}`);
        return !(Object.hasOwn(lock, dir) && ALL_KINDS.filter((k) => k !== "peerDependencies").every((k) => names([k]).every(listed)) && Object.keys(pkg.peerDependencies || {}).every((n) => pkg.peerDependenciesMeta?.[n]?.optional === true || listed(n)));
      }
      if (rel.endsWith("pyproject.toml")) {
        read(rel, MAX_MANIFEST_BYTES); // over the limit, or a link out: not covered
        const { names, dev } = pyprojectDirect(join(root, dir));
        return !(uvFolders.has(dir) && [...names, ...dev].every((n) => uvNames.has(n)));
      }
    } catch { /* not readable: not covered */ }
    return true;
  });
}

/** The project folder a nested lockfile or AI settings file belongs to: "apps/web/.claude/settings.json" is in "apps/web". */
function projectOf(rel) {
  const dirs = rel.split("/").slice(0, -1);
  const at = dirs.findLastIndex((d) => /^\.(?:claude|cursor|codex|gemini|agents|windsurf|roo|vscode|claude-plugin|github)$/i.test(d));
  return (at > 0 ? dirs.slice(0, at) : dirs).join("/");
}

/** For each check that runs at the root: the folders of projects inside the project that it leaves out. */
async function leftOut(root) {
  const { nestedInputs } = await import("../../lib/coverage.js");
  const { gitIgnored } = await import("../../lib/git.js");
  const all = nestedInputs(root, { ignored: gitIgnored(root) });
  const folders = (files) => [...new Set(files.map(projectOf))];
  return { agents: folders(all.agents), deps: folders(await uncoveredPackages(root, all.deps)) };
}

async function scanAiSetup(root, { onPhase }) {
  try {
    const { scanAgents } = await import("../../lib/agents/index.js");
    // As in `penthera agents <path>`: a folder you name can be a skill, the folder you are in is a project.
    const skillTarget = realpathSync(root) !== realpathSync(process.cwd()) && existsSync(join(root, "SKILL.md"));
    return await scanAgents(root, { onPhase, skillTarget });
  } catch (e) {
    return failedPart("agents", "AI tool setup", e);
  }
}

/**
 * The package and AI setup results for a project folder, to merge with its code scan.
 * @returns {Promise<{ results: object[], notChecked: string[], nestedPackagesOnly: boolean, nested: { deps: string[], agents: string[] } }>}
 */
export async function scanProjectParts(folder, { onPhase } = {}) {
  const root = resolve(folder);
  const packages = await scanPackages(root, { onPhase });
  const ai = await scanAiSetup(root, { onPhase });
  return {
    results: [packages?.mode ? packages : null, ai].filter(Boolean),
    notChecked: packages && !packages.mode ? packages.notChecked : [],
    // No packages at the root at all: only the projects inside the project have some.
    nestedPackagesOnly: !packages,
    nested: await leftOut(root),
  };
}
