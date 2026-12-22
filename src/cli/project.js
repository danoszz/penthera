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

/**
 * The dependency files below the root that the root check really leaves out: a
 * workspace is in the root's lockfile, and a package.json that names no
 * packages (`{"type": "module"}`) has nothing to check.
 * @param {string} root
 * @param {string[]} nested repo-relative paths (lib/coverage.js)
 */
export function uncoveredPackages(root, nested) {
  const read = (rel) => { try { return readRepoFile(join(root, rel), { root, maxBytes: 64 * 1024 * 1024 }); } catch { return null; } };
  let workspaces = null;
  let uv = null;
  const inRootLock = (dir) => {
    if (!workspaces) {
      workspaces = new Set();
      for (const f of ["package-lock.json", "npm-shrinkwrap.json"]) {
        if (!existsSync(join(root, f))) continue;
        try { workspaces = new Set(Object.keys(JSON.parse(read(f)).packages || {})); } catch { /* broken: the check itself says so */ }
        break;
      }
      uv = existsSync(join(root, "uv.lock")) ? read("uv.lock") || "" : "";
    }
    return workspaces.has(dir) || uv.includes(`editable = "${dir}"`) || uv.includes(`virtual = "${dir}"`);
  };
  return nested.filter((rel) => {
    if (!MANIFEST_ONLY.test(rel)) return true;
    if (inRootLock(rel.split("/").slice(0, -1).join("/"))) return false;
    if (!rel.endsWith("package.json")) return true;
    try {
      const pkg = JSON.parse(read(rel));
      return ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"].some((k) => pkg?.[k] && Object.keys(pkg[k]).length);
    } catch { return true; }
  });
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
 * @returns {Promise<{ results: object[], notChecked: string[] }>}
 */
export async function scanProjectParts(folder, { onPhase } = {}) {
  const root = resolve(folder);
  const packages = await scanPackages(root, { onPhase });
  const ai = await scanAiSetup(root, { onPhase });
  return {
    results: [packages?.mode ? packages : null, ai].filter(Boolean),
    notChecked: packages && !packages.mode ? packages.notChecked : [],
  };
}
