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
