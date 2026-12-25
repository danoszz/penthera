#!/usr/bin/env node
/**
 * Moves the `plugin-claude-live` branch, which Anthropic's plugin directory follows,
 * to main when a merge changed the plugin folder. It only moves forward (a
 * fast-forward), never rewrites.
 *
 *   node scripts/ci/plugin-live.mjs            push the branch if it should move
 *   node scripts/ci/plugin-live.mjs --dry-run  print what it would do
 *
 * Every move is a new version in the directory, which Anthropic checks again, so
 * a merge that leaves plugin/ as it was must not move the branch. The plugin is
 * text only and names no npm version, so it doesn't wait for a release.
 */
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const BRANCH = "plugin-claude-live";
// The folder the directory reads (its fetch shows only these files).
const PLUGIN_DIR = "plugin";

/**
 * True when `a` and `b` hold the same plugin folder (the same git tree hash),
 * so moving the branch from one to the other would change nothing the
 * directory reads. A missing folder on either side is never "the same".
 */
export function samePlugin(a, b, run = git) {
  const tree = (sha) => { try { return run("rev-parse", `${sha}:${PLUGIN_DIR}`); } catch { return null; } };
  const ta = tree(a);
  return ta !== null && ta === tree(b);
}

/** The plugin's own version at a commit, or null. */
function version(sha, run) {
  try { return JSON.parse(run("show", `${sha}:${PLUGIN_DIR}/.claude-plugin/plugin.json`)).version ?? null; } catch { return null; }
}

/** What to do with the branch: "same", "move", or why not ("no-plugin", "not-ahead", "no-bump"). */
export function decide(current, target, run = git) {
  try { run("rev-parse", `${target}:${PLUGIN_DIR}`); } catch { return "no-plugin"; }
  if (!current) return "move";
  if (samePlugin(current, target, run)) return "same";
  try { run("merge-base", "--is-ancestor", current, target); } catch { return "not-ahead"; }
  // Claude Code compares versions, so a change under the old number never reaches people who have the plugin.
  if (version(current, run) === version(target, run)) return "no-bump";
  return "move";
}

const git = (...args) => execFileSync("git", args, { encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();

function main() {
  const dry = process.argv.includes("--dry-run");
  const target = git("rev-parse", "origin/main");
  let current = null;
  try { current = git("rev-parse", `origin/${BRANCH}`); } catch { /* the branch doesn't exist yet */ }
  const what = decide(current, target);
  const [to, from] = [target.slice(0, 7), current ? current.slice(0, 7) : "(new)"];
  const why = {
    "no-plugin": `${to} has no ${PLUGIN_DIR}/ folder; ${BRANCH} stays where it is.`,
    "not-ahead": `${to} is not ahead of ${BRANCH} (${from}); refusing to move it backwards or sideways.`,
    "no-bump": `${PLUGIN_DIR}/ changed but its version did not. Raise "version" in ${PLUGIN_DIR}/.claude-plugin/plugin.json; ${BRANCH} stays at ${from}.`,
  }[what];
  if (why) {
    console.error(why);
    process.exit(1);
  }
  if (what === "same") {
    console.log(`${BRANCH} stays at ${from}: the plugin folder at ${to} is the same, so no new version for the directory.`);
    return;
  }
  console.log(`${dry ? "Would move" : "Moving"} ${BRANCH} ${from} → ${to}.`);
  if (!dry) git("push", "origin", `${target}:refs/heads/${BRANCH}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
