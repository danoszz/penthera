/**
 * plugin-claude-live (scripts/ci/plugin-live.mjs): the branch Anthropic's plugin
 * directory follows moves only forward, and only when plugin/ itself changed.
 */
import { describe, it, expect } from "vitest";
import { writeFileSync, mkdirSync, mkdtempSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decide, samePlugin } from "../scripts/ci/plugin-live.mjs";

describe("plugin-claude-live", () => {
  const dir = mkdtempSync(join(tmpdir(), "plugin-live-"));
  const env = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", HOME: dir };
  const run = (...a) => execFileSync("git", ["-C", dir, ...a], { encoding: "utf-8", env, stdio: ["ignore", "pipe", "pipe"] }).trim();
  const put = (f, text) => { mkdirSync(join(dir, f, ".."), { recursive: true }); writeFileSync(join(dir, f), text); };
  const commit = (m) => { run("add", "-A"); run("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", m); return run("rev-parse", "HEAD"); };
  run("init", "-q", "-b", "main");
  put("README.md", "no plugin yet\n"); const none = commit("no plugin");
  const ver = (v) => put("plugin/.claude-plugin/plugin.json", JSON.stringify({ name: "penthera", version: v }));
  ver("1.0.0"); put("plugin/skills/check-my-app/SKILL.md", "Read the code.\n"); const live = commit("plugin");
  put("README.md", "docs change\n"); const docs = commit("docs only");
  put("plugin/skills/check-my-app/SKILL.md", "Read all of the code.\n"); const forgot = commit("skill change, same version");
  ver("1.0.1"); const changed = commit("version");
  run("checkout", "-q", "-b", "side", live);
  ver("1.0.2"); put("plugin/skills/check-my-app/SKILL.md", "Something else.\n"); const side = commit("side");

  it("knows when the plugin folder is the same", () => {
    expect(samePlugin(live, docs, run)).toBe(true);
    expect(samePlugin(live, changed, run)).toBe(false);
    expect(samePlugin(none, live, run)).toBe(false);
    expect(samePlugin(none, none, run)).toBe(false);
  });

  it("moves for a changed plugin, and stays for any other merge", () => {
    expect(decide(live, changed, run)).toBe("move");
    expect(decide(null, live, run)).toBe("move");
    expect(decide(live, docs, run)).toBe("same");
  });

  it("stays, with a reason, when the plugin changed under the same version", () => {
    expect(decide(live, forgot, run)).toBe("no-bump");
  });

  it("never moves backwards, sideways or to a commit without the plugin", () => {
    expect(decide(changed, live, run)).toBe("not-ahead");
    expect(decide(side, changed, run)).toBe("not-ahead");
    expect(decide(live, none, run)).toBe("no-plugin");
  });
});
