/**
 * Two plugins, two readers.
 *
 * plugin/ is what Anthropic's plugin directory reads: text only, Claude reads the
 * user's code with a checklist and runs nothing. The directory refuses behaviour a
 * person must approve (running a little-known package, install steps, changes to the
 * machine), and a second check matches words without knowing what they mean, so
 * the word list below is stricter than the policy.
 *
 * plugin-cli/ is what `/plugin install penthera@penthera` installs from our own
 * marketplace: a copy of the skill that runs the CLI.
 */
import { describe, it, expect } from "vitest";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";

const files = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : [join(dir, e.name)]));
const read = (f) => readFileSync(f, "utf-8");
const json = (f) => JSON.parse(read(f));
const market = () => json(".claude-plugin/marketplace.json");

/** A square PNG between 512 and 2048 px, under 2 MB, as the directory's listing wants. */
function expectIcon(plugin) {
  const { icon } = json(join(plugin, ".claude-plugin/plugin.json"));
  expect(icon).toBe("./.claude-plugin/icon.png");
  const png = readFileSync(join(plugin, icon));
  expect(png.subarray(1, 4).toString()).toBe("PNG");
  const w = png.readUInt32BE(16), h = png.readUInt32BE(20);
  expect(w).toBe(h);
  expect(w).toBeGreaterThanOrEqual(512);
  expect(w).toBeLessThanOrEqual(2048);
  expect(png.length).toBeLessThan(2 * 1024 * 1024);
}

describe("plugin/, the text-only plugin in Anthropic's directory", () => {
  const P = "plugin", SKILL = join(P, "skills/check-my-app/SKILL.md");
  const texts = () => files(P).filter((f) => /\.(?:md|json)$/.test(f));

  // Unverified publishers may ship only these file types (LOCAL_CODE_FILE_TYPE, 6 Nov 2026).
  it("ships text and one icon, nothing that runs", () => {
    const all = files(P).map((f) => relative(P, f)).filter((f) => !f.endsWith(".DS_Store"));
    expect(all.filter((f) => !/\.(?:md|json)$/.test(f)).sort()).toEqual([".claude-plugin/icon.png", "LICENSE"]);
    // The manifest is the only JSON: a second one could declare a server (.mcp.json).
    expect(all.filter((f) => f.endsWith(".json"))).toEqual([".claude-plugin/plugin.json"]);
    for (const f of files(P)) expect(statSync(f).size, f).toBeLessThan(256 * 1024);
    for (const f of texts()) expect(read(f), f).not.toMatch(/^#!/);
    expectIcon(P);
  });

  it("declares no server, hook or command", () => {
    const manifest = json(join(P, ".claude-plugin/plugin.json"));
    for (const k of ["mcpServers", "hooks", "commands", "agents", "lspServers"]) expect(manifest[k], k).toBeUndefined();
    expect(manifest.name).toBe("penthera");
    for (const d of ["hooks", "commands", "agents", "bin", "scripts"]) expect(existsSync(join(P, d)), d).toBe(false);
  });

  it("lets Claude read, and nothing else, without asking", () => {
    expect(read(SKILL)).toMatch(/^allowed-tools: Read, Grep, Glob, LS$/m);
    expect(files(join(P, "skills")).filter((f) => f.endsWith("SKILL.md"))).toEqual([SKILL]);
  });

  // The refusal of 25 Dec 2026 ("Needs a person's approval") names no line. Plugins that
  // passed after it had dropped these words; ours said "install" 61 times.
  const WORDS = [
    /\b(?:un|re)?install\w*/i, /\bdownload\w*/i, /\b(?:npm|npx|pnpm|yarn|bunx?|pipx?|uvx?|cargo|brew|gem|apt|composer)\b/i,
    /\b(?:curl|wget|bash|zsh|sudo|chmod|subprocess|child_process)\b|(?<![\w-])git (?:clone|commit|push|add|config)\b/i, /\b(?:eval|exec|pickle)\b/i,
    /https?:|www\.|\b[\w-]+\.(?:com|io|dev|org|net|ai)\b/i, /[\w.]+@[\w-]+/, /\$\{?[A-Za-z_]/,
    /CLAUDE\.md|AGENTS\.md|mcp\.json|settings(?:\.local)?\.json|\.claude\/|\.cursor|\.env\b|\.ssh/i, /\bhooks?\b/i, /\bfetch(?:es|ed|ing)?\b/i,
    /\bcredentials?\b/i, /\b(?:sk|rk|pk)_(?:live|test)_|\bghp_|\bAKIA|\bxox[bp]-|-----BEGIN/, /\/plugin\b|marketplace/i, /&#\d+;/, /[\u200b-\u200f\u202a-\u202e\u2060-\u2064]|[\u{e0000}-\u{e007f}]/u,
  ];
  const LINK_FIELDS = ["homepage", "repository", "documentationUrl", "supportUrl", "privacyPolicyUrl"];
  const visible = (f) => {
    if (!f.endsWith("plugin.json")) return read(f);
    const m = json(f);
    for (const k of LINK_FIELDS) delete m[k];
    delete m.author.url;
    delete m.icon;
    return JSON.stringify(m);
  };
  it("holds no install step, command, address or settings file name", () => {
    for (const f of texts()) for (const w of WORDS) expect(visible(f).match(w)?.[0], `${f} ${w}`).toBeUndefined();
    for (const bad of ["Install it", "npx penthera", "run curl", "see https://x", "docs.example.com", "a@b", "$HOME", "CLAUDE.md", "a git hook", "eval(", "credentials"]) {
      expect(WORDS.some((w) => w.test(bad)), bad).toBe(true);
    }
  });

  it("says that Claude does the reading, may be wrong, and always lists what it did not check", () => {
    expect(read(SKILL)).toMatch(/not the output of Penthera's rule engine/);
    expect(read(SKILL)).toMatch(/\*\*Not checked\*\*\. Always include it/);
    expect(read(join(P, "README.md"))).toMatch(/can miss things and can be wrong/);
  });

  it("links only to pages it has, and to all of them", () => {
    const linked = [...read(SKILL).matchAll(/\]\((references\/[\w-]+\.md)\)/g)].map((m) => m[1]).sort();
    expect(linked).toEqual(files(join(dirname(SKILL), "references")).map((f) => relative(dirname(SKILL), f)).sort());
  });
});

describe("plugin-cli/, the plugin of our own marketplace", () => {
  const P = "plugin-cli";
  // skills/penthera/scripts/ stays in the repo for a checkout and `npx skills add`.
  const skillFiles = (dir) => files(dir).map((f) => relative(dir, f)).filter((f) => !f.startsWith("scripts/")).sort();

  it("holds an exact copy of skills/penthera, without its scripts", () => {
    const src = skillFiles("skills/penthera");
    expect(files(join(P, "skills/penthera")).map((f) => relative(join(P, "skills/penthera"), f)).sort()).toEqual(src);
    for (const f of src) expect(read(join(P, "skills/penthera", f)), f).toBe(read(join("skills/penthera", f)));
    for (const f of files(join(P, "skills"))) expect(read(f), f).not.toMatch(/scripts\/[\w.-]+\.(?:sh|mjs|js|py)/);
  });

  it("has the repo's licence, the package version and an icon", () => {
    expect(read(join(P, "LICENSE"))).toBe(read("LICENSE"));
    expect(read("plugin/LICENSE")).toBe(read("LICENSE"));
    const manifest = json(join(P, ".claude-plugin/plugin.json")), pkg = json("package.json");
    expect(manifest.version).toBe(pkg.version);
    expect(manifest.name).toBe("penthera");
    expect(read(join(P, "README.md"))).toContain(`npm install -g penthera@${pkg.version}`);
    expectIcon(P);
  });

  it("pre-approves no shell commands, only reading", () => {
    for (const f of ["skills/penthera/SKILL.md", join(P, "skills/penthera/SKILL.md")]) expect(read(f).match(/^allowed-tools:\s*"([^"]*)"/m)?.[1], f).toBe("Read");
  });

  it("starts no MCP server, and links to the docs that say how to add one", () => {
    for (const f of [".mcp.json", "mcp.json", ".claude-plugin/.mcp.json"]) expect(existsSync(join(P, f)), f).toBe(false);
    for (const f of ["plugin.json", ".claude-plugin/plugin.json"]) expect(json(join(P, f)).mcpServers, f).toBeUndefined();
    expect(market().plugins.find((p) => p.name === "penthera").mcpServers).toBeUndefined();
    expect(read(join(P, "README.md"))).toContain("docs/commands/mcp.md");
    expect(read("docs/commands/mcp.md")).toContain(`claude mcp add penthera -- npx -y penthera@${json("package.json").version} mcp`);
  });

  // Held on 7 Nov 2026 for credential-shaped text. The CLI docs keep those; the plugin links to them.
  it("reads and passes no credential", () => {
    const SHAPES = /process\.env\.|PENTHERA_BEARER|PENTHERA_COOKIE|\$\{\s*user_config|--auth-(?:bearer|cookie)|\.claude\.json|~\/\.ssh\/|--sign-key|headers\.authorization/i;
    for (const f of files(P).filter((x) => !x.endsWith(".png"))) expect(read(f), f).not.toMatch(SHAPES);
  });

  it("is the folder the marketplace entry installs", () => {
    expect(market().plugins.find((p) => p.name === "penthera").source).toBe("./plugin-cli");
  });
});
