/**
 * The `sk-` key rules must start a token (the `risk-` false alarm from the
 * 2.5.0 release audit). Real keys after every common left context still
 * report; words that only end in "sk-" stay quiet.
 *
 * Fake keys are assembled at run time so this file holds nothing key-shaped.
 */
import { describe, it, expect } from "vitest";
import { findSecretsInText, gluedToWord } from "../lib/whitebox/secrets.js";
import { scrubSecrets } from "../lib/scrub.js";
import { maskSecrets } from "../lib/ai/units.js";
import { redactCommand } from "../lib/agents/redact.js";

const fill = (n, chars = "aB3dE5fG7h") => chars.repeat(Math.ceil(n / chars.length)).slice(0, n);
const hex = (n) => fill(n, "0a1b2c3d4e5f");
const SK = "sk" + "-";
const LEGACY = SK + fill(48);
const KEYS = {
  "OpenAI API key (legacy format)": LEGACY,
  "OpenAI API key": SK + "proj-" + fill(60),
  "Anthropic API key": SK + "ant-api03-" + fill(93),
  "OpenRouter API key": SK + "or-v1-" + hex(64),
};

const names = (text) => findSecretsInText(text).map((h) => h.name);

describe("sk- keys: real keys still report after every left context", () => {
  const contexts = {
    "after =": (k) => `OPENAI_API_KEY=${k}\n`,
    "after = and a space": (k) => `api_key = ${k}\n`,
    "after :": (k) => `openai:${k}\n`,
    "after : and a space (YAML)": (k) => `openai_key: ${k}\n`,
    "in double quotes": (k) => `const key = "${k}";\n`,
    "in single quotes": (k) => `key = '${k}'\n`,
    "in backticks": (k) => "const key = `" + k + "`;\n",
    "after Bearer": (k) => `Authorization: Bearer ${k}\n`,
    "at the start of a line": (k) => `# config\n${k}\n`,
    "at the start of the text": (k) => k,
    "as a URL parameter": (k) => `https://api.example.com/v1?key=${k}&x=1\n`,
    "as a second URL parameter": (k) => `fetch("/v1?a=1&api_key=${k}")\n`,
    "in a URL path": (k) => `https://proxy.example.com/${k}/chat\n`,
    "after a JSON \\n escape": (k) => `{"env": "A=1\\n${k}"}\n`,
    "after a JSON \\t escape": (k) => `{"env": "key\\t${k}"}\n`,
    "after a \\x22 escape": (k) => `s = "\\x22${k}\\x22"\n`,
    "after a \\u0022 escape": (k) => `s = "\\u0022${k}\\u0022"\n`,
    "after a percent-encoded quote": (k) => `?q=%22${k}%22\n`,
    "after a percent-encoded =": (k) => `?q=key%3D${k}\n`,
    "after a comma (CSV)": (k) => `prod,${k},owner\n`,
    "after a dash": (k) => `--key-${k}\n`,
    "after an underscore": (k) => `OPENAI_${k}\n`,
    "in parentheses": (k) => `new OpenAI(${k})\n`,
    "after a tab": (k) => `key\t${k}\n`,
    // Blind review, 2.7: escapes and log shapes a key can follow.
    "after an ANSI color code": (k) => `\x1b[1m${k}\x1b[0m\n`,
    "after an ANSI code with two parameters": (k) => `\x1b[1;32m${k}\n`,
    "after an escaped ANSI code (asciinema JSON)": (k) => `[0.1, "o", "\\u001b[1m${k}"]\n`,
    "after a \\e ANSI code": (k) => `echo -e "\\e[32m${k}"\n`,
    "after a \\033 ANSI code": (k) => `printf "\\033[0m${k}"\n`,
    "after a truecolor ANSI code": (k) => `\x1b[38;2;255;100;0m${k}\n`,
    "after an erase-line ANSI code": (k) => `\x1b[0K${k}\n`,
    "after an octal quote": (k) => `printf 'KEY=\\042${k}\\042'\n`,
    "after an octal apostrophe": (k) => `$'\\047${k}\\047'\n`,
    "after a double percent-encoding": (k) => `?q=key%253D${k}\n`,
  };
  for (const [name, key] of Object.entries(KEYS)) {
    for (const [where, wrap] of Object.entries(contexts)) {
      it(`${name} ${where}`, () => {
        expect(names(wrap(key))).toContain(name);
      });
    }
  }

  it("the corpus shape (openai.api_key = \"sk-…\") still reports critical", () => {
    const hits = findSecretsInText(`openai.api_key = "${LEGACY}"\n`);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ name: "OpenAI API key (legacy format)", severity: "critical" });
  });

  it("a glued decoy before a real key on the same line does not hide it", () => {
    const decoy = "risk" + "-" + fill(30);
    expect(names(`${decoy} ${LEGACY}`)).toEqual(["OpenAI API key (legacy format)"]);
    expect(names(`${decoy}-${LEGACY}`)).toEqual(["OpenAI API key (legacy format)"]);
  });

  it("a glued match cannot run on across a real key next to it", () => {
    const key = SK + "proj-" + fill(40);
    expect(names(`helpdesk-admin-dashboard-config-${key}`)).toEqual(["OpenAI API key"]);
    expect(names(`ask-${key}`)).toEqual(["OpenAI API key"]);
  });

  it("glued runs stay linear (CPU time)", async () => {
    const { cpuMs } = await import("./fixtures/cpu-time.js");
    const t = (n) => cpuMs(() => findSecretsInText(("xsk-proj-" + "a".repeat(3)).repeat(n)));
    t(1000);
    const small = Math.max(t(20_000), 5);
    expect(t(80_000)).toBeLessThan(small * 12);
  });

  it("masking for AI mode and agent redaction keeps glued matches (a superset of the scan)", () => {
    const glued = "ri" + LEGACY;
    expect(names(glued)).toEqual([]);
    expect(findSecretsInText(glued, { keepGlued: true }).map((h) => h.name)).toEqual(["OpenAI API key (legacy format)"]);
    expect(maskSecrets(`x ${glued}\n`).text).not.toContain(LEGACY);
    expect(redactCommand(`curl -H "X: ab${LEGACY}" https://api.example.com`)).not.toContain(LEGACY);
  });

  it("many glued decoys do not fill the per-rule cap ahead of a real key", () => {
    const decoys = Array.from({ length: 500 }, () => "ri" + SK + fill(24)).join(" ");
    expect(names(`${decoys}\nkey = "${LEGACY}"\n`)).toContain("OpenAI API key (legacy format)");
  });
});

describe("sk- keys: words that end in sk stay quiet", () => {
  const words = [
    "the risk-assessmentframeworkthing is fine",
    "see task-managementdashboardcomponent for details",
    "a disk-encryptionconfigurationpanel",
    "an asterisk-separatedvaluesformatparser",
    "the flask-sqlalchemyintegrationguide",
    "brisk-walkingexerciseroutinetracker",
    "kiosk-modeconfigurationsettingspage",
    "mask-imagecompositingsupportmatrix",
    "class=\"desk-layoutcontainerwrapperlarge\"",
    "import whisk-utilitieshelperfunctions",
    "risk-proj-assessmentframeworkthinglong",
    "task-ant-api03-" + fill(40),
    "disk-or-v1-" + hex(64),
    "1sk-" + fill(30),
  ];
  for (const w of words) {
    it(`quiet: ${w.slice(0, 40)}`, () => {
      expect(names(w).filter((n) => /OpenAI|Anthropic|OpenRouter/.test(n))).toEqual([]);
    });
  }

  it("the scanner and the scrubber agree on a glued word", () => {
    const w = "the risk-assessmentframeworkthing is fine";
    expect(names(w)).toEqual([]);
    expect(scrubSecrets(w)).toBe(w);
  });
});

describe("gluedToWord", () => {
  it("reads the left context only", () => {
    expect(gluedToWord("sk-x", 0)).toBe(false);
    expect(gluedToWord(" sk-x", 1)).toBe(false);
    expect(gluedToWord("risk-x", 2)).toBe(true);
    expect(gluedToWord("9sk-x", 1)).toBe(true);
    expect(gluedToWord("\\nsk-x", 2)).toBe(false);
    expect(gluedToWord("a\\x3Dsk-x", 5)).toBe(false);
    expect(gluedToWord("\\u003Dsk-x", 6)).toBe(false);
    expect(gluedToWord("%3dsk-x", 3)).toBe(false);
    // Not an escape: a plain word that happens to end in "n".
    expect(gluedToWord("xnsk-x", 2)).toBe(true);
  });
});
