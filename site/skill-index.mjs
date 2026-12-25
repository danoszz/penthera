/**
 * The Agent Skill at penthera.org's well-known address, so an agent or an
 * installer that knows only the domain can find it (`npx skills add penthera.org`):
 *
 *   /.well-known/agent-skills/index.json       the index, with the archive's SHA-256
 *   /.well-known/agent-skills/penthera.tar.gz  the skill: SKILL.md and references/
 *
 * Format: Agent Skills Discovery 0.2.0
 * (https://github.com/cloudflare/agent-skills-discovery-rfc). The files are the
 * plugin's copy of the skill, which is Markdown only: nothing in it can run.
 */
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

const DIR = ".well-known/agent-skills";

/** One ustar entry. Fixed owner, mode and date, so the same files give the same bytes. */
function tarEntry(name, body) {
  const h = Buffer.alloc(512);
  if (Buffer.byteLength(name) > 100) throw new Error(`skill file name too long for the archive: ${name}`);
  h.write(name, 0);
  h.write("0000644\0", 100);
  h.write("0000000\0", 108);
  h.write("0000000\0", 116);
  h.write(`${body.length.toString(8).padStart(11, "0")}\0`, 124);
  h.write("00000000000\0", 136);
  h.write("        ", 148);
  h.write("0", 156);
  h.write("ustar\u000000", 257);
  h.write(`${h.reduce((n, b) => n + b, 0).toString(8).padStart(6, "0")}\0 `, 148);
  return Buffer.concat([h, body, Buffer.alloc((512 - (body.length % 512)) % 512)]);
}

/** The two files, by path under the site's root. */
export function skillIndexFiles(root) {
  const src = join(root, "plugin-cli", "skills", "penthera");
  const names = readdirSync(src, { recursive: true }).map((n) => String(n).replace(/\\/g, "/")).filter((n) => n.endsWith(".md")).sort();
  const archive = gzipSync(Buffer.concat([...names.map((n) => tarEntry(n, readFileSync(join(src, n)))), Buffer.alloc(1024)]), { level: 9 });
  const { description } = JSON.parse(readFileSync(join(root, "plugin-cli", ".claude-plugin", "plugin.json"), "utf8"));
  const index = {
    $schema: "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
    skills: [{
      name: "penthera",
      type: "archive",
      description,
      url: `/${DIR}/penthera.tar.gz`,
      digest: `sha256:${createHash("sha256").update(archive).digest("hex")}`,
    }],
  };
  return { [`${DIR}/index.json`]: `${JSON.stringify(index, null, 2)}\n`, [`${DIR}/penthera.tar.gz`]: archive };
}
