/**
 * The final review of 2.6, round 3: runtime pins and Python requirements that
 * hold UTF-16 were read as empty, or lost their UTF-16 lines, and the run
 * passed. The CLI cases run the whole program: the promise is its exit code.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { evidenceFromRepo } from "../lib/advisories/evidence.js";
import { readPythonInputs } from "../lib/deps/python/lockfiles.js";
import { TOOL_BY_NAME } from "../src/mcp/tools.js";
import { whyAndFix } from "../lib/text-encoding.js";
import { bucketOf } from "../src/report/counts.js";

const BIN = fileURLToPath(new URL("../bin/penthera.js", import.meta.url));

let dir;
beforeEach(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), "penthera-fr260c-"))); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const put = (path, content) => { const p = join(dir, path); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, content); return p; };
const run = (...args) => {
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd: dir, encoding: "utf-8", timeout: 60_000, env: { ...process.env, HOME: join(dir, "..", "no-home"), PENTHERA_NO_ONBOARDING: "1", CI: "", PENTHERA_BRIEF: "", NO_COLOR: "1" } });
  return { ...r, all: r.stdout + r.stderr };
};
const le = (s) => Buffer.from(s, "utf16le");
const be = (s) => le(s).swap16();
const report = (...args) => JSON.parse(run(...(args.length ? args : ["--repo", "."]), "--json", "-q").stdout);

describe("runtime pin files", () => {
  const PINS = { ".nvmrc": "v12.0.0\n", Dockerfile: "FROM node:8\n" };
  for (const [file, text] of Object.entries(PINS)) {
    it(`${file}: a finding as UTF-8, named and incomplete as UTF-16`, () => {
      put(file, text);
      expect(run("--repo", ".").status).toBe(1);
      for (const bytes of [Buffer.concat([Buffer.from([0xff, 0xfe]), le(text)]), le(text), be(text)]) {
        put(file, bytes);
        const r = run("--repo", ".");
        expect(r.status).toBe(2);
        expect(r.all).toContain(file);
      }
      const pins = JSON.stringify(report()).match(/"id":"runtime-pins".*?"examined":(\d+)/);
      expect(pins?.[1]).toBe("0");
    });
  }

  it("a picture that shares the name is not a pin file", () => {
    put("app.js", "console.log(1);\n");
    const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10, 0, 0, 0, 13]), Buffer.alloc(64)]);
    put("docs/img/dockerfile.png", png);
    put("icons/Dockerfile.ico", Buffer.alloc(300 * 1024));
    expect(run("--repo", ".").status).toBe(0);
  });

  it("the readable lines of a half UTF-16 pin file still give their findings", () => {
    put("Dockerfile", Buffer.concat([Buffer.from("FROM node:8\n"), le("RUN echo hi\n")]));
    const r = run("--repo", ".");
    expect(r.all).toMatch(/Node\.js 8 is end of life/);
    expect(r.all).toMatch(/not read: Dockerfile/);
    expect(r.status).toBe(2);
    expect(report().findings.map((f) => f.title)).toContain("File not fully checked: Dockerfile");
  });

  it("a file made to look like UTF-16 still gives the findings its text holds", () => {
    const crafted = Buffer.concat([Buffer.from([0x23, 0, 0x23, 0, 0x0a]), Buffer.from("FROM node:8\n")]);
    put("Dockerfile.png", crafted);
    expect(run("--repo", ".").status).toBe(1);
    rmSync(join(dir, "Dockerfile.png"));
    put("Dockerfile", crafted);
    const r = run("--repo", ".");
    expect(r.status).toBe(2);
    expect(r.all).toMatch(/Node\.js 8 is end of life/);
  });

  it("an unread file is never listed as likely noise", () => {
    for (const file of ["out/a.js", "tests/a.js", "examples/a.js"]) {
      expect(bucketOf({ severity: "info", title: `File not read: ${file}`, file })).toEqual({ bucket: "info" });
      expect(bucketOf({ severity: "high", title: "x", file }).bucket).toBe("noise");
    }
  });

  it("the advice fits the reason", () => {
    expect(whyAndFix("it is over the 5 MiB limit").fix).toBe("");
    expect(whyAndFix("it is a link").fix).toMatch(/regular file/);
    expect(whyAndFix("a.txt was not read: it is saved as UTF-16. Save it as UTF-8")).toEqual({ why: "a.txt was not read: it is saved as UTF-16", fix: "Save it as UTF-8." });
  });

  it("a Dockerfile whose last lines were added as UTF-16 keeps nothing silent, and is named once", () => {
    put("Dockerfile", Buffer.concat([Buffer.from("FROM alpine\n"), le("FROM node:8\n")]));
    const r = report();
    const all = Array.isArray(r) ? r : r.results || [r];
    const named = all.flatMap((x) => x.findings || []).filter((f) => f.title === "File not fully checked: Dockerfile");
    expect(named).toHaveLength(1);
    expect(named[0].description).toMatch(/NUL bytes/);
    expect(named[0].description).toMatch(/Save it as UTF-8\. The scan is incomplete and exits 2\.$/);
  });

  it("one over the size cap is named; a readable one and a missing one are not", () => {
    put("Dockerfile", `FROM node:8\n${"#".repeat(300 * 1024)}`);
    put("api/.nvmrc", "v12.0.0\n");
    const refused = [];
    expect(evidenceFromRepo(dir, { refused }).map((e) => e.where)).toEqual(["api/.nvmrc"]);
    expect(refused.map((e) => e.path)).toEqual([join(dir, "Dockerfile")]);
    expect(refused[0].reason).toMatch(/limit/);
  });

  it("the MCP tool says the file was not read", async () => {
    put(".nvmrc", le("v12.0.0\n"));
    const { structured, text } = await TOOL_BY_NAME.get("runtime_advisories").run({ path: "." }, { roots: async () => [dir] });
    expect(structured.findings.map((f) => f.title)).toContain("File not read: .nvmrc");
    expect(structured.brief.exit_code).toBe(2);
    expect(text).toContain(".nvmrc");
    put(".nvmrc", "v12.0.0\n");
    const ok = await TOOL_BY_NAME.get("runtime_advisories").run({ path: "." }, { roots: async () => [dir] });
    expect(ok.structured.brief.exit_code).toBe(1);
  });
});

describe("Python requirements that turn into UTF-16 halfway", () => {
  const mixed = Buffer.concat([Buffer.from("requests==2.32.3\n"), le("litellm==1.107.0\n")]);

  it("the file is named and the run is incomplete", () => {
    put("requirements.txt", mixed);
    for (const args of [["deps"], ["."]]) {
      const r = run(...args);
      expect(r.status, args.join(" ")).toBe(2);
      expect(r.all).toContain("requirements.txt");
    }
    const refused = [];
    // The lines it can read are still checked.
    expect(readPythonInputs(dir, { refused }).packages.map((p) => p.name)).toEqual(["requests"]);
    expect(() => readPythonInputs(dir)).toThrow(/NUL bytes/);
    expect(refused.map((r) => r.error.reason)).toEqual(["it holds UTF-16 text or NUL bytes, which this check does not read. Save it as UTF-8"]);
  });

  it("so is an -r include, and the pins beside it are kept", () => {
    put("requirements.txt", "flask==3.0.0\n-r more.txt\n");
    put("more.txt", mixed);
    const refused = [];
    expect(readPythonInputs(dir, { refused }).packages.map((p) => p.name)).toEqual(["flask", "requests"]);
    expect(refused).toMatchObject([{ include: "more.txt", partial: true }]);
    expect(run("deps").status).toBe(2);
  });

  it("a file at the base ref is no refusal: what it could not read counts as new, and that is said", () => {
    const git = (...a) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...a], { cwd: dir, stdio: "pipe" });
    git("init", "-q");
    for (const [file, bytes, now] of [["requirements.txt", mixed, "requests==2.32.3\n"], ["uv.lock", Buffer.concat([Buffer.from("version = 1\n"), le('[[package]]\nname = "a"\n')]), "version = 1\n"]]) {
      put(file, bytes);
      git("add", "-A"); git("commit", "-qm", file);
      put(file, now);
      const r = run("deps", "--base", "HEAD");
      expect(r.status, file).toBe(0);
      const old = report("deps", "--base", "HEAD").findings.filter((f) => f.title === `Old ${file} not read in full`);
      expect(old, file).toHaveLength(1);
    }
  });
});
