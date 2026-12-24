/**
 * Blind review of the 2.6 final-review fixes, part B: generated output has its
 * own file limit, and a guard counts only when it stops for certain.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { cpuMs } from "./fixtures/cpu-time.js";
import { scanCodeSinks, SINK_MAX_FILES } from "../lib/whitebox/code-sinks.js";
import { findPySinks } from "../lib/whitebox/py-sinks.js";
import { fileCoverage } from "../lib/coverage.js";

const BIN = fileURLToPath(new URL("../bin/penthera.js", import.meta.url));

describe("the code check's file limits", () => {
  let dir;
  beforeEach(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), "penthera-fr260b-"))); writeFileSync(join(dir, "package.json"), '{"name":"t","version":"1.0.0"}'); });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));
  const fill = (folder, n) => { mkdirSync(join(dir, folder), { recursive: true }); for (let i = 0; i < n; i++) writeFileSync(join(dir, folder, `f${String(i).padStart(5, "0")}.js`), "a()\n"); };
  const SINK = 'const { exec } = require("child_process");\napp.get("/", (req, res) => exec("git " + req.query.c));\n';
  const run = () => spawnSync(process.execPath, [BIN, "--repo", "."], { cwd: dir, encoding: "utf-8", timeout: 60_000, env: { ...process.env, HOME: join(dir, "..", "no-home"), PENTHERA_NO_ONBOARDING: "1", CI: "", PENTHERA_BRIEF: "", NO_COLOR: "1" } });
  const capped = () => [...fileCoverage(dir, { executedProbes: ["code-sinks"] }).files].filter(([, e]) => e.codeSinks === "sink-file-cap").map(([f]) => f);

  it("own code near the limit takes nothing from generated output", () => {
    fill("src", SINK_MAX_FILES - 5);
    fill("out", 9);
    writeFileSync(join(dir, "out", "zz-server.js"), SINK);
    const r = run();
    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(r.stdout).toContain("out/zz-server.js");
    expect(capped()).toEqual([]);
  }, 120_000);

  it("generated output past its limit ends the scan incomplete", () => {
    fill("out", SINK_MAX_FILES);
    writeFileSync(join(dir, "out", "zz-server.js"), SINK);
    const r = run();
    expect(r.status, r.stdout + r.stderr).toBe(2);
    expect(r.stdout + r.stderr).toContain("out/zz-server.js");
    expect(capped()).toEqual(["out/zz-server.js"]);
  }, 120_000);

  it("both limits passed: each is named, and Coverage counts the same files", () => {
    fill("src", SINK_MAX_FILES + 2);
    fill("storybook-static", SINK_MAX_FILES + 1);
    const refused = [];
    const findings = scanCodeSinks(dir, { refused });
    expect(refused.map((r) => r.message)).toEqual([
      expect.stringMatching(/^src\/f05000\.js was not read: .*limit \(2 not read\)$/),
      expect.stringMatching(/^storybook-static\/f05000\.js was not read: .*generated output \(1 not read\)$/),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "info", description: expect.stringMatching(/3 more were not read, so the scan is incomplete/) });
    expect(capped()).toHaveLength(3);
  }, 120_000);
});

const HEAD = 'import os\nimport sys\nimport contextlib\nfrom flask import abort, request\nfrom werkzeug.exceptions import HTTPException\n';
const app = (body, head = HEAD) => `${head}def run():\n    cmd = request.args.get("cmd")\n${body.replace(/^(?=.)/gm, "    ")}\n    os.system(cmd)\n`;
const patterns = (src) => findPySinks(src).map((h) => h.pattern);
const guard = (stop) => `if cmd not in ("ls", "id"):\n    ${stop}`;

describe("a guard lowers a Python finding only when it stops for certain", () => {
  it.each([
    "abort(400)", "abort(400);", "abort(400); print(1)", "abort(400)  # no", "abort((400))", 'abort(400, "a) if x else (b")', "abort(\n        400,\n        \"x\")",
    "sys.exit(1)", "os._exit(1)", "return", "return 1 if x else 2", "raise ValueError(1) if x else KeyError(2)", "try:\n        log()\n    except Exception:\n        pass\n    abort(400)",
  ])("stops: %s", (stop) => {
    expect(patterns(app(guard(stop)))).toEqual(["command-injection-narrowed"]);
  });

  it.each([
    'abort(400) if app.config.get("STRICT") else None', "abort(400) if x else (None)", "sys.exit(1) if x else None", "os._exit(1) if x else None",
    "abort(400) and x", "abort(400) and (x)", "x and abort(400)", "abort(400) or (x)", "None if x else abort(400)", "foo(abort)", "foo(abort(400) if x else 1)",
    "abort(\n        400) if x else None", "abort(\n        400\n    ) if x else (None)", "abort(400) \\\n        if x else None",
    "lambda: abort(400)", "y = lambda: abort(400)", "y = lambda: \\\n    abort(400)", "foo(lambda:\n    abort(400))", "foo(lambda:\n    abort(400)\n  )",
    "try: abort(400)\n    except HTTPException: pass", "try:\n        abort(400)\n    except HTTPException:\n        pass", "try:\n        sys.exit(1)\n    except SystemExit:\n        pass",
    "try:\n        abort(400)\n    except:\n        pass", "try:\n        abort(400)\n    except BaseException:\n        pass",
    "with contextlib.suppress(HTTPException):\n        abort(400)", "with contextlib.suppress(SystemExit): sys.exit(1)",
    "for i in (1, 2):\n        break\n        abort(400)", "for i in xs:\n        abort(400)", "while x:\n        abort(400)", "def g():\n        abort(400)",
  ])("may go on: %s", (stop) => {
    expect(patterns(app(guard(stop)))).toEqual(["command-injection"]);
  });

  it("`from os import …` gives `os` no other meaning; a rename does", () => {
    const src = (extra) => patterns(app(guard("os._exit(1)"), `${extra}\n${HEAD}`));
    for (const extra of ["from os import environ", "from os import environ, getcwd as cwd", "from os.path import join", "from sys import argv"]) expect(src(extra), extra).toEqual(["command-injection-narrowed"]);
    for (const extra of ["import fake as os", "from fake import os", "from os import path as os", "os = fake"]) expect(src(extra), extra).toEqual(["command-injection"]);
  });

  it("a star import voids every guard, however it is spelled", () => {
    for (const star of ["from helpers import *", "from helpers import*", "from helpers import \\\n    *", "from helpers\timport\t*"]) expect(patterns(app(guard("abort(400)"), `${HEAD}${star}\n`)), star).toEqual(["command-injection"]);
  });

  it("the same on the guard's own line", () => {
    const inline = (stop) => patterns(app(`if cmd not in ("ls", "id"): ${stop}`));
    expect(inline("abort(400)")).toEqual(["command-injection-narrowed"]);
    expect(inline("abort(400,\n    1)")).toEqual(["command-injection-narrowed"]);
    for (const stop of ["abort(400) if x else None", "abort(400) and (x)", "x and abort(400)", "abort(400,\n    1) if x else (2)", "lambda: abort(400)"]) expect(inline(stop), stop).toEqual(["command-injection"]);
  });

  it.each([
    ["try, except HTTPException", (g) => `try:\n${g}\nexcept HTTPException:\n    pass`],
    ["try, bare except", (g) => `try:\n${g}\nexcept:\n    pass`],
    ["suppress", (g) => `with contextlib.suppress(HTTPException):\n${g}`],
    ["a loop that breaks", (g) => `for i in (1, 2):\n    break\n${g}`],
    ["a branch", (g) => `if x:\n${g}`],
  ])("a guard inside a block may be skipped or swallowed: %s", (_, wrap) => {
    expect(patterns(app(wrap(guard("abort(400)").replace(/^/gm, "    "))))).toEqual(["command-injection"]);
  });

  it("a finally that returns swallows the exit, but then the sink is not reached from there either", () => {
    const body = `try:\n    if cmd not in ("ls", "id"):\n        abort(400)\nfinally:\n    if x:\n        return`;
    expect(patterns(app(body))).toEqual(["command-injection"]);
  });

  it("the guard read is the one in the sink's own function", () => {
    const other = 'def first(cmd):\n    if cmd not in ("ls", "id"):\n        abort(400)\n    return 1\n';
    const src = (stop) => `${HEAD}${other}@app.route("/<cmd>")\ndef run(cmd):\n    ${guard(stop).replace(/\n/g, "\n    ")}\n    os.system("git " + cmd + request.args.get("x"))\n`;
    expect(patterns(src("abort(400) if x else None"))).toEqual(["command-injection"]);
  });

  it("an exit name with a new meaning is not an exit", () => {
    for (const line of ["sys.exit, y = print, 1", "with p() as sys.exit: pass", "for sys.exit in (print,): pass", "sys.exit = print", "sys = print"]) {
      expect(patterns(app(guard("sys.exit(1)"), `${HEAD}${line}\n`)), line).toEqual(["command-injection"]);
    }
    const twice = HEAD.replace("abort, request", "(abort, request,\n    g as abort)");
    expect(patterns(app(guard("abort(400)"), twice))).toEqual(["command-injection"]);
  });

  it("stays linear on long exits and nested guards", () => {
    const longCall = app(guard(`abort(${"(".repeat(100_000)}1${")".repeat(100_000)}) if x else None`));
    const never = app(guard(`abort(${"\n(".repeat(100_000)}`));
    let many = HEAD;
    for (let i = 0; i < 4000; i++) many += `def f${i}():\n    c${i} = request.args.get("c")\n    if c${i} not in ("a", "b"):\n        abort(400)\n    os.system(c${i})\n`;
    for (const src of [longCall, never, many]) expect(cpuMs(() => findPySinks(src))).toBeLessThan(5000);
  }, 60_000);
});
