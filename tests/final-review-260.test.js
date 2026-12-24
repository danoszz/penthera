/**
 * The final review of 2.6 (23 Dec 2026): each case ended a scan green, held it
 * for minutes or crashed it. The CLI cases run the whole program, since the
 * promise is about its verdict and its exit code.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { cpuMs } from "./fixtures/cpu-time.js";
import { scanSecrets } from "../lib/whitebox/secrets.js";
import { scanCodeSinks, findSinks, SINK_MAX_FILES } from "../lib/whitebox/code-sinks.js";
import { findPySinks } from "../lib/whitebox/py-sinks.js";
import { xxeSightings, scanXxe } from "../lib/whitebox/xxe.js";
import { cryptoSightings } from "../lib/whitebox/crypto-inventory.js";
import { scanWorkflows } from "../lib/whitebox/workflows.js";
import { readRepoFile, isRefused } from "../lib/fs-safe.js";
import { fileCoverage } from "../lib/coverage.js";
import { spansAround, nextAt } from "../lib/whitebox/spans.js";
import { TOOLS } from "../src/mcp/tools.js";

const BIN = fileURLToPath(new URL("../bin/penthera.js", import.meta.url));
const STRIPE = ["sk", "live", "51QhT8vK2mZx9LpR4wNc7YbD3"].join("_");

let dir;
beforeEach(() => { dir = realpathSync(mkdtempSync(join(tmpdir(), "penthera-final-"))); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const put = (path, content) => { const p = join(dir, path); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, content); return p; };
const run = (...args) => {
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd: dir, encoding: "utf-8", timeout: 60_000, env: { ...process.env, HOME: join(dir, "..", "no-home"), PENTHERA_NO_ONBOARDING: "1", CI: "", PENTHERA_BRIEF: "", NO_COLOR: "1" } });
  return { ...r, all: r.stdout + r.stderr };
};
const utf16 = (s) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, "utf16le")]);

const FLASK = 'import os\nfrom flask import Flask, request\napp = Flask(__name__)\n';
const PY_SINK = `${FLASK}@app.route("/run")\ndef run():\n    os.system(request.args["cmd"])\n    return "ok"\n`;
const JAVA_XXE = `import javax.xml.parsers.DocumentBuilderFactory;
public class P extends HttpServlet {
  protected void doPost(HttpServletRequest request, HttpServletResponse resp) throws Exception {
    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
    dbf.newDocumentBuilder().parse(request.getInputStream());
  }
}
`;

describe("1. a virtualenv made in the project folder", () => {
  const venv = (at) => { put(`${at}pyvenv.cfg`, "home = /usr/bin\n"); put(`${at}bin/python`, ""); put(`${at}lib/python3.12/site-packages/dep/x.py`, `K = "${STRIPE}"\n`); };

  it("hides nothing of the project's own bin/ and lib/, and still skips the installed packages", () => {
    venv("");
    put("lib/myapp/settings.py", `K = "${STRIPE}"\n`);
    put("bin/deploy.sh", `export K=${STRIPE}\n`);
    put("share/notes.py", `K = "${STRIPE}"\n`);
    expect(scanSecrets(dir).map((f) => f.url).sort()).toEqual(["bin/deploy.sh", "lib/myapp/settings.py", "share/notes.py"]);
    expect(run("--repo", ".").status).toBe(1);
  });

  it("in a subfolder, code beside the installed packages is read too", () => {
    venv("env/");
    put("env/lib/mine.py", `K = "${STRIPE}"\n`);
    put("env/lib/python3.12/x.py", `K = "${STRIPE}"\n`);
    expect(scanSecrets(dir).map((f) => f.url)).toEqual(["env/lib/mine.py"]);
    expect(fileCoverage(dir, {}).files.get("env/lib/mine.py").secrets).toBe("examined");
  });
});

describe("2. one file cannot hold or crash a scan", () => {
  const rep = (unit, n) => unit.repeat(Math.ceil(n / unit.length));
  const each = (n, f) => { let s = ""; for (let i = 0; s.length < n; i++) s += f(i); return s; };
  const KB = 1024;
  const py = (t) => findPySinks(t);
  const js = (t) => findSinks(t, { compact: true });
  const cases = {
    "Python: walrus lines": [py, () => `x = [\n${rep("(a:=1),\n", 640 * KB)}]\n`],
    // This one ran out of memory at 400 KB.
    "Python: walrus lines, a name each": [py, () => `x = [\n${each(640 * KB, (i) => `(a${i}:=b${i}),\n`)}]\n`],
    "Python: star imports": [py, () => each(320 * KB, (i) => `from m${i} import *\n`) + rep("f()\n", 320 * KB)],
    "Python: many defs on one line": [py, () => `${rep("def a(): pass; ", 1280 * KB)}\n`],
    "Python: nested defs": [py, () => { let s = ""; for (let i = 0; i < 1200; i++) s += `${" ".repeat(i)}def a():\n`; return s + "\n".repeat(600 * KB); }],
    "Python: import import import": [py, () => `def f(x):\n    eval(x)\n${rep("import ", 640 * KB)}\n`],
    "Python: from a import from a import": [py, () => `def f(x):\n    eval(x)\n${rep("from a import ", 640 * KB)}\n`],
    "Python: a bare carriage return ends each line": [py, () => rep("a=1\r", 1280 * KB)],
    "lxml: a bare carriage return ends each line": [(t) => xxeSightings(t, "a.py"), () => `import lxml\n${rep("a=1\r", 1280 * KB)}`],
    "lxml: U+2028 between statements": [(t) => xxeSightings(t, "a.py"), () => `import lxml\n${rep("a=1\u2028", 1280 * KB)}`],
    "nginx.conf: a bare carriage return ends each line": [(t) => cryptoSightings(t, "nginx.conf"), () => rep("bind a\r", 640 * KB)],
    "JavaScript: lists inside lists before a module name": [js, () => { const n = 32_000; return `${"{".repeat(n)}a${'} from "fs"\n'.repeat(n)}`; }],
    "JavaScript: the same with require": [js, () => { const n = 30_000; return `${"{".repeat(n)}a${'} = require("fs")\n'.repeat(n)}`; }],
    "JavaScript: nested destructuring": [js, () => { const n = 22_000; return `${"const [\n".repeat(n)}a${"] = b".repeat(n)};\n`; }],
  };
  for (const [name, [read, make]] of Object.entries(cases)) {
    // Each took 5 to 90 seconds at these sizes or below; now all are under 0.3 s.
    it(name, () => { const text = make(); expect(cpuMs(() => read(text), { runs: 2 })).toBeLessThan(2000); }, 120_000);
  }

  it("a list cut by the budget makes the file incomplete, not clean", () => {
    const n = 32_000;
    const said = [];
    findSinks(`${"{".repeat(n)}a${'} from "fs"\n'.repeat(n)}`, { compact: true, onIncomplete: (r) => said.push(r) });
    expect(said).toHaveLength(1);
  });

  it("finds the spans around a position as a plain search does", () => {
    let seed = 7;
    const rnd = (n) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
    for (let round = 0; round < 200; round++) {
      const spans = Array.from({ length: rnd(20) }, () => { const vs = rnd(40); return { vs, ve: vs + rnd(12) }; });
      const left = new Set(spans.keys());
      const take = spansAround(spans);
      for (let k = 0; k < 10; k++) {
        const p = rnd(50);
        const want = [...left].filter((i) => spans[i].vs <= p && p < spans[i].ve);
        expect(take(p).sort((x, y) => x - y)).toEqual(want);
        for (const i of want) left.delete(i);
      }
    }
    expect([nextAt([2, 5, 9], 0), nextAt([2, 5, 9], 5), nextAt([2, 5, 9], 10)]).toEqual([2, 5, -1]);
  });

  it("still finds what those readers look for", () => {
    const hits = (body) => findPySinks(FLASK + body).filter((h) => h.tainted).map((h) => h.pattern);
    expect(hits('def a():\n    if (cmd := request.args["c"]):\n        os.system(cmd)\n')).toEqual(["command-injection"]);
    expect(hits('def a():\r    c = request.args["c"]\r    os.system(c)\r')).toEqual(["command-injection"]);
    expect(findPySinks('from os import *\nfrom flask import request\ndef a():\n    system(request.args["c"])\n').map((h) => h.pattern)).toEqual(["command-injection"]);
    expect(findSinks('import { readFile as rf } from "fs";\napp.get("/", (req, res) => rf(req.query.p, cb));\n', { compact: true }).map((h) => h.pattern)).toEqual(["path-traversal"]);
  });
});

describe("3. a text file saved as UTF-16 is named, in every reader", () => {
  const cases = {
    "requirements.txt": ["requirements.txt", "litellm==1.107.0\n", ["."]],
    "a Supabase migration": ["supabase/migrations/1_a.sql", "create table public.users (id int, email text);\n", ["--repo", "."]],
    "a GitHub workflow": [".github/workflows/ci.yml", "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n", ["--repo", "."]],
    "nginx.conf": ["nginx.conf", "http { ssl_ecdh_curve X25519; }\n", ["--repo", "."]],
    "a Java file with an XML parser": ["src/P.java", JAVA_XXE, ["--repo", "."]],
    "a Python file in scripts/": ["scripts/x.py", 'from lxml import etree\nfrom flask import request\ne = etree.fromstring(request.data)\n', ["--repo", "."]],
  };
  for (const [name, [file, text, args]] of Object.entries(cases)) {
    it(name, () => {
      put(file, utf16(text));
      const r = run(...args, "--json");
      expect(r.status, r.all).toBe(2);
      expect(JSON.parse(r.stdout).incomplete).toEqual([{ file, reason: expect.stringMatching(/UTF-16/) }]);
    });
  }

  it("`penthera deps` too", () => {
    put("requirements.txt", utf16("litellm==1.107.0\n"));
    expect(run("deps", ".").status).toBe(2);
  });

  it("a requirements file that was UTF-16 at the base ref: its packages count as new, and the run says so", () => {
    const git = (...a) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...a], { cwd: dir, stdio: "ignore" });
    put("requirements.txt", utf16("flask==3.0.0\n"));
    git("init", "-q"); git("add", "-A"); git("commit", "-qm", "a");
    put("requirements.txt", "flask==3.0.0\nrequests==2.32.0\n");
    const r = run("deps", ".", "--base", "HEAD");
    expect(r.status, r.all).toBe(0);
    expect(r.all).toMatch(/UTF-16/);
  });

  it("is refused where a file is read as text, and read where bytes are asked for", () => {
    const file = put("a.txt", utf16("hello\n"));
    let error;
    try { readRepoFile(file, { root: dir }); } catch (e) { error = e; }
    expect(isRefused(error)).toBe(true);
    expect(readRepoFile(file, { root: dir, encoding: null })).toHaveLength(14);
    const refused = [];
    put(".github/workflows/a.yml", utf16("on: push\n"));
    expect(scanWorkflows(dir, { refused })).toEqual([]);
    expect(refused.map((r) => r.path)).toEqual([".github/workflows/a.yml"]);
  });
});

describe("4. a limit ends the scan incomplete", () => {
  it("Python files past the code check's file limit", () => {
    mkdirSync(join(dir, "a"));
    for (let i = 0; i < SINK_MAX_FILES; i++) writeFileSync(join(dir, "a", `f${i}.py`), "x = 1\n");
    put("z/app.py", PY_SINK);
    const r = run("--repo", ".");
    expect(r.status, r.all).toBe(2);
    expect(r.all).toContain("z/app.py");
  }, 60_000);

  it("generated output has its own limit, and past it the run is incomplete", () => {
    put("package.json", '{"name":"t","version":"1.0.0"}');
    mkdirSync(join(dir, "out"));
    for (let i = 0; i < SINK_MAX_FILES + 2; i++) writeFileSync(join(dir, "out", `f${i}.js`), "a()\n");
    put("src/run.js", 'const { exec } = require("child_process");\napp.get("/", (req, res) => exec("git " + req.query.c));\n');
    const refused = [];
    const findings = scanCodeSinks(dir, { refused });
    expect(refused).toMatchObject([{ reason: expect.stringMatching(/limit for generated output \(2 not read\)/) }]);
    expect(findings.map((f) => f.file || f.title)).toEqual(["src/run.js", expect.stringMatching(/stopped at/)]);
    const cov = fileCoverage(dir, { executedProbes: ["code-sinks"] }).files;
    expect(cov.get("src/run.js").codeSinks).toBe("examined");
    expect([...cov.values()].filter((e) => e.codeSinks === "sink-file-cap")).toHaveLength(2);
  }, 60_000);

  it("the XML rule's work budget", () => {
    const nested = `${"etree.fromstring(etree.tostring(".repeat(20)}"${"a".repeat(40_000)}"${"))".repeat(20)}`;
    put("app.py", `from flask import request\nfrom lxml import etree\nx = ${nested}\ndef up():\n    for ev, el in etree.iterparse(request.stream):\n        print(el.tag)\n`);
    const refused = [];
    scanXxe(dir, { refused });
    expect(refused).toMatchObject([{ partial: true, reason: expect.stringMatching(/budget/) }]);
    expect(run("--repo", ".").status).toBe(2);
  });

  it("an lxml import is read to its end, however it is written", () => {
    const use = "\ndef up():\n    for ev, el in iterparse(request.stream):\n        print(el.tag)\n";
    const found = (imports, body = use) => xxeSightings(`from flask import request\n${imports}${body}`, "a.py").length;
    expect(found(`from lxml.etree import (\n    tostring,  # ${"a long comment ".repeat(200)}\n    iterparse,\n)\n`)).toBe(1);
    expect(found("from lxml.etree import tostring, \\\n    iterparse\n")).toBe(1);
    expect(found("try:\n    from lxml.etree import iterparse\nexcept ImportError: pass\n")).toBe(1);
    expect(found("if True: from lxml.etree import iterparse\n")).toBe(1);
    expect(found("import os, lxml.etree as E\n", "\ndef up():\n    E.iterparse(request.stream)\n")).toBe(1);
    expect(found("import lxml.etree\n", "\ndef up():\n    lxml.etree.iterparse(request.stream)\n")).toBe(1);
    // A bracket left open above does not swallow the import (found by comparing with the old reader).
    expect(found("x = (\nfrom lxml.etree import iterparse\n")).toBe(1);
    expect(found("x = (\nfrom lxml.etree import (\n    iterparse,\n)\n")).toBe(1);
    expect(found("from xml.etree.ElementTree import iterparse\n")).toBe(0);
  });
});

describe("5. Python `abort(` stops the code only when it is Flask's or Werkzeug's", () => {
  const app = (head, stop = "abort(400)") => `${FLASK}${head}\n@app.route("/run")\ndef run():\n    cmd = request.args.get("cmd")\n    if cmd not in ("ls", "cat"):\n        ${stop}\n    os.system("git " + cmd)\n    return "ok"\n`;
  const reported = (text) => findPySinks(text).some((h) => h.pattern === "command-injection" && h.tainted);
  for (const [name, head] of Object.entries({
    "a function of its own": 'def abort(code):\n    print("bad request", code)\n',
    "one from a helper module": "from helpers import abort\n",
    "Flask's, then another": "from flask import abort\nfrom helpers import abort\n",
    "Flask's, then rebound": "from flask import abort\nabort = print\n",
    "Flask's under another name, and one of its own": "from flask import abort as stop\nabort = print\n",
    "no import at all": "",
  })) it(`keeps the finding: ${name}`, () => expect(reported(app(head))).toBe(true));
  it("keeps the finding: an exit of an object that is not sys", () => expect(reported(app("class sys:\n    exit = print\n", "sys.exit(1)"))).toBe(true));
  for (const [name, head, stop] of [["flask", "from flask import abort\n"], ["werkzeug", "from werkzeug.exceptions import (\n    abort,\n)\n"], ["sys.exit", "import sys\n", "sys.exit(1)"], ["return", "", 'return "no"']]) {
    it(`still counts as a stop: ${name}`, () => expect(reported(app(head, stop))).toBe(false));
  }
});

describe("6. output folders below the root", () => {
  const SINK = 'const { exec } = require("child_process");\napp.get("/run", (req, res) => { exec("git " + req.query.cmd); });\n';
  for (const name of ["vendor", "dist", "build", "coverage"]) {
    it(`code in src/${name}/ is named in the verdict`, () => {
      put("package.json", '{"name":"t","version":"1.0.0"}');
      put("src/lib/ok.js", "console.log(1)\n");
      put(`src/${name}/run.js`, SINK);
      const r = run("--repo", ".");
      expect(r.stdout).toContain(`the code in \`src/${name}\``);
    });
  }
  it("one with no code in it is not, nor is one at the root", () => {
    put("src/lib/ok.js", "console.log(1)\n");
    put("src/dist/logo.txt", "x\n");
    put("dist/app.js", "console.log(1)\n");
    expect(run("--repo", ".").stdout).not.toMatch(/dist/);
  });
});

describe("7. texts that match the code", () => {
  it("explain_finding knows the post-quantum rule of the site scan", async () => {
    const tool = TOOLS.find((t) => t.name === "explain_finding");
    const { structured } = await tool.run({ id: "tls-pq-key-exchange" }, {});
    expect(structured.known).toBe(true);
    expect(structured.fix).toMatch(/X25519MLKEM768/);
    expect(structured.fix).not.toMatch(/certificate/i);
  });

  it("a project inside the project is named when only it has packages", () => {
    put("apps/api/package-lock.json", JSON.stringify({ name: "api", lockfileVersion: 3, packages: { "": { name: "api", dependencies: { a: "1.0.0" } }, "node_modules/a": { version: "1.0.0" } } }));
    put("apps/api/package.json", '{"name":"api","dependencies":{"a":"1.0.0"}}');
    put("index.js", "console.log(1)\n");
    const r = run(".");
    expect(r.stdout).toContain("the packages in `apps/api`");
    expect(r.stdout).not.toContain("penthera deps .");
  });
});
