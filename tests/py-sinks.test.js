/**
 * Python sinks (lib/whitebox/py-sinks.js) and their narrowing
 * (lib/whitebox/py-narrowing.js), E23. Sources are text in memory or files in
 * a temp dir; nothing is executed.
 */
import { describe, it, expect } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { findPySinks } from "../lib/whitebox/py-sinks.js";
import { scanCodeSinks } from "../lib/whitebox/code-sinks.js";
import { lexPy } from "../lib/whitebox/py-lex.js";

// Split so Penthera's own scans do not read these strings as sinks.
const EVAL = ["ev", "al"].join("");
const EXEC = ["ex", "ec"].join("");
const SYSTEM = ["sys", "tem"].join("");
const PICKLE = ["pic", "kle"].join("");

const flask = (body, extra = "") => `from flask import Flask, request\nimport os, subprocess, ${PICKLE}, yaml, re\n${extra}app = Flask(__name__)\n\n@app.route("/x", methods=["POST"])\ndef handler():\n${body}\n    return "ok"\n`;
const pats = (src) => findPySinks(src).map((h) => `${h.pattern}${h.tainted ? "!" : ""}`).sort();

describe("python sinks: what is found", () => {
  it("eval and exec of request data, and of a value it can't trace", () => {
    expect(pats(flask(`    ${EVAL}(request.args["q"])`))).toEqual(["eval!"]);
    expect(pats(flask(`    v = request.form.get("v", "")\n    ${EXEC}(str(v))`))).toEqual(["eval!"]);
    expect(pats(flask(`    v = load_from_db()\n    ${EVAL}(v)`))).toEqual(["eval"]);
    expect(pats(flask(`    ${EVAL}("1 + 1")`))).toEqual([]);
  });
  it("shell commands: os.system, shell=True, sh -c, aliases", () => {
    expect(pats(flask(`    os.${SYSTEM}("echo " + request.headers.get("ua", ""))`))).toEqual(["command-injection!"]);
    expect(pats(flask(`    c = request.args["c"]\n    subprocess.run("ls " + c, shell=True)`))).toEqual(["command-injection!"]);
    expect(pats(flask(`    c = request.args["c"]\n    subprocess.run(["/bin/sh", "-c", "ls " + c])`))).toEqual(["command-injection!"]);
    expect(pats(flask(`    c = request.args["c"]\n    subprocess.run(["/usr/bin/env", "bash", "-c", c])`))).toEqual(["command-injection!"]);
    expect(pats(`import subprocess as sp\nfrom os import ${SYSTEM} as run\nfrom flask import request\ndef f():\n    run(request.args["a"])\n    sp.Popen(request.args["b"], shell=True)\n`)).toEqual(["command-injection!", "command-injection!"]);
    expect(pats(`from flask import request\ndef f():\n    __import__("os").${SYSTEM}(request.args["a"])\n`)).toEqual(["command-injection!"]);
  });
  it("no shell, or no request data: not a command injection", () => {
    expect(pats(flask(`    subprocess.run(["echo", request.args["c"]], shell=False)`))).toEqual([]);
    expect(pats(flask(`    subprocess.run(["echo", request.args["c"]])`))).toEqual([]);
    expect(pats(flask(`    os.${SYSTEM}("make build")`))).toEqual([]);
  });
  it("SQL built from request data, and parameters that are not", () => {
    expect(pats(flask(`    q = request.args["q"]\n    cursor.execute(f"SELECT * FROM t WHERE name = '{q}'")`))).toEqual(["sql-injection!"]);
    expect(pats(flask(`    q = request.args["q"]\n    sql = "SELECT * FROM t WHERE id = " + q\n    db.execute(sql)`))).toEqual(["sql-injection!"]);
    expect(pats(flask(`    q = request.args["q"]\n    User.objects.raw("SELECT * FROM users WHERE name = '%s'" % q)`))).toEqual(["sql-injection!"]);
    expect(pats(flask(`    q = request.args["q"]\n    cursor.execute("SELECT * FROM t WHERE name = %s", (q,))`))).toEqual([]);
    expect(pats(flask(`    q = request.args["q"]\n    runner.execute(q)`))).toEqual([]); // not SQL text
  });
  it("deserialization: pickle and unsafe yaml, not yaml.safe_load", () => {
    expect(pats(flask(`    ${PICKLE}.loads(request.get_data())`))).toEqual(["deserialization!"]);
    expect(pats(flask(`    yaml.load(request.data)`))).toEqual(["deserialization!"]);
    expect(pats(flask(`    yaml.load(request.data, Loader=yaml.Loader)`))).toEqual(["deserialization!"]);
    expect(pats(flask(`    yaml.load(request.data, Loader=yaml.SafeLoader)`))).toEqual([]);
    expect(pats(flask(`    yaml.safe_load(request.data)`))).toEqual([]);
    expect(pats(flask(`    ${PICKLE}.loads(read_cache())`))).toEqual(["deserialization"]);
  });
  it("route parameters and Django view arguments are request data", () => {
    expect(pats(`from fastapi import FastAPI, Form, Depends\nimport os\napp = FastAPI()\n@app.post("/x")\nasync def f(field: str = Form(""), db = Depends(get_db)):\n    os.${SYSTEM}("echo " + field)\n    os.${SYSTEM}("echo " + db)\n`)).toEqual(["command-injection!"]);
    expect(pats(`import os\ndef view(request, slug):\n    os.${SYSTEM}("echo " + slug)\n`)).toEqual(["command-injection!"]);
    expect(pats(`from flask import Flask\nimport os\napp = Flask(__name__)\n@app.route("/x/<name>")\ndef f(name):\n    os.${SYSTEM}("echo " + name)\n`)).toEqual(["command-injection!"]);
  });
  it("taint through helpers, loops, appends and dataclasses", () => {
    expect(pats(flask(`    parts = []\n    for t in str(request.args["a"]).split(","):\n        parts.append(t)\n    data = " ".join(parts)\n    os.${SYSTEM}("echo " + data)`))).toEqual(["command-injection!"]);
    expect(pats(flask(`    data = run_it(request.args["a"])`, `def run_it(cmd):\n    os.${SYSTEM}(cmd)\n`))).toEqual(["command-injection!"]);
  });
  it("comments and strings are not code", () => {
    expect(pats(flask(`    # os.${SYSTEM}(request.args["a"])\n    s = "os.${SYSTEM}(request.args['a'])"\n    t = """\n    ${EVAL}(request.args['a'])\n    """`))).toEqual([]);
    expect(lexPy(`a = f"x{request.args['q']}y" # c`).expr).toContain("request.args");
  });
});

describe("python narrowing: real narrowing becomes a note", () => {
  const cases = [
    ["a number from float()", `    data = request.args.get("q", "")\n    try:\n        n = float(data)\n    except ValueError:\n        return "bad", 400\n    v = n\n    ${EVAL}(str(v))`, "eval-narrowed"],
    ["compile then exec of a choice", `    data = request.args.get("q", "")\n    c = "true" if str(data).lower() in ("1", "yes") else "false"\n    code = compile(str(c), "<rule>", "${EXEC}")\n    ${EXEC}(code)`, "eval-narrowed"],
    ["a not-in allowlist that returns", `    data = request.headers.get("ua", "")\n    if data not in ("ls", "date"):\n        return "no", 403\n    p = data\n    os.${SYSTEM}("echo " + str(p))`, "command-injection-narrowed"],
    ["re.fullmatch with a word list", `    data = request.args.get("o", "")\n    if not re.fullmatch("^(asc|desc)$", str(data)):\n        return "no", 400\n    p = data\n    ${EVAL}(str(p))`, "eval-narrowed"],
    ["an int in SQL", `    data = request.args.get("id", "")\n    try:\n        n = int(data)\n    except ValueError:\n        raise ValueError("bad")\n    p = n\n    db.execute("SELECT * FROM t WHERE id = " + str(p))`, "sql-injection-narrowed"],
  ];
  for (const [label, body, pattern] of cases) {
    it(label, () => expect([...new Set(pats(flask(body)))]).toEqual([pattern]));
  }
  it("the scan reports Python notes as info", () => {
    const dir = mkdtempSync(join(tmpdir(), "penthera-py-"));
    try {
      writeFileSync(join(dir, "app.py"), flask(cases[2][1]));
      const f = scanCodeSinks(dir);
      expect(f.map((x) => [x.title, x.severity])).toEqual([["Narrowed shell command in app.py", "info"]]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("python narrowing: fake narrowing stays a finding", () => {
  const g = (guard, after = "") => `    data = request.args.get("c", "")\n${guard}\n${after}    os.${SYSTEM}("echo " + str(data))`;
  const fakes = [
    ["the guard does not exit", g(`    if data not in ("ls",):\n        print("odd")`)],
    ["the guard exits only sometimes", g(`    if data not in ("ls",):\n        if request.args.get("strict"):\n            return "no"`)],
    ["the guard has an else", g(`    if data not in ("ls",):\n        return "no"\n    else:\n        print(1)`)],
    ["the guard is nested", g(`    if request.args.get("x"):\n        if data not in ("ls",):\n            return "no"`)],
    ["in, not not in", g(`    if data in ("ls",):\n        return "no"`)],
    ["the guard checks another name", `    data = request.args.get("c", "")\n    mode = request.args.get("m", "")\n    if mode not in ("ls",):\n        return "no"\n    os.${SYSTEM}("echo " + str(data))`],
    ["assigned again after the guard", g(`    if data not in ("ls",):\n        return "no"`, `    data = request.args.get("d", "")\n`)],
    ["re.match, not fullmatch", g(`    if not re.match("^(ls|cat)$", data):\n        return "no"`)],
    ["re.fullmatch with a flag", g(`    if not re.fullmatch("^(ls|cat)$", data, re.M):\n        return "no"`)],
    ["re.search", g(`    if not re.search("^(ls|cat)$", data):\n        return "no"`)],
    ["a class that allows a semicolon", g(`    if not re.fullmatch("^[a-z;]+$", data):\n        return "no"`)],
    ["a class with blanks, dots and dashes", g(`    if not re.fullmatch("^[a-zA-Z0-9 _.%\\\\-]+$", data):\n        return "no"`)],
    ["a narrow class as the whole command", `    data = request.args.get("c", "")\n    if not re.fullmatch("^[a-z]+$", data):\n        return "no"\n    os.${SYSTEM}(data)`],
    ["a class with \\\\s", g(`    if not re.fullmatch(r"^[\\s\\w]+$", data):\n        return "no"`)],
    ["a string, not a tuple", g(`    if data not in "ls cat":\n        return "no"`)],
    ["int is rebound in the file", `    int = lambda x: x\n    data = request.args.get("c", "")\n    n = int(data)\n    os.${SYSTEM}("echo " + str(n))`],
    ["the name is global", `    global data\n    data = request.args.get("c", "")\n    if data not in ("ls",):\n        return "no"\n    os.${SYSTEM}("echo " + str(data))`],
    ["a choice with a request branch", `    v = "a" if request.args.get("x") else request.args.get("y")\n    os.${SYSTEM}("echo " + v)`],
    ["a nested choice", `    v = "a" if request.args.get("x") else "b" if request.args.get("z") else request.args.get("y")\n    os.${SYSTEM}("echo " + v)`],
    ["float plus request text", `    n = float(request.args["a"]) + request.args["b"]\n    os.${SYSTEM}("echo " + str(n))`],
    ["a number assigned twice", `    n = float(request.args["a"])\n    n = request.args["b"]\n    os.${SYSTEM}("echo " + str(n))`],
    ["a loop target with the same name", `    n = float(request.args["a"])\n    for n in [request.args["b"]]:\n        pass\n    os.${SYSTEM}("echo " + str(n))`],
    ["the sink adds request data", g(`    if data not in ("ls",):\n        return "no"`).replace(`str(data))`, `str(data) + request.args["e"])`)],
    ["the guard comes after the sink", `    data = request.args.get("c", "")\n    os.${SYSTEM}("echo " + str(data))\n    if data not in ("ls",):\n        return "no"`],
    ["two statements on the guard's line", g(`    if data not in ("ls",): return "no"; data = request.args["d"]`)],
  ];
  for (const [label, body] of fakes) {
    it(label, () => expect(pats(flask(body))).toContain("command-injection!"));
  }
  it("a character class never narrows a shell command (blind review round 3, H2)", () => {
    for (const cmd of [`"echo " + str(p)`, `"cd /srv && " + p`, `"sudo " + p`]) {
      expect(pats(flask(`    data = request.args.get("o", "")\n    if not re.fullmatch("^[a-z0-9]+$", data):\n        return "no", 400\n    p = data\n    os.${SYSTEM}(${cmd})`)), cmd).toContain("command-injection!");
    }
  });
  it("a charset guard is not enough for eval or SQL", () => {
    expect(pats(flask(`    data = request.args.get("c", "")\n    if not re.fullmatch("^[a-z ]+$", data):\n        return "no"\n    ${EVAL}(data)`))).toContain("eval!");
    expect(pats(flask(`    data = request.args.get("c", "")\n    if not re.fullmatch("^[a-z0-9 ]+$", data):\n        return "no"\n    db.execute("SELECT * FROM t WHERE id = " + data)`))).toContain("sql-injection!");
  });
});

describe("python: blind review of round 2", () => {
  const sys = (body, extra = "") => flask(body, extra);
  it("H1: an f-string with a quote in a field doesn't hide the code after it", () => {
    expect(pats(`BANNER = f"""{'['}"""\n` + flask(`    os.${SYSTEM}(request.args["c"])`))).toContain("command-injection!");
    expect(pats(flask(`    x = f"{'('}"; os.${SYSTEM}(request.args["c"])`))).toContain("command-injection!");
    expect(pats(flask(`    os.${SYSTEM}(f"echo \\{request.args['c']}")`))).toContain("command-injection!");
  });
  it("H1: a string that never closes makes the file incomplete", () => {
    const why = [];
    findPySinks(`x = "open\nos.${SYSTEM}(request.args['c'])\n`, { onIncomplete: (r) => why.push(r) });
    expect(why.join()).toMatch(/never closes/);
  });
  const guarded = (extra) => `    cmd = request.args.get("c", "")\n    if cmd not in ("ls", "pwd"):\n        return "no"\n${extra}    os.${SYSTEM}("echo " + cmd)`;
  const stays = [
    ["N1: an NFKC twin of the name", guarded(`    \u{1D41C}\u{1D426}\u{1D41D} = request.args.get("d", "")\n`)],
    ["N2: a walrus split inside a triple-quoted f-string", guarded(`    log = f"""{(cmd\n        := request.args.get("d", ""))}"""\n`)],
    ["N5: not in a parenthesized string", `    cmd = request.args.get("c", "")\n    if cmd not in ("ls; cat /etc/passwd"):\n        return "no"\n    os.${SYSTEM}("echo " + cmd)`],
    ["N6: a frame write after the guard", guarded(`    sys._getframe().f_locals["cmd"] = request.args["d"]\n`)],
  ];
  for (const [label, body] of stays) it(label, () => expect(pats(sys(body))).toContain("command-injection!"));
  const intBody = `    data = request.args.get("c", "")\n    n = int(data)\n    os.${SYSTEM}("echo " + str(n))`;
  for (const [label, pre] of [
    ["N3: int as a tuple target", "int, _unused = (lambda v: v), 0\n"],
    ["N3: int in parentheses", "(int) = lambda v: v\n"],
    ["N3: int by walrus", "if (int := lambda v: v):\n    pass\n"],
    ["N4: from x import *", "from helpers import *\n"],
  ]) it(label, () => expect(pats(sys(intBody, pre))).toContain("command-injection!"));
  it("N3: int as a parameter", () => {
    expect(pats(`import os\nfrom flask import request\ndef run(int, value):\n    n = int(value)\n    os.${SYSTEM}("echo " + str(n))\n@app.route("/x")\ndef h():\n    run(lambda v: v, request.args["c"])\n`)).toContain("command-injection!");
  });
  it("N4: re imported from another module", () => {
    expect(pats(sys(`    data = request.args.get("o", "")\n    if not re.fullmatch("^(asc|desc)$", data):\n        return "no"\n    os.${SYSTEM}("sort " + data)`, "from helpers import re\n"))).toContain("command-injection!");
  });
  it("M1: taint through self.attr", () => {
    expect(pats(`from flask import request\nimport os\nclass V:\n    def get(self):\n        self.cmd = request.args["c"]\n        os.${SYSTEM}(self.cmd)\n`)).toEqual(["command-injection!"]);
  });
  it("M2: bash -lc, sudo sh -c, os.execl", () => {
    for (const call of [`subprocess.run(["bash", "-lc", request.args["c"]])`, `subprocess.run(["sudo", "sh", "-c", request.args["c"]])`, `os.execl("/bin/sh", "sh", "-c", request.args["c"])`, `os.execv("/bin/sh", ["sh", "-c", request.args["c"]])`]) {
      expect(pats(sys(`    ${call}`)), call).toEqual(["command-injection!"]);
    }
  });
  it("M3: SQL by .format, and no first-N cap a decoy can fill", () => {
    expect(pats(sys(`    Q = "SELECT * FROM t WHERE n = '{}'"\n    cursor.execute(Q.format(request.args["n"]))`))).toEqual(["sql-injection!"]);
    expect(pats(sys(`${"    sql = 'x'\n".repeat(80)}    sql = "SELECT * FROM t WHERE n = " + request.args["n"]\n    cursor.execute(sql)`))).toEqual(["sql-injection!"]);
  });
  it("H2, H3: many defs, guards and a wide local function stay fast", () => {
    const t = Date.now();
    findPySinks(sys("    pass") + `def f():\n    c = request.args["c"]\n    if c not in ("a", "b"):\n        return\n    os.${SYSTEM}("echo " + c)\n`.repeat(12000));
    const params = Array.from({ length: 5000 }, (_, i) => `a${i}`).join(", ");
    findPySinks(`from flask import request\nimport os\ndef f(${params}):\n    os.${SYSTEM}(a0)\nf(request.args["c"])\n${"f()\n".repeat(60000)}`);
    expect(Date.now() - t).toBeLessThan(15000);
  }, 30000);
});

describe("python: blind review of round 3", () => {
  it("H1: taint through a method call on a tainted name", () => {
    expect(pats(flask(`    data = request.get_json()\n    cmd = data.get("cmd")\n    os.${SYSTEM}("echo " + cmd)`))).toEqual(["command-injection!"]);
    expect(pats(flask(`    c = request.args["c"]\n    c2 = c.strip()\n    os.${SYSTEM}(c2)`))).toEqual(["command-injection!"]);
  });
  it("M3: built-ins rebound after a colon, in a list target or a for list", () => {
    const body = `    data = request.args.get("c", "")\n    n = int(data)\n    os.${SYSTEM}("echo " + str(n))`;
    for (const pre of ["if True: int = lambda v: v\n", "[int] = [lambda v: v]\n", "[int := (lambda v: v)]\n", "for [int] in [[lambda v: v]]: pass\n"]) {
      expect(pats(flask(body, pre)), pre).toContain("command-injection!");
    }
    // An annotation is not a rebinding.
    expect(pats(flask(body, "class F:\n    payload: str = ''\n"))).toEqual(["command-injection-narrowed"]);
  });
  it("M5: a quote as a format-spec fill character, and deep nesting, keep the finding", () => {
    expect(pats(`BANNER = f"""{'x':'^10}"""\n` + flask(`    os.${SYSTEM}(request.args["c"])`))).toContain("command-injection!");
    const why = [];
    const deep = `${'f"{'.repeat(70)}1${'}"'.repeat(70)}\n`;
    const hits = findPySinks(deep + flask(`    os.${SYSTEM}(request.args["c"])`), { onIncomplete: (r) => why.push(r) });
    expect(hits.map((h) => h.pattern)).toContain("command-injection");
    expect(why.length).toBeGreaterThan(0);
  });
  it("L4: a blank line after the function doesn't turn narrowing off", () => {
    const src = flask(`    data = request.args.get("c", "")\n    if data not in ("ls", "pwd"):\n        return "no"\n    os.${SYSTEM}("echo " + data)`) + "\n\n\n@app.route('/y')\ndef y():\n    return 'y'\n";
    expect(pats(src)).toEqual(["command-injection-narrowed"]);
  });
});

describe("python: re-review of the round-3 fixes", () => {
  it("N3: a rebinding after a ';' or a walrus in an annotation", () => {
    const body = `    data = request.args.get("c", "")\n    n = int(data)\n    os.${SYSTEM}("echo " + str(n))`;
    for (const pre of ["x: str; int = lambda v: v\n", "x: (int := (lambda v: v)) = 1\n"]) expect(pats(flask(body, pre)), pre).toContain("command-injection!");
  });
  it("N4: a walrus-looking format spec doesn't swallow the lines after it", () => {
    expect(pats(`x = 1\nS = f"{x:='}" # '\n` + flask(`    os.${SYSTEM}(request.args["c"])`))).toContain("command-injection!");
  });
  it("N6: deeply nested format specs don't throw", () => {
    const deep = `S = f"{${"x:{".repeat(8000)}${"}".repeat(8000)}"\n`;
    expect(findPySinks(deep + flask(`    os.${SYSTEM}(request.args["c"])`), { onIncomplete() {} }).map((h) => h.pattern)).toContain("command-injection");
  });
  it("the second read narrows nothing: a fake guard in a string lowers no finding", () => {
    const deep = `${'f"{'.repeat(70)}1${'}"'.repeat(70)}\n`;
    const doc = `    """\n    if data not in ("ls",):\n        return "no"\n    """\n`;
    const hits = findPySinks(deep + flask(`    data = request.args.get("c", "")\n${doc}    os.${SYSTEM}("echo " + data)`), { onIncomplete() {} });
    expect(hits.map((h) => h.pattern)).toContain("command-injection");
  });
  it("N1: long lines of mentions stay fast", () => {
    const t = Date.now();
    findPySinks(flask(`    cmd = request.args.get("c", "")\n    if cmd not in ("a", "b"):\n        return\n    os.${SYSTEM}("echo " + cmd)`) + `X = [${"cmd, ".repeat(100000)}]\n` + `print(${"int, ".repeat(100000)})\n`);
    expect(Date.now() - t).toBeLessThan(10000);
  }, 30000);
});

describe("python: final review", () => {
  it("a format spec inside a sink call keeps the finding", () => {
    for (const body of [`    n = 3\n    cmd = request.args["c"]\n    os.${SYSTEM}(f"echo {n:>3} " + cmd)`, `    t = 1.5\n    p = request.args["p"]\n    subprocess.run(f"ls {t:.2f} {p}", shell=True)`, `    uid = request.args["u"]\n    n = 3\n    cur.execute(f"SELECT * FROM t WHERE id = {uid} LIMIT {n:d}")`]) {
      expect(pats(flask(body)).filter((p) => p.endsWith("!")), body).toHaveLength(1);
    }
  });
  it("verification review: a walrus padded, after a backslash or on the next line; nested calls stay fast", () => {
    const body = `    data = request.args.get("c", "")\n    n = int(data)\n    os.${SYSTEM}("echo " + str(n))`;
    for (const pre of [`def g(x=(int${" ".repeat(60)}:= lambda v: v)):\n    pass\n`, "D = {'a': (int \\\n    := lambda v: v)}\n", "D = {'a': (int\n    := lambda v: v)}\n"]) {
      expect(pats(flask(body, pre)), pre).toContain("command-injection!");
    }
    const t = Date.now();
    findPySinks(flask(`    x = ${"f(".repeat(20000)}f"{n:>3}"${")".repeat(20000)}\n    os.${SYSTEM}(request.args["c"])`), { onIncomplete() {} });
    expect(Date.now() - t).toBeLessThan(10000);
  }, 30000);
  it("a walrus on int anywhere voids narrowing", () => {
    const body = `    data = request.args.get("c", "")\n    n = int(data)\n    os.${SYSTEM}("echo " + str(n))`;
    for (const pre of ["D = {\n    'a': (int := lambda v: v),\n}\n", "def g(x=(int := lambda v: v)):\n    pass\n"]) expect(pats(flask(body, pre)), pre).toContain("command-injection!");
  });
});

describe("python: the walk and the work", () => {
  it("skips virtualenvs, caches and test files", () => {
    const dir = mkdtempSync(join(tmpdir(), "penthera-py-"));
    try {
      for (const d of [".venv/lib", "venv", "__pycache__", "pkg"]) mkdirSync(join(dir, d), { recursive: true });
      const bad = flask(`    os.${SYSTEM}(request.args["a"])`);
      for (const p of [".venv/lib/x.py", "venv/y.py", "__pycache__/z.py", "pkg/test_a.py", "pkg/a_test.py", "conftest.py"]) writeFileSync(join(dir, p), bad);
      writeFileSync(join(dir, "pkg/app.py"), bad);
      expect(scanCodeSinks(dir).map((f) => f.file)).toEqual(["pkg/app.py"]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  it("stays fast on a large crafted file", () => {
    const unit = `    d = request.args.get("c", "")\n    if d not in ("ls",):\n        return "no"\n    p = d\n    os.${SYSTEM}("echo " + str(p))\n`;
    const src = flask(unit.repeat(5000) + `    x = (${"(".repeat(2000)}${")".repeat(2000)})\n    s = "${" ".repeat(200000)}`);
    const t = Date.now();
    findPySinks(src);
    expect(Date.now() - t).toBeLessThan(15000);
  }, 30000);
});
