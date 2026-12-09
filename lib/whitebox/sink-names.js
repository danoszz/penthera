/**
 * Shared tables for the sink scan (code-sinks.js) and the route records
 * (frameworks.js), so a source or sink added in one place reaches both
 * (Mythos A4, A6, 12 Nov 2026; checklist row 26, twin lists).
 *
 * Other readers of request data keep their own, narrower questions and are
 * named here so a change is made in each: missing-checks.js REQUEST_READ (does
 * a webhook read the body?) and attack-surface.js detectInputs (which fields).
 */

/**
 * Request data, as a regex source: Express and Koa fields, the Web Request API
 * (`await request.json()`, `request.formData()`, `request.url`, `nextUrl`), and
 * the readers of a URL or a form (`searchParams.get(`, `formData.get(`).
 * Additions only: every form main knew still matches.
 */
export const REQUEST_SOURCE = [
  String.raw`\b(?:req|request|ctx\.request)\.(?:body|query|params|headers|cookies|files?)\b`,
  String.raw`\b(?:req|request)\s*\.\s*(?:json|formData|text|arrayBuffer|blob)\s*\(`,
  String.raw`\b(?:req|request)\s*\.\s*(?:url|nextUrl)\b`,
  String.raw`\bnextUrl\s*\.\s*searchParams\b`,
  String.raw`\b(?:searchParams|formData)\s*\.\s*(?:get|getAll)\s*\(`,
  // E23 (2.6): Koa's own fields, raw bodies, Express getters, and a request cast in TypeScript.
  String.raw`\bctx\s*\.\s*(?:query|params|headers?|querystring|request\s*\.\s*(?:rawBody|header|querystring))\b`,
  String.raw`\bctx\s*\.\s*(?:cookies\s*\.\s*get|get)\s*\(`,
  String.raw`\b(?:req|request)\s*\.\s*(?:rawBody|signedCookies)\b`,
  String.raw`\breq\s*\.\s*(?:get|header)\s*\(`,
  String.raw`\(\s*(?:req|request)\s+as\s+[\w$.]+\s*\)\s*\.\s*(?:body|query|params|headers|cookies|files?|rawBody)\b`,
].join("|");

/** Module names whose functions run a string as code. */
export const VM_MODULE = String.raw`(?:node:)?vm`;
export const VM_METHODS = "runInContext|runInNewContext|runInThisContext|compileFunction";

/**
 * Any call that runs a string as code, for a route file's record: `eval(`,
 * `eval?.(`, `eval.call(`, `new Function(`, `Function(`, and the vm module's
 * runners. A name boundary keeps `retrieval(` out (Mythos B1).
 */
export const EVAL_ANY = String.raw`(?<![\w$])eval(?=\s*[(/?.)])|(?<![\w$.])(?:new\s+)?Function\s*\(|\bvm\s*\.\s*(?:${VM_METHODS})\s*\(|\bnew\s+vm\s*\.\s*Script\s*\(`;

// ── Python (E23, 2.6), read by py-sinks.js ─────────────────────────────────

/**
 * Python request data, as a regex source: Flask, Django (and DRF) and
 * Starlette/FastAPI fields and readers on an object named `request` (also
 * `self.request`). Route parameters are sources too (py-sinks.js reads them
 * from the decorators and Django's `def view(request, …)`).
 */
export const PY_REQUEST_SOURCE = [
  String.raw`\brequest\s*\.\s*(?:args|form|values|json|data|cookies|headers|files|GET|POST|COOKIES|META|FILES|body|query_params|path_params|environ|view_args|stream|query_string|url|full_path|path)\b`,
  String.raw`\brequest\s*\.\s*(?:get_json|get_data|body|form|json|stream)\s*\(`,
].join("|");

/** Python sinks by qualified name (after import aliases are resolved). */
export const PY_EVAL = new Set(["eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile"]);
/** Always run a shell. */
export const PY_SHELL = new Set(["os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput", "commands.getstatusoutput", "asyncio.create_subprocess_shell", "pty.spawn"]);
/** Run a shell with `shell=True`, or `["sh", "-c", cmd]`. */
export const PY_SHELL_OPTION = new Set(["subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen", "asyncio.create_subprocess_exec"]);
/** Turn bytes into live objects: unsafe on any data an attacker can shape. */
export const PY_DESERIALIZE = new Set(["pickle.loads", "pickle.load", "pickle.Unpickler", "cPickle.loads", "cPickle.load", "_pickle.loads", "_pickle.load", "dill.loads", "dill.load", "marshal.loads", "marshal.load", "jsonpickle.decode", "shelve.open", "pandas.read_pickle", "yaml.unsafe_load", "yaml.unsafe_load_all"]);
/** yaml loaders that are unsafe unless a safe Loader is named. */
export const PY_YAML_LOAD = new Set(["yaml.load", "yaml.load_all"]);
export const PY_YAML_SAFE_LOADER = /^(?:yaml\s*\.\s*)?(?:SafeLoader|CSafeLoader|BaseLoader|CBaseLoader)$/;
/** Methods and functions that run a SQL string. */
export const PY_SQL_METHODS = new Set(["execute", "executemany", "executescript", "raw", "extra", "mogrify"]);
export const PY_SQL_FUNCS = new Set(["sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text", "django.db.models.expressions.RawSQL", "django.db.models.RawSQL"]);

// ── Java (2.7), read by xxe.js ─────────────────────────────────────────────

/**
 * Java request data, as a regex source, for a file-level question (does this
 * servlet or controller read request or upload data?): the servlet API's
 * readers on a request object, and Spring and JAX-RS parameter annotations
 * and upload types. Read on code with string contents blanked.
 */
export const JAVA_REQUEST_SOURCE = [
  String.raw`\b(?:request|req|httpRequest|servletRequest|httpServletRequest)\s*\.\s*(?:getInputStream|getReader|getParameter|getParameterValues|getParameterMap|getPart|getParts|getHeader|getQueryString)\s*\(`,
  String.raw`@(?:RequestBody|RequestParam|RequestPart|RequestHeader|PathVariable|FormParam|QueryParam|FormDataParam)\b`,
  // A JAX-RS method that takes a body (its unannotated parameter is the request entity), and Spring's write mappings.
  String.raw`@(?:POST|PUT|PATCH|Consumes|PostMapping|PutMapping|PatchMapping)\b`,
  String.raw`\b(?:MultipartFile|Part|FileItem)\s+[A-Za-z_$][\w$]*\s*[,)=;]`,
].join("|");
