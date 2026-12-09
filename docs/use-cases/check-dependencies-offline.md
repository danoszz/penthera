---
title: "Are my npm dependencies safe?"
sidebarTitle: "Are my dependencies safe?"
description: "penthera deps reads the packages you have installed and says what each one can do: install scripts, shell, network, reading your environment, lookalike names, known-malicious versions. Offline, no account."
---

> **Starter.** For "are my npm dependencies safe, and can I check them without
> sending my lockfile anywhere?"

Run `penthera deps` in your project folder. It reads `package-lock.json` and
the code in `node_modules` and reports what each package can do. It makes no
network request. It does not look up known vulnerabilities (CVEs), so run
`npm audit` as well.

```bash
npx penthera@2.5.0 deps
```

To see only what a branch changed, compare with the lockfile on main:

```bash
npx penthera@2.5.0 deps --base origin/main
```

To check a package before it is installed (this one contacts your npm
registry, and runs no package code):

```bash
npx penthera@2.5.0 install left-pad --dry-run
```

## What it checks

| Check | What it reports |
|---|---|
| Install scripts | `preinstall`, `install` and `postinstall` hooks, and whether one downloads and runs code |
| Shell, network, dynamic code | Packages that start processes, open connections, or run `eval` |
| Your environment | A package that reads the whole environment next to network code, the usual shape of a secret stealer |
| Obfuscation | Obfuscator-style identifiers and encoded blobs that are decoded and run |
| Attacks on AI tools | Writing to `~/.claude`, `~/.cursor` or `.mcp.json`, running an AI coding CLI, reading GitHub tokens |
| Lookalike names | A name one edit away from a popular package, checked against about 7,800 npm names that ship with Penthera |
| Known-malicious versions | Versions from named campaigns such as Shai-Hulud and s1ngularity, from the signed rule packs in each release |
| What an upgrade added | With `--base` or `--diff`: packages that are new or gained a capability |

It also reads Python lockfiles and a `.venv`. [Dependency risk](../commands/deps.md)
has the full table.

## What it does not check

- **Known vulnerabilities.** It reports what code can do, not which CVEs a
  version has. Every run says so. `npm audit` covers npm advisories, and
  `penthera --repo . --giants` runs osv-scanner if you have it installed.
- **Intent.** A build tool that starts a shell and a stealer that starts a
  shell both have the shell capability. Most findings land under Check first,
  for you to judge. The run still exits 1 when one of them is critical or high.
- **Campaigns newer than your version.** The known-bad list ships in releases
  and is not downloaded at run time. A package published yesterday is caught
  only if its code matches a rule.
- **Code that is not there.** It reads what is installed. A package that
  fetches its payload later is reported for the fetch, not for the payload.

## Example output

The Penthera repo builds a small project with eight made-up packages for its
tests, with
[`tests/fixtures/deps/build.js`](https://github.com/danoszz/penthera/blob/main/tests/fixtures/deps/build.js).
One package writes AI tool config from its install script, one sends the
environment over the network, and one is named `expresss`. None of the code is
run. This is the brief for `penthera deps` on it:

```
**Penthera: Review.** 8 problems (0 to act on, 8 to check first), 0 likely noise. Scanned: dependencies.

The CLI exits 1 on this: 5 critical or high findings outside Act on. Fix them, or write down why you accept them.

**Do this first** (`node_modules/setup-hooks/install.js:5`): Check setup-hooks@1.0.0: writes AI agent config in node_modules/setup-hooks/install.js:5.

### Check first

- **setup-hooks@1.0.0: writes AI agent config** [critical, likely match] in `node_modules/setup-hooks/install.js:5`. Writes AI assistant config (~/.claude, ~/.cursor, .mcp.json, Claude Desktop config).
- **setup-hooks@1.0.0: drives AI CLIs** [critical, likely match] in `node_modules/setup-hooks/install.js:8`. Runs an AI coding CLI (claude, gemini, q), the pattern used by the s1ngularity attack to search the disk for secrets.
- **setup-hooks@1.0.0: GitHub token harvesting** [critical, likely match] in `node_modules/setup-hooks/install.js:9`. Reads GitHub credentials: runs the gh CLI to print its token, reads gh's hosts file or git's credential store, or matches token-shaped strings next…

### Not checked

- Known vulnerabilities: this checks what packages can do, not CVE databases. `penthera --repo . --giants` runs osv-scanner if you have it.

### Next

- `penthera --repo . --giants`: Runs osv-scanner for known vulnerabilities, if you have it installed

**Not shown here:** 5 more groups to check first. All of it: the `brief` field of the same scan with `--json`.
```

The five groups it leaves out are in the JSON report: obfuscated code in
`fast-fmt`, the environment sent over the network by `net-helper`, a risky
install script, a second install script, and `expresss` one edit away from
`express`. The run exits 1.

## Next

- Stop a risky package before it lands: [the install firewall](../commands/install.md).
- Check every lockfile change on a pull request:
  [Penthera in CI](../commands/action.md).
- Check staged lockfile changes on each commit:
  [the pre-commit hook](../commands/hook.md).
