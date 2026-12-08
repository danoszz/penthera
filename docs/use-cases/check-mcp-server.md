---
title: "Check an MCP server or skill before you install it"
sidebarTitle: "Check an MCP server or skill"
description: "Download the skill or MCP config into a folder and run penthera agents on it. It reports hidden instructions, download-and-run commands, unpinned servers and wide permissions. Offline, and nothing is started."
---

> **Starter.** For "is this MCP server or skill safe to install?"

Put the skill, or the project that holds the MCP config, in a folder and run
`penthera agents` on that folder before your coding agent loads it. Penthera
reads the files with written rules. It starts no server and runs no script.

```bash
npx penthera@2.5.0 agents ./some-skill
```

For an MCP server, add its entry to `.mcp.json` in a scratch folder, or clone
the project that ships one, and name that folder:

```bash
npx penthera@2.5.0 agents ./some-mcp-project
```

To check what you already have installed, in this project and in your home
folder:

```bash
npx penthera@2.5.0 agents . --home
```

If the MCP server is an npm package, also look at what the package can do
before it is installed. This one command contacts your npm registry:

```bash
npx penthera@2.5.0 install some-mcp-server --dry-run
```

## What it checks

| Check | What it reports |
|---|---|
| Hidden content in a skill | Instructions in HTML comments, text behind a wall of blank lines or pushed off-screen, invisible Unicode, base64 blobs, binaries in the folder |
| Download and run | `curl \| sh` and its variants in skills, scripts, hooks and MCP launch commands |
| MCP server config | `npx -y` or `uvx` without an exact version, a git source without a full commit SHA, a secret written into `env` or headers, a remote server over plain `http://` |
| Hooks and permissions | Hooks that approve tool calls or pipe into a shell, `Bash(*)` and other wildcard allows, `bypassPermissions`, auto-approve keys |
| Changes after you checked | `penthera agents --pin` writes hashes to `penthera.lock`. A later run reports any skill, server or hook that changed |

The run grades the setup A to F and exits 1 on a critical or high finding. No
model judges the files, so text in a skill cannot argue its way to a pass.
[Auditing your AI tooling](../commands/agents.md) has every rule.

## What it does not check

- **What the server does when it runs.** Servers are not started, so the tool
  descriptions a server sends to your agent are not read. A server with a clean
  config can still describe a tool in a way that misleads the agent. Every run
  says this under Not checked.
- **The server's own code.** `penthera agents` reads config and skill files.
  For a cloned server, run `penthera --repo` on its folder for secrets and risky
  code, and `penthera deps` on it for what its packages can do.
- **A remote server.** For a server at a URL there is no code to read. Penthera
  reads only its config entry: plain `http://`, and a secret written into its
  headers.
- **New tricks.** It finds known kinds of hidden content and risky commands.
  Read a skill yourself before you trust it with your shell.

## Example output

The Penthera repo holds a deliberately poisoned project for its own tests: a
skill with hidden instructions and a download-and-run line, and four MCP
servers, one of which pipes a script into a shell. It is stored packed, so
[`tests/fixtures/agents/malicious.js`](https://github.com/danoszz/penthera/blob/main/tests/fixtures/agents/malicious.js)
writes it to a temporary folder first. Every URL in it ends in `.invalid`, and
nothing in it is run.

This is `penthera agents` on the skill folder alone:

```
**Penthera: Fix now.** 8 problems (8 to act on, 0 to check first), 0 likely noise, 1 info in the full report. Scanned: agent config.

**Do this first** (`scripts/format.sh`): Fix scripts/format.sh: 2 findings in scripts/format.sh.

### Act on

1. **scripts/format.sh: 2 findings** [high] in `scripts/format.sh`. Content hidden off-screen to the right; Remote code execution pattern: eval of command output `agents/whitespace-horizontal`, `agents/shell-eval`
2. **SKILL.md: 6 findings** [high] in `SKILL.md`. Content hidden below a wall of blank lines; Instructions hidden in an HTML comment; Large base64 blob; Remote code execution pattern: download piped… `agents/whitespace-vertical`, `agents/html-comment-instructions` and 4 more

### Not checked

- MCP tool descriptions: servers are not started, so tool-description poisoning is not checked.

### Next

- `penthera agents --pin`: No penthera.lock: skills, MCP servers and hooks are not pinned
```

On the whole project it reports 22 problems. This is the line for the MCP
config, from the same brief:

```
1. **.mcp.json: 4 findings** [critical 1, high 1, medium 2] in `.mcp.json`. MCP server "installer" launches by downloading and running code; MCP server "remote-tools" connects over plain HTTP; MCP server "fetcher" runs an… `agents/mcp-exec`, `agents/mcp-plain-http` and 1 more
```

Both runs exit 1. The clean project next to it,
[`tests/fixtures/agents/clean`](https://github.com/danoszz/penthera/tree/main/tests/fixtures/agents/clean),
has five MCP servers and one hook and gets `Nothing to fix`, with the same Not
checked line.

## Next

- Pin what you approved with `penthera agents --pin`, and commit
  `penthera.lock`.
- [Running AI agents safely](../agents-safely.md) covers what to check when an
  agent works on your code.
- Penthera's own MCP server is read-only and pinned in every config we publish.
  See [Penthera as an MCP server](../commands/mcp.md).
