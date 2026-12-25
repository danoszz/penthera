# Penthera plugin

Penthera is an offline, rule-based cyber security agent for your own apps and AI
coding tools. Every finding comes from a rule you can read, and you can check
each one yourself. MIT licensed.

This folder is the plugin for Claude Code and Cowork. It holds the
Penthera skill (`skills/penthera`), which tells Claude how to scan your own
app, live URL, dependencies and agent setup with the Penthera CLI
(`npx -y penthera@2.6.0`), explain the findings and fix them with your approval.

The plugin starts no MCP server. To use Penthera's read-only MCP tools as well,
add the server yourself:

```bash
claude mcp add penthera -- npx -y penthera@2.6.0 mcp
```

The tools scan inside your project, never apply fixes and run no shell. Other
agents: see [the MCP docs](https://github.com/danoszz/penthera/blob/main/docs/commands/mcp.md).

## Install

In Claude Code:

```bash
/plugin marketplace add danoszz/penthera
/plugin install penthera@penthera
```

Penthera needs Node.js 22 or later. The first run downloads the `penthera` package
from npm. It has no runtime dependencies and no install scripts. Checks of your
code, packages and AI tool setup then run offline by default.

Three things to ask:

- "Check this project before I ship it."
- "Is it safe to add this package?"
- "Which of my AI tools can run commands or read my keys?"

## What it may do without asking

The skill pre-approves only reading files. Commands, Penthera's own included, and
file edits follow your Claude permission settings. Only when you ask, Penthera can
also add a git hook or a workflow file, or install an npm package.

## Data

Penthera reads your project on your machine and uploads none of it. Claude reads
the findings, as it reads any command output.

A scan of a live URL uses the network. Scan only a URL you are allowed to test:

- By default it contacts that URL, looks up its mail records in DNS, downloads the
  public Retire.js list from GitHub or jsDelivr, and may fetch the scripts your
  page loads from other hosts. `--offline` turns those extras off.
- `--recon` and `--all` also send the domain name to crt.sh, web.archive.org and
  otx.alienvault.com.
- `penthera deps --online` asks the npm registry about your packages.

All of it is listed in the [privacy page](https://docs.penthera.org/privacy).

## More

- Website and public benchmark results: https://penthera.org
- Source and docs: https://github.com/danoszz/penthera
- Security policy: https://github.com/danoszz/penthera/blob/main/SECURITY.md
