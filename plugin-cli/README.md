# Penthera plugin

Penthera is an offline, rule-based cyber security agent for your own apps and AI
coding tools. Every finding comes from a rule you can read, and you can check
each one yourself. MIT licensed.

This folder is the plugin for Claude Code and Cowork. It holds the
Penthera skill (`skills/penthera`), which tells Claude how to scan your own
app, live URL, dependencies and agent setup with the Penthera CLI, explain the
findings and fix them with your approval.

The plugin starts no MCP server, and has no hooks and no scripts. Penthera also has
read-only MCP tools, which you add yourself:
[the MCP docs](https://github.com/danoszz/penthera/blob/main/docs/commands/mcp.md).

## Install

1. Install the Penthera CLI yourself, once. It needs Node.js 22 or later:

   ```bash
   npm install -g penthera@2.6.1
   ```

2. Add the plugin in Claude Code:

   ```bash
   /plugin marketplace add danoszz/penthera
   /plugin install penthera@penthera
   ```

The plugin downloads nothing and starts nothing by itself. The CLI has no runtime
dependencies and no install scripts. Checks of your code, packages and AI tool
setup run offline by default.

Three things to ask:

- "Check this project before I ship it."
- "Is it safe to add this package?"
- "Which of my AI tools can run commands or read my keys?"

## What it may do without asking

The skill pre-approves only reading files. Commands, Penthera's own included, and
file edits follow your Claude permission settings. Only when you ask, Penthera can
also add a git hook or a workflow file, or install an npm package.

The git hook runs the Penthera you installed. If that one is gone, the hook downloads the
same version from npm. The workflow for AI tool setup downloads it too, on GitHub.

## Data

By default Penthera reads your project on your machine and uploads none of it. Claude reads
the findings, as it reads any command output.

A scan of a live URL uses the network. Scan only a URL you are allowed to test:

- By default it sends no attack payloads. It does look for common paths, and sends one invalid
  login to `/api/login` and one GraphQL schema query. `--profile quick` skips the login.
- From 2.6.1 it doesn't send `DELETE`, `PUT` or `PATCH` by default, and leaves alone the
  routes in the app's OpenAPI file that name an action, such as `/cron` or `/delete`.
  Versions up to 2.6.0 could send them. An app that changes data on a plain visit to
  another address still does so: prefer a staging copy.
- By default it contacts that URL, looks up its mail records in DNS, downloads the
  public Retire.js list from GitHub or jsDelivr, and may fetch the scripts your
  page loads from other hosts, and from hosts those redirect to. `--offline` turns those
  extras off.
- `--recon`, `--all` and `--profile deep` also send the domain name to crt.sh, web.archive.org and
  otx.alienvault.com.
- `penthera deps --online` sends your package names, private ones too, to the npm registry.
- `penthera install` lets npm use the registry.

Two options send parts of your code to an Ollama model you choose: `--ai`, with known
secrets masked, and `--fix-model`, without masking. Both are off by default. A cloud model in Ollama forwards that code to ollama.com, so pick
one that runs on your computer if your code must stay there.

More detail is in the [privacy page](https://docs.penthera.org/privacy).

## More

- Website and public benchmark results: https://penthera.org
- Source and docs: https://github.com/danoszz/penthera
- Security policy: https://github.com/danoszz/penthera/blob/main/SECURITY.md
