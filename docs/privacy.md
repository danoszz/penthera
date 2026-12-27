---
title: "Privacy and network use"
sidebarTitle: "Privacy and network"
description: "Penthera has no telemetry."
---

> **Pro.** For "what does it send over the network?"

Penthera has no telemetry. It does not collect, store or send usage data, analytics or personal information to us or to any third party.

This applies to the CLI, the dashboard and the npm package. The website, [penthera.org](https://penthera.org), is separate: it counts anonymous page views and load times with Vercel Web Analytics and Speed Insights, which set no cookies. The browser check on the site never sends the files you paste; its Content-Security-Policy allows only those two counters.

The site also counts a few named events with Web Analytics, to see how many checks run and how many lead to an install: a check ran (and whether it returned a report or an error), a copy button was used (which one, such as "install", "mcp", or "repo-result" for the code-scan command next to a check result), and a link was followed (which one: GitHub, npm, @penthera_org on X, the Pro waitlist or the report download; "github-star-result" is the Star on GitHub link next to a check result). An event carries its name and that one label, nothing else: never the URL or host you checked, the score, or anything you type or paste. Like page views, events set no cookies. The Pro waitlist is an email you write and send yourself: the form only fills it in, and penthera.org stores nothing from it.

One page does keep something: the sign-up form at penthera.org/beta. It stores the email address you type and the day you sent it, in a list at Upstash, and we use it only to write to you about the beta. If you also claim a username, it stores that name next to your address. Whoever asks for the same name sees that it is taken, and never by whom. It keeps no IP address and sets no cookie. Write to daan@penthera.org to be taken off. When the beta ends, we delete every address and username that has no account.

- **Scan traffic goes to the target you name.** Auth tokens passed with `--auth-bearer`, `--auth-cookie`, or `PENTHERA_*` env vars are sent only to that target.
- **A URL scan sends more than page visits.** The quick and standard profiles try about 130 common addresses and send one GraphQL schema query. Standard also sends one invalid login to `/api/login`. Neither sends attack payloads. From 2.6.1 neither sends `DELETE`, `PUT` or `PATCH`, and both leave alone the routes in your OpenAPI file that name an action, such as `/cron` or `/delete` ([what still can change data](METHODOLOGY.md#non-destructive-by-default)).
- **Every request identifies itself** as `penthera/<version> (+https://github.com/danoszz/penthera)`, so a target's operator can tell where the traffic comes from. Override it with `--user-agent`.
- **Reports stay local.** A scan from the command line writes a report only when you ask for one, for example with `-o report.json`. The setup wizard and the dashboard save theirs in `reports/` in your project.
- **Every scan lists the third-party hosts it contacted** besides the target, in the terminal summary and in the report's "Network egress" section.

Without `--offline`, a scan may contact these third parties:

| Host | When | What it learns |
|---|---|---|
| `raw.githubusercontent.com`, `cdn.jsdelivr.net` | Retire.js check (standard and deep profiles) | That someone downloaded the public database. Nothing about your target. |
| `crt.sh`, `web.archive.org`, `otx.alienvault.com` | `--recon`, `--all` and `--profile deep` | The target domain. |
| CDN hosts serving your page's `<script src>`, and hosts they redirect to | Retire.js check, when a script's version can only be read from its contents | That someone fetched that public script. |

Other commands stay local unless you opt in. One exception: the git hook downloads the same Penthera version from npm if the installed one is gone. `penthera deps` makes no network requests by default. With `--online` it sends GET requests for public package metadata to the npm registry (`registry.npmjs.org`, or your `npm_config_registry`), so the registry learns your package names, private ones included. `penthera install` lets npm talk to your configured registry. `--suppliers` contacts the domains you list. `--giants-online` runs other scanners that contact their own services. `--fix-model` talks only to a local Ollama on `127.0.0.1:11434`. It sends up to 12,000 characters of one code file, and does not mask secrets in it. If you name an Ollama cloud model there, Ollama forwards that code to ollama.com, and `--fix-model` doesn't ask first, as `--ai` does. Name a model that runs on your computer.

`penthera mcp` talks to your agent over stdin and stdout and opens no port. Of its tools, only `scan_url` uses the network, and it stays on the target and the hosts you listed with `--allow-host`. A redirect may also move between the apex and `www.`, or to a subdomain of the target, never to a sibling or a parent host. It never contacts the hosts above, and it uses the vendored Retire.js snapshot. Without `--offline` it makes the same DNS lookups as a URL scan. See [docs/commands/mcp.md](commands/mcp.md).

### The Claude plugin

The plugin we send to Claude's plugin directory is text only. It has Claude read files in the project you opened; it starts no program, not this CLI either, and sends nothing itself. What Claude reads is handled like the rest of your conversation with Claude, under Anthropic's terms. The other plugin, from our own marketplace, runs this CLI, and the rest of this page applies to it.

### Secrets in what Penthera writes

Every output goes through one secret scrubber (`lib/scrub.js`): the terminal
report, `--json`, the JSON, Markdown and SARIF reports, the evidence bundle,
the brief, the share card, MCP results, error messages and progress lines. It
masks every value with a known shape, the way findings show secrets: the
secret scan's fixed-shape rules (provider prefixes such as `sk_live_`, `ghp_`,
`AKIA`, `sk-ant-`, and private key blocks), JWTs, `sb_secret_`, Stripe test
and webhook secrets, Slack, npm, GitLab, SendGrid and Vercel Blob tokens, the
password in a URL, and the token after `Bearer`. It masks before any text is
cut to length, so half a key never shows. A secret with no fixed shape (a
password in a `name = value` line) is masked by the rule that found it, not by
the scrubber.

### AI mode: `--ai`

AI mode is off unless you turn it on, and asks every run. Penthera itself talks
only to Ollama on `127.0.0.1:11434`. What reaches the model is parts of your
code with recognised secrets masked. See [ai-mode.md](ai-mode.md).

| Route | What Penthera sends | What you should know |
|---|---|---|
| Rules only (no `--ai`) | Nothing new | No question is asked |
| `--ai` with a local model | Code parts, secrets masked, to Ollama on `127.0.0.1`. Nothing else | The model runs on this computer, and the report lists every host Penthera contacted |
| `--ai` with an Ollama cloud model | Code parts, secrets masked, to Ollama on `127.0.0.1`, which forwards them to ollama.com | Your code leaves this computer, under Ollama's terms. Only after a second screen where you type the host, or `--ai-consent ollama-cloud` |
| `penthera verify` | Nothing. It reads a file and your checkout | Your agent and its model provider handled your code, under their terms |

Penthera checks the address and the model. It cannot see whether something on
this computer forwards port 11434 elsewhere. Each consent is logged to
`~/.penthera/consent.jsonl` on this computer only, and never used to skip a
question.

The dashboard keeps one thing between restarts: the word Simple or Advanced, in
`~/.penthera/ui.json`. It holds no paths and nothing about a project.

### Fully local: `--offline`

```bash
penthera http://localhost:3000 --offline
```

With `--offline`, the HTTP client refuses every host except the scan target. A redirect may only move between the apex and `www.` (`example.com` to `www.example.com`, or back), or down to a subdomain of the target (`example.com` to `app.example.com`). It never moves to a sibling or a parent host: `one.vercel.app` never follows to `two.vercel.app`, and `app.example.com` never to `example.com`. On a platform that gives each customer a host, a sibling is someone else's site, and this holds on every platform, listed or not. In practice:

- **Recon is skipped.** No queries go to crt.sh, the Wayback Machine or OTX.
- **The Retire.js database comes from the snapshot vendored in the package** (`lib/data/retire-jsrepository.json.gz`), refreshed by `scripts/refresh-retire-db.mjs`. The source URL, fetch date and SHA-256 sit next to it in `retire-jsrepository.meta.json`, so you can check it against upstream. Online scans fall back to the snapshot too when the live download fails.
- **Third-party scripts are not fetched.** A refused request is listed in the report as an inconclusive probe, not passed over silently.
- **`--suppliers` is refused**, because it rates third-party domains.
- **DNS:** reaching a remote target needs DNS. The SPF, DMARC and MX lookups of the email check are skipped with `--offline`. A `localhost` or IP target needs no DNS at all.

Penthera never fetches rules or code at runtime, except the public Retire.js list named above, which is data. Templates, wordlists and the vulnerability database ship in the package.

### Inconclusive probes

When a probe's requests time out, fail or are refused by `--offline`, the scan records `{ probe, url, message }` in `result.errors`. The terminal summary shows "N probes inconclusive", and the Markdown report lists each one. A probe that could not run is not a clean result.

Scan only targets you are authorized to test. See [Ethics and authorization](https://github.com/danoszz/penthera/blob/main/README.md#ethics-and-authorization).
