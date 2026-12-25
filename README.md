# Penthera

**Check your vibe-coded app for leaked keys, open data and risky packages before you launch.**

[![npm](https://img.shields.io/npm/v/penthera?color=0000ed)](https://www.npmjs.com/package/penthera)
[![npm downloads](https://img.shields.io/npm/dm/penthera?color=0000ed&label=downloads)](https://www.npmjs.com/package/penthera)
[![GitHub stars](https://img.shields.io/github/stars/danoszz/penthera?color=0000ed)](https://github.com/danoszz/penthera/stargazers)
![node](https://img.shields.io/badge/node-%E2%89%A522-0000ed)
![license](https://img.shields.io/badge/license-MIT-0000ed)
[![CI](https://github.com/danoszz/penthera/actions/workflows/ci.yml/badge.svg)](https://github.com/danoszz/penthera/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/danoszz/penthera/badge)](https://scorecard.dev/viewer/?uri=github.com/danoszz/penthera)
[![Socket](https://socket.dev/api/badge/npm/package/penthera)](https://socket.dev/npm/package/penthera)
[![Glama MCP server score](https://glama.ai/mcp/servers/danoszz/penthera/badges/score.svg)](https://glama.ai/mcp/servers/danoszz/penthera)

```bash
npx penthera@2.6.1 .
```

One command. It reads your code, your packages and your AI tools. It says what
to fix first, and what it didn't check.

Free. MIT, no telemetry. No account. Runs on your machine. Needs Node.js 22 or later.

<img src="assets/demo.gif" alt="A 12-second loop: npx penthera sets up a project, an offline scan runs in the terminal, the dashboard shows the verdict in Simple mode and the triage matrix in Advanced mode, and a fix is approved" width="760">

| **135** readable rules | **0** runtime dependencies | **6** read-only MCP tools | **0** requests past loopback in the benchmark |
|---|---|---|---|

**No terminal?** [Check your live site](https://penthera.org). Passive, nothing stored.

**What it can't do:** it finds known kinds of mistakes, not new ones. It
doesn't prove that login, access rules or payments are right. It doesn't
replace a person testing your app.

**How it compares:** [next to Snyk, Socket, Semgrep, ZAP and GitHub](#how-it-fits-with-other-tools).

**Who builds it:** [Daan van der Zwaag](docs/trust.md#who-builds-it), part-time and in the open.

[Start](#start-in-30-seconds) | [What it checks](#what-it-checks) | [Benchmarks](#public-benchmarks) | [Trust](#why-you-can-trust-it) | [Other tools](#how-it-fits-with-other-tools) | [Docs](docs/index.md)

---

## Start in 30 seconds

**In your terminal.** Go to your project folder and run:

```bash
npx penthera
```

It looks at your setup and asks what to check. You get a grade per area and
three things to fix first. It scans your running app only after you say the app
is yours. It commits nothing and pushes nothing ([guided start](docs/commands/init.md)).

**In your coding agent.** Pick yours. Then say "run Penthera on this repo".

| Agent | Run this |
|---|---|
| Claude Code, plugin (skill only, runs the CLI) | `claude plugin marketplace add danoszz/penthera`, then `claude plugin install penthera@penthera` |
| Claude Code, MCP server only | `claude mcp add penthera -- npx -y penthera@2.6.1 mcp` |
| Codex | `codex mcp add penthera -- npx -y penthera@2.6.1 mcp` |
| GitHub Copilot CLI | `copilot plugin marketplace add danoszz/penthera`, then `copilot plugin install penthera@penthera` |
| GitHub Copilot in VS Code | the `code --add-mcp` line in [mcp.md](docs/commands/mcp.md#github-copilot) |
| Gemini CLI | `gemini extensions install https://github.com/danoszz/penthera` |
| Cursor, Windsurf | the JSON in [mcp.md](docs/commands/mcp.md#cursor-and-windsurf) |
| Any agent that reads skills | `npx skills add danoszz/penthera` |

Lovable, Bolt, Base44, Replit, v0, Zed, JetBrains or Kiro?
[Setup for each tool](docs/integrations.md).

**In a container.**
`docker build -t penthera . && docker run --rm penthera https://your-app.example`

## What it checks

| Your worry | What Penthera looks at | Command |
|---|---|---|
| Did I leak a key? | Your code, for secrets and AI keys | [`penthera --repo .`](docs/commands/scan.md) |
| What can a stranger see? | Your running app: headers, open files, login page, routes | [`penthera <url>`](docs/commands/scan.md) |
| Is this package OK? | What each npm and Python package can do, and what an upgrade added | [`penthera deps`](docs/commands/deps.md) |
| What can my AI tools do? | Skills, MCP servers, hooks and permissions | [`penthera agents`](docs/commands/agents.md) |

Then it helps you fix it. By default it shows each change and
waits for your yes ([`penthera agent --loop`](docs/commands/fix.md)). Then it
scans again to see if the fix worked.

| `penthera ui`, Simple, dark | `penthera ui`, Advanced, light |
|---|---|
| ![The dashboard in Simple mode, dark: the verdict, problems in plain words and one problem open](assets/dashboard/ui-dark.jpg) | ![The dashboard in Advanced mode, light: a project's tabs, the triage matrix and a finding open](assets/dashboard/ui-light.jpg) |

**Rules decide. AI may only propose.** Every finding comes from a rule you can
read, and shows the file and line. With `--ai`, a local model can point at more
places to look. Whether that finds more is not measured yet
([AI mode](docs/ai-mode.md)).

**Exit codes.** `0`: nothing critical or high. `1`: critical or high. `2`: the
scan was incomplete or refused.

<details>
<summary><b>Every job and its command</b></summary>

**Before you deploy**

| Job | What Penthera does | Command |
|---|---|---|
| Test the app | Scans your localhost or preview URL (TLS, headers, CORS, cookies, auth, JWT, IDOR, OAuth, OpenAPI; injection and fuzzing only when you ask, after a confirmation) and your repository (routes, trust boundaries, code-execution sinks, secrets including AI keys) | [`penthera <url> --repo .`](docs/commands/scan.md) |
| Check your runtimes | Whether the PHP, nginx, Apache, Node.js, Python, OpenSSL or MongoDB version you run is affected by a known advisory, from the signed advisories pack | [Runtime advisories](docs/runtime-advisories.md) |
| Fix and verify | Applies deterministic fix recipes on a local branch, re-scans to prove they worked, and remembers the result. Never pushes | [`penthera agent --loop`](docs/commands/fix.md) |
| Block it at commit time | Stops secrets, risky agent config and dependency changes before they are committed | [`penthera hook install`](docs/commands/hook.md) |

**What you build with**

| Job | What Penthera does | Command |
|---|---|---|
| Vet dependencies | Shows what every npm and Python package can do (install scripts, shell, network, env, obfuscation), what an upgrade added, lookalike names and licenses | [`penthera deps --base main`](docs/commands/deps.md) |
| Guard installs | Shows what a new package brings before any install script runs, and stops it under your policy | [`penthera install <pkg>`](docs/commands/install.md) |
| Review pull requests | Comments the dependency capability diff on every PR that touches the lockfile | [GitHub Action](docs/commands/action.md) |
| Audit your AI tooling | Checks skills, MCP servers, hooks, plugins and rule files for hidden instructions, unpinned servers, over-broad permissions and silent updates | [`penthera agents --home`](docs/commands/agents.md) |
| Work from your agent | Six read-only MCP tools: scan the repo, check dependencies, audit AI tooling, runtime advisories, explain a finding, a passive URL scan | [`penthera mcp`](docs/commands/mcp.md) |

**After you ship**

| Job | What Penthera does | Command |
|---|---|---|
| Report and prove | Writes reports for developers, owners and auditors; a hashed, signable evidence bundle; NIS2 and CRA readiness reports and drafts | [`penthera <url> --audience auditor --evidence out/`](docs/evidence.md) |
| See it all | A local dashboard on 127.0.0.1. Simple mode for non-programmers: a one-sentence verdict, problems in plain words, and a check-and-fix mode with Apply, Skip and Stop per change. Advanced adds dependencies, AI tooling, history and evidence | [`penthera ui`](docs/dashboard.md) |
| Keep watching | Scheduled checks of production for drift: certificates, headers, new endpoints, keys in bundles, new CVEs in your SBOM | on the [roadmap](ROADMAP.md) |

Every finding carries a severity, a confidence label (`confirmed`, `likely`,
`potential`, `needs-human-review`), its evidence and the research behind it.
Reports come out as Markdown, JSON and SARIF. Compliance output is readiness
tooling, not a certification and not legal advice. All flags:
[docs/commands/](docs/commands/README.md).

</details>

<details>
<summary><b>How far each part has been taken</b></summary>

| Part | Status |
|---|---|
| Scans: URL, repo, dependencies, AI tooling, installs, pre-commit hook | **Stable**: in every release since 1.x, covered by the tests and the release gate |
| Fix loop and local dashboard (`penthera ui`) | **Stable**; the dashboard was redesigned in 1.9.0 |
| MCP server, Agent Skill, Claude Code plugin | **Stable**, since 1.9.0 |
| Gemini CLI extension | **Stable**: it installs the newest release (2.6.1) |
| Evidence bundles, NIS2 and CRA drafts | **Stable** as readiness tooling, not a certification |
| AI mode (`--ai`) | **Experimental**: whether it finds more than the rules alone is not measured yet ([AI mode](docs/ai-mode.md)) |
| Live check on [penthera.org](https://penthera.org) | **Beta**: passive only, [terms](docs/live-check-terms.md) |

</details>

How it works inside, with diagrams: [under the hood](docs/METHODOLOGY.md#under-the-hood).

## Public benchmarks

Other people built these datasets. We ran Penthera and the free tools on them
and scored all of them the same way. We split each dataset in half first. We
improved Penthera on one half and scored it once on the other. The scoring
rules were written down before that run
([protocol](docs/research/prereg/E11b-improvement-study.md)).

<!-- public-benchmarks:start -->
| Benchmark | Score | Penthera 1.9.0 | **Penthera 2.0.0** | Rank among free tools | Best other free tool |
|---|---|---|---|---|---|
| [Leaked secrets (Samsung CredData)](https://penthera.org/benchmarks/secrets) | F1 | 0.18 | **0.74** | **2nd of 10** | deepsecrets 0.78 |
| [Malicious npm packages (DataDog)](https://penthera.org/benchmarks/npm-malware) | caught minus false alarms | 0.57 | **0.71** | **1st of 6, tied 1st to 3rd** ⁴ | malcontent 0.63 |
| [Malicious PyPI packages (DataDog)](https://penthera.org/benchmarks/pypi-malware) | caught minus false alarms | 0.74 | **0.82** | **1st of 8, tied 1st to 3rd** ⁴ | GuardDog 0.74 |
| [Injection bugs in JS libraries (SecBench.js)](https://penthera.org/benchmarks/js-injection) | found in the right file | 0.16 | **0.70** | **1st of 8, tied 1st to 4th** ⁴ | odgen 0.68 |

⁴ A tied range is a rank interval: the range Penthera's rank fell in, in 95% of 10,000 bootstrap redraws of each tool's counts (on SecBench.js, of its 64 test bugs). Penthera alone came out first in 76% of the redraws on npm, 82% on PyPI and 60% on SecBench.js. Exploratory: computed after the registered ranking.

Leaked secrets: 2nd by F1, the registered score; 1st by F0.5, which weighs precision more (0.82 against deepsecrets 0.80); 2nd by F2, which weighs recall more (0.68 against deepsecrets 0.77).

Some ranked tools are barely in the contest. Other ranked tools scoring below 0.10: 1 of 9 on CredData (trufflehog); 3 of 5 on npm (clamav, yara, ossgadget); 4 of 7 on PyPI (clamav, ossgadget, bandit4mal, aura); 1 of 7 on SecBench.js (njsscan).

If 1 package in 1,000 were malicious, the share of Penthera's malware flags that would be right: npm, about 2.7% at the top of the false-alarm interval (it raised no false alarm on that sample); PyPI, about 1.6% at the measured false-alarm rate, 0.9% at the top of its interval. Exploratory, like the rank intervals.

<details><summary>Every tool, every number (95% intervals)</summary>

#### Leaked secrets (Samsung CredData)

| Rank | Tool | Precision | Recall | F1 |
|---:|---|---|---|---|
| 1 | deepsecrets 2.2.0 | 0.80 [0.79, 0.82] | 0.77 [0.75, 0.78] | 0.78 |
| 2 | **Penthera** 2.0.0 | 0.89 [0.87, 0.90] | 0.64 [0.62, 0.66] | 0.74 |
| 3 | noseyparker 0.24.0 | 0.76 [0.74, 0.78] | 0.62 [0.60, 0.64] | 0.69 |
| 4 | gitleaks 8.30.1 | 0.85 [0.84, 0.86] | 0.37 [0.35, 0.39] | 0.52 |
| 5 | ripsecrets 0.1.11 | 0.65 [0.64, 0.67] | 0.35 [0.33, 0.37] | 0.45 |
| 6 | kingfisher 2.14.0 | 0.96 [0.94, 0.97] | 0.29 [0.28, 0.31] | 0.45 |
| 7 | detect-secrets 1.5.0 | 0.30 [0.29, 0.31] | 0.53 [0.51, 0.56] | 0.38 |
| 8 | secretlint 13.0.7 | 0.92 [0.89, 0.94] | 0.19 [0.18, 0.21] | 0.32 |
| 9 | whispers 2.4.0 | 0.46 [0.43, 0.50] | 0.09 [0.08, 0.10] | 0.15 |
| 10 | trufflehog 3.99.3 | 0.40 [0.35, 0.45] | 0.05 [0.05, 0.07] | 0.10 |
| – | credsweeper 1.19.4 ¹ | 1.00 [1.00, 1.00] | 0.98 [0.98, 0.99] | 0.99 |
| – | Penthera 1.9.0 | 0.56 [0.51, 0.60] | 0.10 [0.09, 0.12] | 0.18 |
| | Free tools, mean / median | 0.68 / 0.76 | 0.36 / 0.35 | 0.43 / 0.45 |

#### Malicious npm packages (DataDog)

| Rank | Tool | Caught | False alarms on benign packages | Caught minus false alarms |
|---:|---|---|---|---|
| 1 | **Penthera** 2.0.0 | 0.71 [0.62, 0.78] (79/112) | 0.00 [0.00, 0.02] (0/150) | 0.71 |
| 2 | malcontent 1.27.1 (bf280ad6), yara-x 1.21.0 | 0.68 [0.59, 0.76] (76/112) | 0.05 [0.03, 0.10] (8/150) | 0.63 |
| 3 | GuardDog 3.2.0 ² | 0.62 [0.52, 0.70] (69/112) | 0.03 [0.01, 0.07] (4/150) | 0.59 |
| 4 | ossgadget 0.2.20 (414b6a59) | 0.94 [0.88, 0.97] (105/112) | 0.89 [0.83, 0.93] (133/150) | 0.05 |
| 5 | clamav 1.5.4 | 0.01 [0.00, 0.05] (1/112) | 0.00 [0.00, 0.02] (0/150) | 0.01 |
| 6 | yara yara-python 4.5.4 (YARA 4.5), YARA-Forge core 20261004 | 0.00 [0.00, 0.03] (0/112) | 0.00 [0.00, 0.02] (0/150) | 0.00 |
| – | osv-scanner 2.6.0 ³ | 0.90 [0.83, 0.94] (101/112) | 0.01 [0.00, 0.04] (1/150) | 0.90 |
| – | Penthera 1.9.0 | 0.57 [0.48, 0.66] (64/112) | 0.00 [0.00, 0.02] (0/150) | 0.57 |

#### Malicious PyPI packages (DataDog)

| Rank | Tool | Caught | False alarms on benign packages | Caught minus false alarms |
|---:|---|---|---|---|
| 1 | **Penthera** 2.0.0 | 0.87 [0.81, 0.92] (131/150) | 0.05 [0.03, 0.10] (8/150) | 0.82 |
| 2 | GuardDog 3.2.0 ² | 0.85 [0.79, 0.90] (128/150) | 0.11 [0.07, 0.17] (16/147) | 0.74 |
| 3 | malcontent 1.27.1 (bf280ad6), yara-x 1.21.0 | 0.93 [0.87, 0.96] (139/150) | 0.22 [0.16, 0.29] (32/147) | 0.71 |
| 4 | yara yara-python 4.5.4 (YARA 4.5), YARA-Forge core 20261004 | 0.25 [0.18, 0.32] (37/150) | 0.00 [0.00, 0.03] (0/147) | 0.25 |
| 5 | clamav 1.5.4 | 0.00 [0.00, 0.02] (0/150) | 0.00 [0.00, 0.03] (0/147) | 0.00 |
| 6 | ossgadget 0.2.20 (414b6a59) | 0.77 [0.70, 0.83] (116/150) | 0.97 [0.93, 0.99] (143/147) | -0.20 |
| 7 | aura 2.1 (SourceCode-AI/aura b40e6dd2) | 0.59 [0.51, 0.67] (88/149) | 0.83 [0.75, 0.88] (100/121) | -0.24 |
| 8 | bandit4mal lyvd/bandit4mal 03ba95f3 (bandit 1.6.3 fork) | 0.59 [0.51, 0.67] (89/150) | 0.84 [0.78, 0.89] (124/147) | -0.25 |
| – | Penthera 1.9.0 | 0.83 [0.77, 0.88] (125/150) | 0.09 [0.06, 0.15] (14/150) | 0.74 |
| – | osv-scanner 2.6.0 ³ | 0.74 [0.66, 0.80] (110/149) | 0.00 [0.00, 0.03] (0/147) | 0.74 |

#### Injection bugs in JavaScript libraries (SecBench.js)

| Rank | Tool | Command injection | Code injection | Both |
|---:|---|---|---|---|
| 1 | **Penthera** 2.0.0 | 35/47 | 10/17 | 0.70 [0.58, 0.80] |
| 2 | odgen c5157ee | 36/46 | 6/16 | 0.68 [0.55, 0.78] |
| 3 | codeql 2.27.2 (used under the GitHub CodeQL terms, for research on open-source code) | 37/47 | 4/17 | 0.64 [0.52, 0.75] |
| 4 | eslint-plugin-security 4.2.0 | 32/47 | 9/17 | 0.64 [0.52, 0.75] |
| 5 | semgrep 1.180.0 | 15/47 | 9/17 | 0.38 [0.27, 0.50] |
| 6 | graudit 849d7c7 | 12/47 | 10/17 | 0.34 [0.24, 0.47] |
| 7 | bearer 2.1.1 | 14/47 | 0/17 | 0.22 [0.14, 0.33] |
| 8 | njsscan 1.0.1 | 2/45 | 1/15 | 0.05 [0.02, 0.14] |
| – | semgrep, every file 1.180.0 (another setting of semgrep, not ranked) | 16/47 | 9/17 | 0.39 [0.28, 0.51] |
| – | Penthera 1.9.0 | 0/47 | 10/17 | 0.16 [0.09, 0.26] |

A rank is shown only where at least 5 other free tools were measured; otherwise "–". The rank column orders tools by score, and close scores can swap places. Penthera's 95% rank interval (bootstrap, exploratory): 2nd on CredData, 1st to 3rd on npm, 1st to 3rd on PyPI, 1st to 4th on SecBench.js.

Paid tools (GitGuardian, Socket, Snyk, Phylum, Semgrep Pro) publish no results on these benchmarks, so they are not in the tables.

Published elsewhere, on other datasets (context, not comparable):

- [A comparative study of software secrets reporting by secret detection tools (2023): nine tools on SecretBench, ggshield included](https://arxiv.org/abs/2307.00714)
- [How effective are npm malicious package detectors? (2026): eleven detectors on their own benchmark](https://arxiv.org/abs/2603.27549)
- [Cutting the Gordian knot: detecting malicious PyPI packages (USENIX Security 2026): GuardDog, Bandit4Mal and OSSGadget on PyPI](https://arxiv.org/abs/2601.16463)
- [Study of JavaScript static analysis tools for vulnerability detection in Node.js packages (2023): nine tools incl. CodeQL, NodeJsScan, ODGen](https://www.researchgate.net/publication/367088656)

¹ Not ranked: trained on this dataset by its authors. ² Found most samples in this dataset, so its rate is inflated by construction. ³ Not ranked: a lookup of already-reported packages, not detection.

</details>
<!-- public-benchmarks:end -->

**What these numbers don't show.** A benchmark is not your code. CredData
replaces real secrets with look-alikes, which favors pattern rules like ours
over tools that verify keys. The free tools ran on their defaults, while
Penthera was tuned on the other half. GuardDog helped build the malware dataset.

<details>
<summary><b>Our own tests, and how to repeat all of this</b></summary>

| Measure | Result | Sample |
|---|---|---|
| Precision, bundled benchmark | 0.92, 95% CI 0.74 to 0.98 | 22 true and 2 false positives |
| Recall, bundled benchmark | 0.96, 95% CI 0.79 to 0.99 | 1 miss, [explained](bench/RESULTS.md) |
| Requests past loopback during the benchmark | 0 | Enforced by a network guard |
| Public benchmarks (E11b), sealed test half | 1st on npm and PyPI malware (tied 1st to 3rd), 1st on JS library injection bugs (tied 1st to 4th), 2nd on leaked secrets | 4 public datasets, up to 10 free tools each ([results](bench/public/RESULTS.md#e11b-final-the-sealed-test-half-scored-once-2026-10-25), [summary](#public-benchmarks)) |
| E10 pilot, known-vulnerable apps | Precision 0.88, 95% CI 0.78 to 0.93. Recall 0.07 before fixes, 0.71 (CI 0.45 to 0.88) after | 14 root causes in Juice Shop and DVNA ([results](bench/known-vuln/RESULTS-after-fixes.md)). No run logs in, so it doesn't cover login or access rules |
| Detection rules, all readable | 135 in this release: 16 URL scan templates, 27 secret and AI-key patterns, 15 dependency capabilities, 47 AI-tooling rules, 5 fix recipes, and 25 rules in the signed rule packs | [Rule packs](docs/rule-packs.md) |

The bundled benchmark is 24 findings in small labs we wrote ourselves. It
catches regressions; it does not measure real-world accuracy. The E10 pilot
used one labeller and is not independent: the fixes were written after seeing
the misses on the same two apps. On WebGoat, held out, recall stayed at 2 of 9.
Accuracy on real projects is experiment E1, pre-registered and not yet run.
Intervals are Wilson.

The release gate fails if precision or recall drops by more than 0.02.
Experiments are [pre-registered](docs/research/prereg/) and published either way.
Each design choice cites its source: 158 verified
[references](docs/references.md). What Penthera cannot see:
[known limitations](docs/METHODOLOGY.md#known-limitations).

To reproduce every public table, get the sealed split with
`npm run bench:public -- --fetch-split`, then run
`npm run bench:public -- --split test --final` and
`npm run bench:public -- --competitors --split test --final`. Refresh our own
counts with `npm run docs:numbers` and `npm run bench`.

</details>

Cite this repository with the button on GitHub or [CITATION.cff](CITATION.cff)
([APA and BibTeX](docs/METHODOLOGY.md#how-to-cite)).

## Why you can trust it

- **It runs on your machine.** No cloud. `--offline` limits network traffic to
  the target you named. Every report lists the hosts it contacted
  ([network use](docs/privacy.md)).
- **We tested it unplugged.** Same result twice, and the same with the network
  blocked, on macOS and Ubuntu ([E17 results](bench/offline/RESULTS.md)). The
  test can't watch `git`, which Penthera uses only for local commands.
- **It doesn't attack.** Default scans send no attack payloads. `--deep`,
  `--fuzz`, `--adaptive` and `--all` do. They ask for a confirmation bound to
  the target, and the traffic is rate-limited. They can change data, so read
  [what active modes can change](docs/commands/scan.md#what-active-modes-can-change) first.
- **It asks first.** The fix loop works on a local branch, asks before every
  change by default, and never pushes or opens pull requests. A model may
  propose a fix; a deterministic re-scan and your tests decide.
- **It downloads no rules.** They ship inside releases as signed, versioned
  [rule packs](docs/rule-packs.md). Add your own with `--rules <dir>`.
- **You can verify a release.** npm provenance, a maintainer approval with 2FA,
  SHA-pinned CI, CodeQL and OpenSSF Scorecard. Every release passes an
  [internal audit](docs/internal-audit.md) of eight gates
  ([latest report](audit/REPORT.md)).

Which test holds which claim: the [claim map](docs/claims.md). Why we built it
this way: the [manifesto and FAQ](docs/MANIFESTO.md).

## OK, but how do I know Penthera itself is safe and not malware?

Don't take our word for it. Check, in about five minutes.

1. **Count what it installs.** In an empty folder, run `npm install penthera@2.6.1`.
   Good: `added 1 package`. It has no dependencies and no install scripts
   ([package.json](package.json)).
2. **See who built it.** In that folder, run `npm audit signatures`. Good: one
   verified signature and one verified attestation. The
   [npm page](https://www.npmjs.com/package/penthera) names the commit and workflow.
3. **Cut the network.** In your project, run `npx penthera@2.6.1 .` once. Turn
   Wi-Fi off and run `npx --offline penthera@2.6.1 .`. Good: the same findings.
4. **Look for changes.** Run `git status`. Good: nothing new. Fixes wait for
   your yes, unless you pass `--yes` or `--auto low`.
5. **Ask your own AI.** Open the folder from step 1 and paste:

   > Read node_modules/penthera. List every place it uses the network, starts a
   > program or writes a file, with file and line. Don't trust the comments.

Scanning a live URL does go online, to your site and a few
[listed hosts](docs/privacy.md). `--offline` keeps it to your site.

**What this doesn't prove.** Today's result says nothing about the next version,
so pin the one you checked. Penthera is young (on npm since August 2026), and
no outside company has audited it. [More checks](docs/trust.md#check-it-yourself).

## How it fits with other tools

Penthera works next to the tools you already use. Each page says where the other
tool goes further, and how to run the two together.

| | Focus | Where it runs | How it decides |
|---|---|---|---|
| **Penthera** | Your app, dependencies and AI tooling; fixes; EU evidence | Your machine or CI, offline | Readable deterministic rules, with evidence |
| [Socket](docs/compare/socket.md) | Supply-chain risk across package registries | Cloud service, GitHub App, CLI | Registry-scale package analysis, including AI review |
| [Snyk](docs/compare/snyk.md) | Known vulnerabilities in dependencies, code, containers, IaC | Cloud service, IDE, CLI | Curated vulnerability database plus static analysis |
| [GitHub Dependabot and code scanning](docs/compare/github.md) | Known-CVE alerts, update PRs, CodeQL | GitHub | Advisory database, CodeQL queries |
| [OWASP ZAP](docs/compare/zap.md) | Dynamic testing of web apps | Your machine or CI | Active and passive scan rules |
| [Semgrep](docs/compare/semgrep.md) | Static analysis of your own code | Your machine, CI, cloud platform | Pattern rules, plus a paid cross-file engine |

All comparisons: [docs/compare/](docs/compare/README.md).

**Have some of these already?** `--giants` runs the free scanners on your
machine after Penthera's own scan: gitleaks, TruffleHog, Semgrep, osv-scanner,
Trivy, Checkov, nuclei and ZAP. You get one report. Nothing is downloaded or
uploaded. We don't claim the combination finds more
([giants](docs/commands/giants.md), [what we measured](bench/public/RESULTS.md)).

```bash
penthera giants              # which tools you have
penthera --repo . --giants   # Penthera, then each installed tool
```

## Start here

| You want to know | Read |
|---|---|
| Is my app secure? | [I'm new](docs/index.md#1-im-new), then [scan](docs/commands/scan.md) |
| What should my small team do about security now? | [A Practical Guide to Security for 2027](docs/security-guide-2027.md): 10 steps, each with the command and its limit |
| Is this package or MCP server safe? | [deps](docs/commands/deps.md), [install](docs/commands/install.md), [agents](docs/commands/agents.md) |
| Is Penthera itself safe to run? | [Five checks you can do](#ok-but-how-do-i-know-penthera-itself-is-safe-and-not-malware), [trust](docs/trust.md) |
| How do I use it from my coding agent? | [MCP server](docs/commands/mcp.md), [skill](docs/commands/skill.md), [agents safely](docs/agents-safely.md) |
| How do I put it in CI? | [The GitHub Action](docs/commands/action.md), [scan in CI](docs/commands/scan.md#ci-integration) |
| What do I give my auditor? | [Evidence bundles](docs/evidence.md), [NIS2](docs/compliance-nis2.md), [CRA](docs/compliance-cra.md) |
| How do I run the fix loop? | [Fix and verify](docs/commands/fix.md), [the local loop](docs/local-loop.md) |

The full map: [docs/index.md](docs/index.md).

## Ethics and authorization

Penthera sends HTTP requests to the targets you give it, and some modes
(`--deep`, `--fuzz`, `--adaptive`, `--all`) send attack payloads, after a
confirmation.
Scan only what you own, what you have written authorization to test, or local
environments you control. Do not use it to probe third-party systems,
exfiltrate data, disrupt services, or harm anyone. Unauthorized testing may
break computer-misuse laws such as the US CFAA, the UK Computer Misuse Act, and
their EU equivalents. When in doubt, do not scan.

The software is provided "as is", without warranty. The author accepts no
liability for misuse, and you are responsible for making sure every scan you
run is lawful. The live check on penthera.org has its own
[terms](docs/live-check-terms.md).

## Building in public

| | Where it stands | Read more |
|---|---|---|
| **Latest release** | 2.6.1 (2026-12-25) on npm `latest`: a URL scan no longer sends delete or overwrite requests to the app it checks. If you scanned an app that publishes an OpenAPI file with an earlier version, read the changelog. 2.6.0: `penthera .` checks your code, your packages and your AI tool setup in one run, and a pass names what was not checked. New rules read Python, SQL text, file paths and XML parsers. Some runs that were green will now fail. 2.5.0 brought `penthera diff`, which shows only the findings your branch added. | [CHANGELOG](CHANGELOG.md), [roadmap](ROADMAP.md) |
| **Research** | Public benchmarks (E11b) published: on a sealed half of four public datasets, 1st of the free tools on npm and PyPI malware (tied 1st to 3rd), 1st on JS library injection bugs (tied 1st to 4th), 2nd on leaked secrets ([summary](#public-benchmarks)). E10 pilot published: precision 0.88, recall 0.07 to 0.71 on two known-vulnerable apps after fixes (one labeller, not independent; a re-run is pending because default scans no longer send login checks). E1 on real code is pre-registered; E8 (agent guardrails) is a draft | [E11b results](bench/public/RESULTS.md), [E10 results](bench/known-vuln/RESULTS.md), [E1 pre-registration](docs/research/prereg/E1-real-world-accuracy.md), [agents safely](docs/agents-safely.md) |
| **Next** | Real-world precision and recall with intervals (E1), published whatever the result | [Roadmap: next](ROADMAP.md#next), [research plan](docs/vision-2.0.md) |

[![Star history](https://api.star-history.com/svg?repos=danoszz/penthera&type=Date)](https://star-history.com/#danoszz/penthera&Date)

<a href="assets/walkthrough.mp4"><img src="assets/walkthrough-poster.jpg" alt="Walkthrough video: setup, a scan, the dashboard in Simple and Advanced mode, one fix approved, the report" width="760"></a>

[Watch the 80-second walkthrough](assets/walkthrough.mp4): setup, a scan, the dashboard, a fix approved, the report. Demo data, no sound, captions in the video.

## How Penthera is built

With a lot of help from AI: 91% of the commits up to v1.7.0 were written with
Claude (Anthropic) through Claude Code. The maintainer directs and reviews them,
and each carries an `AI-Assisted:` trailer. Generated code passes the same gates
as any change. The full story: [docs/genai.md](docs/genai.md).

## Contributing and support

Clone it. Run `npm install`, then `npm test`. Read
[CONTRIBUTING.md](CONTRIBUTING.md), or [AGENTS.md](AGENTS.md) if you are a coding
agent. Next up: the [roadmap](ROADMAP.md) and the
[research plan](docs/vision-2.0.md).

Did it find something, or miss something? [Tell us](https://github.com/danoszz/penthera/issues)
or join the [Discussions](https://github.com/danoszz/penthera/discussions).
A star helps other makers find it.

Penthera is free and stays free. You can
[sponsor its maintenance](https://github.com/sponsors/danoszz). That pays for
maintainer time and buys no influence over findings
([tiers](docs/funding/sponsor-tiers.md)).

## License

MIT. See [LICENSE](LICENSE). Report vulnerabilities in Penthera itself through
[SECURITY.md](SECURITY.md).
