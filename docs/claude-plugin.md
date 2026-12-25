---
title: "The Claude plugin"
sidebarTitle: "Claude plugin"
description: "Claude reads your app with a checklist and names the file and line."
---

> **Starter.** For "can Claude look at my app before I launch it, without another
> program?"

The plugin we send to Claude's plugin directory is text only: one skill and five
reference pages. Claude reads your project with that checklist. The plugin starts
no program, not the Penthera CLI either.

## What to ask

| You ask | You get |
|---|---|
| "Check my app before I launch it." | At most ten points, most serious first, each with the file, the line and what a stranger could do |
| "Can one user open another user's data?" | Claude follows your routes, sign-in and database rules, and answers that one question |
| "Is any secret key in the code that reaches the browser?" | The keys it found, with the value hidden, and what to do with a key that leaked |

Every answer ends with what was not checked. If you want a fix, the
skill tells Claude to show the change first and wait for your yes.

## What it is not

Here Claude does the reading, so it can miss things and can be wrong. The
[Penthera CLI](commands/scan.md) is different: its rules decide, and the same code gives
the same answer every time. Use the CLI in CI, or when you need a repeatable result.

## Your data

Claude reads files in the project you opened, like any file you ask it about,
under Anthropic's terms. The plugin itself sends nothing and keeps nothing. The skill tells
Claude to stay away from your live site and to show only the first characters of
a key. More in [Privacy and network use](privacy.md#the-claude-plugin).
