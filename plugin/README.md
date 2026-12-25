# Penthera for Claude

You built an app, and strangers are about to use it. This plugin has Claude read your
code first and look for the mistakes that hurt people most: a key anyone can copy, data
that opens for the wrong person, a payment that trusts the buyer, a bill without a limit.

Ask for it in your own words:

- "Check my app before I launch it."
- "Can one user open another user's data?"
- "Is any secret key in the code that reaches the browser?"
- "I want to add this dependency. What should I look at first?"

## What you get

A short list, most serious first. Every point names the file and the line, says in plain
words what a stranger could do with it, and how sure Claude is. The list ends with what
was not checked, so a quiet result is never mistaken for a clean one.

If you want a fix, the skill tells Claude to show the change first and wait for your yes.

## What is in the plugin

One skill with five reference pages, a manifest, an icon and the licence. It is text only:
no programs, no servers, and nothing that starts by itself.

The checklist comes from Penthera, an open source project that also makes a separate program.
That program is not part of this plugin, and the plugin does not need it or start it. Here
Claude does the reading, so it can miss things and can be wrong. Open the lines it names and
look for yourself.

## Your code and your data

The skill has Claude read files in the project you opened, the way it reads any file you
ask about. The plugin itself sends nothing and keeps nothing. The skill tells Claude to stay
away from your live site, and to show only the first characters of a key it finds.

## Licence

MIT. The licence text is in this folder.
