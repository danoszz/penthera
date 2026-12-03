section: Detection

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
