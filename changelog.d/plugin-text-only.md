section: Changed

- **The plugin we send to Claude's plugin directory is now text only.** Claude reads your
  app with a checklist from Penthera's rules, names the file and line, and says
  what it did not check. It runs nothing, needs no Penthera on your computer, and
  tells Claude to ask before it changes anything. Findings there are Claude's reading, not the
  rules' verdict.
- **The plugin that runs the CLI moved to `plugin-cli/`.** The commands to add it
  from our own marketplace stay the same.
