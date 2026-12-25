section: Docs

- **The Claude plugin and the skill now name every host a scan can contact.**
  They said a URL scan contacts only that URL. By default it also looks up DNS
  records, downloads the public Retire.js list and may fetch scripts the page
  loads from other hosts. `--offline` skips those. The privacy page was already
  right.
- **The Claude plugin no longer holds a command that adds the MCP server.** It
  links to the MCP docs, which have the command for each agent.
