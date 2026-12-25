section: Changed

- **The Claude plugin and the skill no longer download Penthera for you.** You install
  the CLI once with `npm install -g penthera@<version>`, and Claude uses that one.
  Before, the skill told Claude to fetch it through npx when it was missing. Anthropic's
  plugin directory holds plugins that run a downloaded package.
