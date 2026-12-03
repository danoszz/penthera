section: Site
docs: none, the preview server is a local development tool with no user-facing doc

- **The local preview server no longer serves a file next to its folder.** With the folder missing,
  `node site/serve.mjs` answered `/x%2f..` with `<folder>.html` from the parent directory. Every read
  now takes a path checked against the folder right before it.
