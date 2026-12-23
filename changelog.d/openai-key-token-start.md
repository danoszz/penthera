section: Fixed

- **No more OpenAI key alarm on words such as `risk-assessment…`.** The `sk-`
  key rules (OpenAI, its legacy format, Anthropic, OpenRouter) now need `sk-`
  to start a token. A letter or digit right before it glues it to a word
  (`risk-`, `task-`, `disk-`), unless it ends an escape (`\n`, `\x22`,
  `\u0022`, `\042`), a percent-encoding (`%22`, `%3D`, `%253D`) or a
  terminal color code (`\e[32m`). Masking before a model sees text, and in
  agent commands, still hides glued matches, so it hides at least what it hid
  before. Keys after `=`, `:`,
  quotes, backticks, `Bearer `, a line start, a URL parameter, a dash or an
  underscore still report. `penthera agents` and the hook use the same rule. The scanner now agrees with the output scrubber,
  which already skipped glued matches. The internal audit's accepted entry for
  the made-up word in `tests/scrub.test.js` is gone, since nothing fires there.
