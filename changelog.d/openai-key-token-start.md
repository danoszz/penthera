section: Fixed

- **No more OpenAI key alarm on words such as `risk-assessment…`.** The `sk-`
  key rules (OpenAI, its legacy format, Anthropic, OpenRouter) now need `sk-`
  to start a token. A letter or digit right before it glues it to a word
  (`risk-`, `task-`, `disk-`), unless it ends an escape (`\n`, `\x22`,
  `"`) or a percent-encoding (`%22`, `%3D`). Keys after `=`, `:`,
  quotes, backticks, `Bearer `, a line start, a URL parameter, a dash or an
  underscore still report. The scanner now agrees with the output scrubber,
  which already skipped glued matches. The internal audit's accepted entry for
  the made-up word in `tests/scrub.test.js` is gone, since nothing fires there.
