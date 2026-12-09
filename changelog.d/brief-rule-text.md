section: Fixed

- **Each item in the agent brief carries its own "Why it matters" line.** A
  code-pattern finding without a line of its own got the eval line: the CORS
  item on a Next.js app said a visitor could run their own code. CORS
  wildcards, `innerHTML`, SQL injection, path traversal, unsafe
  deserialization, error leaks and unguarded `JSON.parse` now each have their
  own line and first step, and a pattern the table does not know gets none,
  so the brief shows the finding's own description.
