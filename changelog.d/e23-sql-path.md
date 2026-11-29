section: Detection

- **SQL injection and path traversal in JavaScript and TypeScript.** The eval and exec check now
  reports request data in SQL text (`.query(`, `.prepare(`, Prisma's `$queryRawUnsafe`,
  Sequelize's `literal(`, knex's `raw(` and `whereRaw(`) and in paths given to `fs` or
  `res.sendFile`. Query parameters and file contents are not counted. A frozen `Set` allowlist, a
  `path.resolve` plus `startsWith("/base/")` check, a plain character class inside SQL quotes and
  pg's `escapeIdentifier` narrow the value to an `info` note. Measured on the development half of
  BenchProctor (E23), JavaScript and TypeScript: path traversal Youden's J 72.2 points (Semgrep CE
  `p/default` −15.8 on the same cases), SQL injection 32.2 (Semgrep 2.6).
- **Narrowing is stricter after two blind reviews.** A narrowing statement must end in `;`, a
  guard must start a statement of its own, no function may sit between the guard and the sink,
  and a character class lowers a shell finding only as a later argument with no blank, dash, dot
  or slash. Fewer guarded calls become notes; none of the reviewers' bypasses does. One long line
  of calls no longer slows the check (381 s to 0.3 s at 4 MiB in the review's worst case).
