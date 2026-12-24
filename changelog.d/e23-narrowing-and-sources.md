section: Detection

- **Narrowed values at eval and shell sinks are notes, not findings.** When request data can
  only be a fixed string or a number by the time it reaches `eval`, `new Function`, `vm` or a
  shell command (an exact-match allowlist that exits, an anchored word list, a choice between
  two literals, `parseFloat`, a zod word-list check), Penthera reports an `info` note naming the
  value instead of a critical or high finding. Two separate checks must both agree; a guard on
  another name, a guard that doesn't always exit, a regex flag or a second declaration keeps
  the finding. In a JavaScript or TypeScript route file the route check still reports the call, so the exit code there
  does not change. Measured on the development half of BenchProctor (E23): eval false alarms on
  JavaScript and TypeScript went from 31 of 38 safe cases to 0 of 38.
- **More request sources for the eval and exec check.** Koa's `ctx.query`, `ctx.params`,
  `ctx.headers`, `ctx.cookies.get(` and raw bodies, Express's `req.get(`, NestJS parameters with
  `@Body()`, `@Headers()`, `@Param()` and other request decorators, TypeScript-annotated
  declarations, array destructuring, `for … of` loops and `push`. Command-injection recall on
  the same development half went from 21 of 38 to 38 of 38.
