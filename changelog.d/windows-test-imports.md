section: Fixed
docs: none, tests only

- **The timed child-process tests run on Windows.** Five test files handed a module's absolute
  path to `import()` inside a spawned child, or rewrote main's relative imports to absolute
  paths. On Windows Node reads `D:\...` as a URL with the scheme `d:` and refuses it
  (`ERR_UNSUPPORTED_ESM_URL_SCHEME`), so 24 tests failed before measuring anything. They now
  pass `pathToFileURL(path).href`, which is the same import on Linux and macOS.
