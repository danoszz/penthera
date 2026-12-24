section: Fixed

- **A file saved as UTF-16 is named, not read as empty.** PowerShell's `>` saves
  files that way. A `requirements.txt`, SQL migration, workflow, `Dockerfile` or
  `.nvmrc` in UTF-16 passed with nothing said. The run now names the file and is
  incomplete (exit 2). That also goes for every `.conf`, `.cnf`, `.go` and
  `.java` file the new rules read. The secret scan still reads UTF-16.
- **Lines added as UTF-16 are not lost.** PowerShell's `>>` can add them to a
  UTF-8 file. A Python requirements file or lockfile, or a runtime version file,
  with such lines is named and the run is incomplete.
- **The eval and exec check says when it did not read every file.** Past 5,000
  code files the run is now incomplete (exit 2). Generated output (`out/`,
  `storybook-static/`) has its own limit of 5,000, so a static export does not
  use up the limit for your own code.
- **A passing verdict names code in output folders below the root,** such as
  `src/vendor/`, which the code check does not read. It also names a project
  inside the project when only that one has packages.
- **The secret scan reads your own files in a virtualenv's `lib/`,** beside the
  installed packages. A virtualenv named `venv` or `.venv` is still skipped whole.
- **The Agent Skill no longer answers a questionnaire from a scan.** It gives
  what the scan saw as evidence and leaves each answer to you.
