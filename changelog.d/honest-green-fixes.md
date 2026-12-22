section: Fixed

- **A passing verdict names what it did not check.** "Nothing to fix now, but
  the code in 1 PHP file (search.php) was not checked." It also says when a
  code-only scan left out your packages or AI tool setup.
- **A `pyvenv.cfg` file no longer hides a folder.** The secret scan skips only the
  package folders of a real virtualenv.
- **Keys in UTF-16 files are found.** PowerShell saves files this way. The
  secret scan and the pre-commit hook read them now. The code and agent checks
  name such a file, and the run exits 2.
- **The questionnaire helper no longer answers from a scan.** It answered "When
  was your last penetration test?" with "Partial", because a code scan had run.
  It now drafts only from your own self-assessment, quotes the question behind
  each draft, and leaves penetration tests to a person. An answer of "no" is
  drafted as "No", no longer "In progress". If you sent out a draft from an
  earlier version, check those answers.
- **The NIS2 readiness report never says "Met" because of a scan alone.** A
  scan is at most "Partial", and a secret scan no longer counts as a
  supply-chain check.
- **Evidence bundles hold no local folders,** such as where your signing key is.
- **`penthera init` no longer hangs** when a coding agent runs it with an open
  pipe. A dry run goes on with the defaults; a real run stops and says what to do.
