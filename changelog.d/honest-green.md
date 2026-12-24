section: Added

- **`penthera .` checks the whole project.** Your code, your packages and your
  AI tool setup in one run, with one verdict and one exit code. Before, each
  needed its own command, and `penthera --repo .` could say "Nothing to fix
  now" while an agent hook downloaded and ran a script. It opens the packages and
  AI setup at the root, and names a project inside the project that needs its own
  run. `--repo` still scans code only. The GitHub Action has it as `mode: all`; there
  `fail-on` decides whether a finding fails the job, and its default is `none`.
