section: Added

- **`penthera .` checks the whole project.** Your code, your packages and your
  AI tool setup in one run, with one verdict and one exit code. Before, each
  needed its own command, and `penthera --repo .` could say "Nothing to fix
  now" while an agent hook downloaded and ran a script. `--repo` still scans
  code only. The GitHub Action has it as `mode: all`.
