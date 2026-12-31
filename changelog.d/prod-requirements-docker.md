section: Fixed

- **`penthera deps --prod` reads `requirements-docker.txt`.** It took any name with
  `doc`, `dev`, `test` or `lint` in it for a dev file, so `requirements-docker.txt` and
  `requirements-latest.txt` were skipped and their problems were not reported. It now
  looks for those as words in the name.
