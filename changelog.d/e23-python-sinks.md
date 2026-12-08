section: Detection

- **Python code is read for eval, shell, SQL and deserialization sinks.** The eval and exec check
  now reads `.py` files: `eval`, `exec` and `compile`; `os.system`, `os.popen` and `subprocess`
  with `shell=True` or `sh -c`; SQL text built from request data in `.execute(`, `.raw(`,
  `.extra(`, `text(` and `RawSQL(`; `pickle`, `marshal`, `jsonpickle` and `yaml.load` without a
  safe `Loader`. Request data covers Flask, Django and FastAPI, route parameters included. The
  same two-check narrowing applies (`int(x)`, `if x not in (…): return`, `re.fullmatch`).
  Measured on the development half of BenchProctor (E23), Python: Youden's J (true-positive
  rate minus false-alarm rate) went from 0 to 15.4 points; Semgrep CE `p/default` scores 10.9 on
  the same cases. Values from a database, a queue or the environment are not followed.
