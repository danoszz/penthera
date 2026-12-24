/**
 * What counts as a Python virtual environment, for every check that skips one.
 */
import { lstatSync, readdirSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { readRepoFile } from "./fs-safe.js";

const isFolder = (p) => { try { return statSync(p).isDirectory(); } catch { return false; } };

/** The folders of a Python virtual environment that hold installed packages and the interpreter. */
export const VENV_INTERNAL_DIRS = new Set(["bin", "Scripts", "lib", "lib64", "Lib", "include", "Include"]);

function lstatOk(p) {
  try { return lstatSync(p); } catch { return null; }
}

/**
 * Is `dir` a real Python virtual environment? A name (`.venv`) or an empty
 * `pyvenv.cfg` is not enough, since anyone can create either to hide a
 * folder. All three must hold:
 *   - `pyvenv.cfg` is a small file with a `home =` key;
 *   - `bin/` (or `Scripts/`) holds a `python` executable (a file or a link);
 *   - `lib/pythonX.Y/site-packages` (or `Lib/site-packages`) is a folder.
 */
export function isRealVenv(dir) {
  const cfg = join(dir, "pyvenv.cfg");
  const st = lstatOk(cfg);
  if (!st?.isFile() || st.size > 64 * 1024) return false;
  let text = "";
  try { text = readRepoFile(cfg, { maxBytes: 64 * 1024 }); } catch { return false; }
  if (!/^[ \t]*home[ \t]*=/m.test(text)) return false;
  const hasPython = (d) => {
    let names = [];
    try { names = readdirSync(join(dir, d)); } catch { return false; }
    return names.some((n) => {
      if (!/^python(?:[0-9.]*|w)?(?:\.exe)?$/i.test(n)) return false;
      const st = lstatOk(join(dir, d, n));
      return !!st && !st.isDirectory();
    });
  };
  if (!hasPython("bin") && !hasPython("Scripts")) return false;
  if (isFolder(join(dir, "Lib", "site-packages"))) return true;
  let libs = [];
  try { libs = readdirSync(join(dir, "lib")); } catch { return false; }
  return libs.some((n) => PYTHON_LIB.test(n) && isFolder(join(dir, "lib", n, "site-packages")));
}

const PYTHON_LIB = /^(?:python|pypy)\d+(?:\.\d+)?t?$/;

/**
 * A folder a scan may skip: the interpreter (`bin`, `include`, `share`) or the
 * installed packages (`lib/python3.12`) of a real virtual environment, not what
 * lies beside them. `lib` itself is read: it can hold the project's own code.
 * The scanned folder is never treated as one: after `python -m venv .` its own
 * `bin/` and `lib/` are the project's (final review of 2.6, blocker 1). Its
 * `site-packages` are skipped by name.
 */
export function isVenvInternal(dir, root) {
  const name = basename(dir);
  const parent = dirname(dir);
  let venv = parent;
  if (PYTHON_LIB.test(name) && /^lib(?:64)?$/.test(basename(parent))) venv = dirname(parent);
  else if (/^lib(?:64)?$/i.test(name) || !(VENV_INTERNAL_DIRS.has(name) || name === "share")) return false;
  return resolve(venv) !== resolve(root) && isRealVenv(venv);
}
