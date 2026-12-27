/**
 * The ways a visitor's value gets into an address or a path, each with the names it went
 * through. `join(folder, file)` has two: a check on `folder` says nothing about `file`, so
 * each way is graded alone and the worst one counts.
 */
const MAX_WAYS = 64;
/** The names nearest the call. A check further back than this is not looked for. */
const MAX_NAMES = 24;

const ids = new WeakMap();
let next = 0;
const idOf = (n) => {
  if (typeof n === "string") return n;
  if (!ids.has(n)) ids.set(n, `\u0000${++next}`);
  return ids.get(n);
};

export class Ways {
  constructor() {
    this.map = null; // most values have none
    this.over = false; // more ways than are kept
  }

  /** One way in. `unread`: it went through a call that can't be read. */
  add(names, unread = false) {
    const set = new Set([...names].slice(0, MAX_NAMES));
    const key = `${unread ? 1 : 0}|${[...set].map(idOf).sort().join("|")}`;
    this.map ||= new Map();
    if (this.map.has(key)) return;
    if (this.map.size >= MAX_WAYS) { this.over = true; return; }
    this.map.set(key, { names: set, unread });
  }

  /** The ways of another value, with the name that now holds it in front. */
  take(other, name = null, unread = false) {
    if (other.over) this.over = true;
    for (const w of other.map?.values() || []) this.add(name === null ? w.names : new Set([name, ...w.names]), unread || w.unread);
  }

  /** "none" when a way in has no check (or there were too many to look at), else "some". */
  worst(checked) {
    if (this.over || !this.map) return "none";
    for (const w of this.map.values()) if (!w.unread && checked(w.names) === "none") return "none";
    return "some";
  }
}

/** Like `some`, but every item is read, so each way in is found. */
export const any = (list, read) => list.reduce((found, x, i) => read(x, i) || found, false);
