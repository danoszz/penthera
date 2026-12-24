/**
 * Spans of text that take the taint of what stands inside them, looked up by
 * position. A line can hold thousands of spans that overlap (nested calls, a
 * list of walrus assignments), so reading each span's text on its own takes
 * time that grows with the square of the file. Here a position gives the
 * spans around it, and each span is given once.
 */

/** Index of the first entry in the sorted list `list` that is above `x`. */
function above(list, x) {
  let lo = 0, hi = list.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid] <= x) lo = mid + 1; else hi = mid; }
  return lo;
}

/** The first entry of the sorted list `list` at or after `x`, or -1. */
export function nextAt(list, x) {
  const i = above(list, x - 1);
  return i < list.length ? list[i] : -1;
}

/** Every position of the one-character string `ch` in `text`, in order. */
export function positionsOf(text, ch) {
  const out = [];
  for (let i = text.indexOf(ch); i !== -1; i = text.indexOf(ch, i + 1)) out.push(i);
  return out;
}

/**
 * `take(p)` returns the indexes of the spans with `vs <= p < ve` that were not
 * returned before. A tree of the highest end per block of spans, sorted by
 * start: every span costs log(n) once, and every position log(n).
 * @param {{ vs: number, ve: number }[]} spans
 * @returns {(p: number) => number[]}
 */
export function spansAround(spans) {
  const order = spans.map((_, i) => i).sort((a, b) => spans[a].vs - spans[b].vs);
  const starts = order.map((i) => spans[i].vs);
  let size = 1;
  while (size < order.length) size *= 2;
  const end = new Int32Array(2 * size).fill(-1);
  order.forEach((i, k) => { end[size + k] = spans[i].ve; });
  for (let k = size - 1; k > 0; k--) end[k] = Math.max(end[2 * k], end[2 * k + 1]);
  return (p) => {
    const out = [];
    const hi = above(starts, p);
    const visit = (node, from, len) => {
      if (from >= hi || end[node] <= p) return;
      if (len === 1) { out.push(order[from]); end[node] = -1; return; }
      visit(2 * node, from, len / 2);
      visit(2 * node + 1, from + len / 2, len / 2);
      end[node] = Math.max(end[2 * node], end[2 * node + 1]);
    };
    visit(1, 0, size);
    return out;
  };
}
