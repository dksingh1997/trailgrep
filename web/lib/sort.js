// Table sorting and row windowing. Pure; no DOM.

function isMissing(v) {
  return v === null || v === undefined || v === "" || (typeof v === "number" && Number.isNaN(v));
}

function rank(v) {
  if (typeof v === "number") return 0;
  if (typeof v === "boolean") return 1;
  return 2;
}

// Order two present values ascending. Numbers before booleans before text; text is
// compared without case and with embedded numbers in numeric order ("host9" < "host10").
export function compareValues(a, b) {
  const ra = rank(a);
  const rb = rank(b);
  if (ra !== rb) return ra - rb;
  if (ra === 0) return a - b;
  if (ra === 1) return a === b ? 0 : a ? 1 : -1;
  const sa = typeof a === "string" ? a : JSON.stringify(a);
  const sb = typeof b === "string" ? b : JSON.stringify(b);
  return naturalCompare(sa, sb);
}

function naturalCompare(a, b) {
  const pa = a.toLowerCase().match(/\d+|\D+/g) || [];
  const pb = b.toLowerCase().match(/\d+|\D+/g) || [];
  const n = Math.min(pa.length, pb.length);
  for (let i = 0; i < n; i += 1) {
    const x = pa[i];
    const y = pb[i];
    if (x === y) continue;
    const xn = /^\d/.test(x);
    const yn = /^\d/.test(y);
    if (xn && yn) {
      const d = Number(x) - Number(y);
      if (d !== 0) return d;
      continue;
    }
    return x < y ? -1 : 1;
  }
  if (pa.length !== pb.length) return pa.length - pb.length;
  return a < b ? -1 : a > b ? 1 : 0;
}

// sortRows(rows, {key: "hits", dir: "desc"}, (row, key) => row[key]) -> a new array.
// Stable. Missing values go last in both directions, as the query language's `sort` does.
export function sortRows(rows, sort, accessor) {
  if (!sort || !sort.key) return rows.slice();
  const get = accessor || ((row, key) => row[key]);
  const sign = sort.dir === "desc" ? -1 : 1;
  return rows
    .map((row, index) => ({ row, index, value: get(row, sort.key) }))
    .sort((x, y) => {
      const mx = isMissing(x.value);
      const my = isMissing(y.value);
      if (mx && my) return x.index - y.index;
      if (mx) return 1;
      if (my) return -1;
      const c = compareValues(x.value, y.value) * sign;
      return c !== 0 ? c : x.index - y.index;
    })
    .map((entry) => entry.row);
}

// Clicking a header: a new column sorts ascending; the same column flips.
export function nextSort(current, key) {
  if (current && current.key === key) return { key, dir: current.dir === "asc" ? "desc" : "asc" };
  return { key, dir: "asc" };
}

// Which rows to draw for a scroll position. Rows are a fixed height, so 10,000 rows
// cost the same as 40. Returns the half-open range [start, end) and the spacer heights
// that keep the scrollbar honest.
export function visibleWindow(opts) {
  const total = opts.total;
  const rowHeight = opts.rowHeight;
  const overscan = opts.overscan === undefined ? 8 : opts.overscan;
  if (total <= 0) return { start: 0, end: 0, padTop: 0, padBottom: 0 };
  const first = Math.floor(Math.max(0, opts.scrollTop) / rowHeight);
  const count = Math.ceil(Math.max(0, opts.viewportHeight) / rowHeight) + 1;
  const start = Math.max(0, Math.min(total - 1, first) - overscan);
  const end = Math.min(total, first + count + overscan);
  return { start, end, padTop: start * rowHeight, padBottom: (total - end) * rowHeight };
}

// Page arithmetic for the pagination control.
export function pageInfo(page, pageSize, total) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const current = Math.min(Math.max(1, page), pages);
  const from = total === 0 ? 0 : (current - 1) * pageSize + 1;
  const to = Math.min(total, current * pageSize);
  return { pages, page: current, from, to, hasPrev: current > 1, hasNext: current < pages };
}
