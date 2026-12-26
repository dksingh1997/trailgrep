// Chart maths. Pure; no DOM. Everything a chart needs to turn data into coordinates.

// linearScale([0, 100], [0, 200])(50) === 100; .invert(100) === 50.
// A zero-width domain maps everything to the start of the range.
export function linearScale(domain, range) {
  const [d0, d1] = domain;
  const [r0, r1] = range;
  const span = d1 - d0;
  const scale = (x) => (span === 0 ? r0 : r0 + ((x - d0) / span) * (r1 - r0));
  scale.invert = (y) => (r1 - r0 === 0 ? d0 : d0 + ((y - r0) / (r1 - r0)) * span);
  return scale;
}

// The next "clean" number at or above `value`: 1, 2, 2.5, 5 or 10 times a power of ten.
// Counts never get a fractional maximum (niceMax(3) is 4 for integer data, see ticks).
export function niceMax(value) {
  if (!(value > 0)) return 1;
  const exp = Math.floor(Math.log10(value));
  const base = Math.pow(10, exp);
  const lead = value / base;
  const steps = [1, 2, 2.5, 5, 10];
  for (const step of steps) {
    if (lead <= step + 1e-9) return round(step * base);
  }
  return round(10 * base);
}

function round(n) {
  return Number(n.toPrecision(12));
}

// Axis ticks from zero: niceTicks(87, 4) -> [0, 25, 50, 75, 100].
// With integer: true the step is a whole number (event counts).
export function niceTicks(maxValue, count, opts) {
  const want = Math.max(1, count || 4);
  const integer = opts && opts.integer;
  if (!(maxValue > 0)) return [0, 1];
  let step = niceMax(maxValue / want);
  if (integer) step = Math.max(1, Math.ceil(step));
  const ticks = [];
  for (let v = 0; v < maxValue + step - 1e-9; v = round(v + step)) {
    ticks.push(v);
    if (ticks.length > 50) break;
  }
  return ticks;
}

// Bars in a row. Each bar is at most `maxBand` wide (thin marks; the slot's leftover is
// air) and at least 1px, centred in its slot, with at least `gap` px between bars.
// Returns {band, step, x(i)} where x(i) is the bar's left edge.
export function bandLayout(count, width, opts) {
  const gap = opts && opts.gap !== undefined ? opts.gap : 2;
  const maxBand = (opts && opts.maxBand) || 24;
  const n = Math.max(1, count);
  const step = width / n;
  const band = Math.max(1, Math.min(maxBand, step - gap));
  return { band, step, x: (i) => i * step + (step - band) / 2 };
}

// Which slot an x coordinate falls in, clamped to [0, count - 1].
export function bandIndex(x, count, width) {
  if (count <= 0 || width <= 0) return 0;
  return Math.max(0, Math.min(count - 1, Math.floor((x / width) * count)));
}

// Stack series bottom-up: returns per series an array of [y0, y1] per category.
// Missing and negative values count as zero.
export function stackValues(series) {
  const length = series.reduce((n, s) => Math.max(n, s.values.length), 0);
  const base = new Array(length).fill(0);
  return series.map((s) => {
    const out = [];
    for (let i = 0; i < length; i += 1) {
      const v = Number(s.values[i]);
      const value = Number.isFinite(v) && v > 0 ? v : 0;
      out.push([base[i], base[i] + value]);
      base[i] += value;
    }
    return out;
  });
}

export function stackTotals(series) {
  const stacked = stackValues(series);
  if (stacked.length === 0) return [];
  return stacked[stacked.length - 1].map((pair) => pair[1]);
}

// Turn a drag between two x pixels into a time range snapped outward to bucket edges.
// The result always covers at least one whole bucket and stays inside [startMs, endMs].
export function snapBrush(x0, x1, plotWidth, startMs, endMs, spanMs) {
  const lo = Math.max(0, Math.min(x0, x1));
  const hi = Math.min(plotWidth, Math.max(x0, x1));
  const scale = linearScale([0, plotWidth], [startMs, endMs]);
  let from = startMs + Math.floor((scale(lo) - startMs) / spanMs) * spanMs;
  let to = startMs + Math.ceil((scale(hi) - startMs) / spanMs) * spanMs;
  if (to <= from) to = from + spanMs;
  from = Math.max(startMs, from);
  to = Math.min(Math.max(endMs, from + spanMs), to);
  return { startMs: from, endMs: to };
}

// Heat level 0..levels for a value: 0 only for zero, the top level only for the maximum.
export function heatLevel(value, maxValue, levels) {
  const n = levels || 6;
  if (!(value > 0) || !(maxValue > 0)) return 0;
  return Math.max(1, Math.min(n, Math.ceil((value / maxValue) * n)));
}

// SVG path through points [[x, y], ...]. Gaps (null y) break the line.
export function linePath(points) {
  let d = "";
  let pen = false;
  for (const p of points) {
    if (p === null || p[1] === null || p[1] === undefined || Number.isNaN(p[1])) {
      pen = false;
      continue;
    }
    d += (pen ? "L" : "M") + fmt(p[0]) + " " + fmt(p[1]);
    pen = true;
  }
  return d;
}

// The same line closed down to a baseline, for the soft fill under an area chart.
export function areaPath(points, baselineY) {
  const runs = [];
  let run = [];
  for (const p of points) {
    if (p === null || p[1] === null || p[1] === undefined || Number.isNaN(p[1])) {
      if (run.length) runs.push(run);
      run = [];
    } else {
      run.push(p);
    }
  }
  if (run.length) runs.push(run);
  return runs
    .map((r) => "M" + fmt(r[0][0]) + " " + fmt(baselineY) + r.map((p) => "L" + fmt(p[0]) + " " + fmt(p[1])).join("") + "L" + fmt(r[r.length - 1][0]) + " " + fmt(baselineY) + "Z")
    .join("");
}

// A bar with a rounded data end and a square base (the baseline side stays flat).
export function barPath(x, y, width, height, radius) {
  const h = Math.max(0, height);
  if (h === 0) return "";
  const r = Math.max(0, Math.min(radius, width / 2, h));
  return (
    "M" + fmt(x) + " " + fmt(y + h) +
    "V" + fmt(y + r) +
    (r > 0 ? "Q" + fmt(x) + " " + fmt(y) + " " + fmt(x + r) + " " + fmt(y) : "") +
    "H" + fmt(x + width - r) +
    (r > 0 ? "Q" + fmt(x + width) + " " + fmt(y) + " " + fmt(x + width) + " " + fmt(y + r) : "") +
    "V" + fmt(y + h) + "Z"
  );
}

function fmt(n) {
  return String(Math.round(n * 100) / 100);
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function pad(n) {
  return String(n).padStart(2, "0");
}

// A label for one moment on a time axis whose whole range is `rangeMs` long.
export function timeLabel(ms, rangeMs, utc) {
  const d = new Date(ms);
  const hh = pad(utc ? d.getUTCHours() : d.getHours());
  const mm = pad(utc ? d.getUTCMinutes() : d.getMinutes());
  const day = utc ? d.getUTCDate() : d.getDate();
  const month = MONTHS[utc ? d.getUTCMonth() : d.getMonth()];
  if (rangeMs <= 36 * 3600 * 1000) return hh + ":" + mm;
  if (rangeMs <= 8 * 86400 * 1000) return day + " " + month + " " + hh + ":" + mm;
  // Up to about ten months a day and a month name one moment. On a longer axis the same
  // day and month come round again, so the label says the month and the year.
  if (rangeMs <= 300 * 86400 * 1000) return day + " " + month;
  return month + " " + (utc ? d.getUTCFullYear() : d.getFullYear());
}

// Evenly spaced tick positions across a time range: [{t, label}], at most maxTicks.
export function timeTicks(startMs, endMs, maxTicks, utc) {
  const n = Math.max(2, maxTicks || 6);
  const range = endMs - startMs;
  if (!(range > 0)) return [];
  const ticks = [];
  for (let i = 0; i < n; i += 1) {
    const t = startMs + (range * i) / (n - 1);
    ticks.push({ t, label: timeLabel(t, range, utc) });
  }
  return ticks;
}

// How many x labels fit: one per `minGap` pixels, never fewer than 2.
export function labelEvery(count, width, minGap) {
  const fit = Math.max(2, Math.floor(width / (minGap || 64)));
  return Math.max(1, Math.ceil(count / fit));
}
