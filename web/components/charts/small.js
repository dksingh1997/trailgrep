// Small chart forms: sparkline, horizontal "top N" bars, heat grid, stat tile.

import { h, s } from "../../lib/dom.js";
import { linearScale, linePath, heatLevel } from "../../lib/scale.js";
import { formatNumber } from "../../lib/format.js";
import { printable } from "../../lib/safe.js";
import { chartTip, localPoint } from "./common.js";

// sparkline([3, 5, 2, 8], {width: 96, height: 24, label: "Events per hour, last 24 hours"})
// A trend at a glance, no axes. The label is its accessible name and should say what
// the line is; the last value gets a dot.
export function sparkline(values, opts) {
  const o = Object.assign({ width: 96, height: 24 }, opts);
  const nums = (values || []).map((v) => (v === null || v === undefined ? null : Number(v)));
  const present = nums.filter((v) => v !== null && !Number.isNaN(v));
  const svg = s("svg", { class: "sparkline", width: o.width, height: o.height, viewBox: "0 0 " + o.width + " " + o.height, role: "img", "aria-label": o.label || "Trend" });
  if (present.length === 0) return svg;
  const max = Math.max.apply(null, present);
  const min = Math.min(0, Math.min.apply(null, present));
  const pad = 3;
  const x = linearScale([0, Math.max(1, nums.length - 1)], [pad, o.width - pad]);
  const y = linearScale([min, max === min ? min + 1 : max], [o.height - pad, pad]);
  const points = nums.map((v, i) => (v === null || Number.isNaN(v) ? null : [x(i), y(v)]));
  svg.appendChild(s("path", { class: "line mark-stroke " + (o.colorClass || "c-series-1"), d: linePath(points) }));
  const lastIndex = nums.length - 1;
  if (points[lastIndex]) svg.appendChild(s("circle", { class: "dot mark-fill " + (o.colorClass || "c-series-1"), cx: points[lastIndex][0], cy: points[lastIndex][1], r: 2.5 }));
  return svg;
}

// topN({items: [{label, value, href, onClick, hint}], valueFormat, label, max, full})
// Ranked horizontal bars on one baseline, one colour (the bars are one series). Each
// row is a link or button when it has href or onClick. The value is printed, so the
// bar is never the only way to read it. The name column is as wide as its longest
// name and the bar takes what is left; `full` never cuts a name (an address, an id).
export function topN(opts) {
  const o = opts || {};
  const items = (o.items || []).slice(0, o.limit || 10);
  const format = o.valueFormat || formatNumber;
  const max = o.max || items.reduce((m, item) => Math.max(m, Number(item.value) || 0), 0);
  const el = h("ol", { class: "topn" + (o.full ? " topn-full" : ""), "aria-label": o.label || "Top values" });
  for (const item of items) {
    const share = max > 0 ? Math.max(0, Math.min(1, (Number(item.value) || 0) / max)) : 0;
    const whole = printable(item.label, 600);
    const text = o.full ? whole : printable(item.label, 80);
    const label = item.href
      ? h("a", { class: "topn-label truncate", href: item.href, title: whole }, text)
      : item.onClick
        ? h("button", { type: "button", class: "topn-label topn-button truncate", title: whole, onClick: () => item.onClick(item) }, text)
        : h("span", { class: "topn-label truncate", title: whole }, text);
    const bar = s("svg", { class: "topn-bar", height: 8, "aria-hidden": "true", preserveAspectRatio: "none" }, s("rect", { class: "topn-track", x: 0, y: 0, width: "100%", height: 8, rx: 2 }), share > 0 ? s("rect", { class: "mark-fill c-series-1", x: 0, y: 0, width: (share * 100).toFixed(2) + "%", height: 8, rx: 2 }) : null);
    el.appendChild(h("li", { class: "topn-row" }, label, bar, h("span", { class: "topn-value num" }, format(item.value)), item.hint ? h("span", { class: "topn-hint" }, item.hint) : null));
  }
  return el;
}

// heatGrid({rows: ["Mon", ...], cols: ["00", ...], values: [[n, ...], ...],
//           valueFormat, label, cell: 18})
// Magnitude as one hue, light to dark, in six steps, with a "less ... more" scale.
// Arrow keys move between cells; each cell's value is in the tooltip, the readout and
// tableData().
export function heatGrid(opts) {
  const o = Object.assign({ cell: 18 }, opts);
  const rows = o.rows || [];
  const cols = o.cols || [];
  const values = o.values || [];
  const format = o.valueFormat || formatNumber;
  const gap = 2;
  const left = 44;
  const top = 16;
  const max = values.reduce((m, row) => Math.max(m, Math.max.apply(null, (row || []).map((v) => Number(v) || 0).concat([0]))), 0);
  const width = left + cols.length * (o.cell + gap);
  const height = top + rows.length * (o.cell + gap);
  let at = { r: -1, c: -1 };

  const readout = h("div", { class: "sr-only", "aria-live": "polite" });
  const svg = s("svg", { class: "chart-svg heat", width, height, viewBox: "0 0 " + width + " " + height, role: "img", "aria-label": (o.label || "Heat grid") + ". " + rows.length + " rows by " + cols.length + " columns." });
  const cells = [];
  const colEvery = Math.max(1, Math.ceil(cols.length / Math.max(1, Math.floor((cols.length * (o.cell + gap)) / 36))));
  cols.forEach((label, c) => {
    if (c % colEvery === 0) svg.appendChild(s("text", { class: "chart-tick", x: left + c * (o.cell + gap) + o.cell / 2, y: 10, "text-anchor": "middle" }, String(label)));
  });
  rows.forEach((label, r) => {
    svg.appendChild(s("text", { class: "chart-tick", x: left - 6, y: top + r * (o.cell + gap) + o.cell / 2 + 3.5, "text-anchor": "end" }, String(label)));
    cells.push([]);
    cols.forEach((unused, c) => {
      const v = Number((values[r] || [])[c]) || 0;
      const rect = s("rect", { class: "heat-cell heat-" + heatLevel(v, max, 6), x: left + c * (o.cell + gap), y: top + r * (o.cell + gap), width: o.cell, height: o.cell, rx: 2 });
      cells[r].push(rect);
      svg.appendChild(rect);
    });
  });

  const plot = h("div", { class: "chart-plot heat-plot", tabindex: "0", role: "group", "aria-label": (o.label || "Heat grid") + ". Use the arrow keys to read cells." }, svg);
  const scale = h("div", { class: "heat-scale", "aria-hidden": "true" }, h("span", null, "Less"), [0, 1, 2, 3, 4, 5, 6].map((n) => h("span", { class: "heat-swatch heat-bg-" + n })), h("span", null, "More"));
  const el = h("div", { class: "chart-host" }, plot, scale, readout);
  const tip = chartTip(el);

  function focusCell(r, c, announce) {
    if (at.r >= 0 && cells[at.r] && cells[at.r][at.c]) cells[at.r][at.c].classList.remove("is-active");
    at = { r: Math.max(0, Math.min(rows.length - 1, r)), c: Math.max(0, Math.min(cols.length - 1, c)) };
    const rect = cells[at.r] && cells[at.r][at.c];
    if (!rect) return;
    rect.classList.add("is-active");
    const v = Number((values[at.r] || [])[at.c]) || 0;
    tip.show(left + at.c * (o.cell + gap) + o.cell, top + at.r * (o.cell + gap), rows[at.r] + ", " + cols[at.c], [{ value: format(v), label: o.unit || "" }]);
    if (announce) readout.textContent = rows[at.r] + ", " + cols[at.c] + ": " + format(v) + (o.unit ? " " + o.unit : "");
  }

  function clearFocus() {
    if (at.r >= 0 && cells[at.r] && cells[at.r][at.c]) cells[at.r][at.c].classList.remove("is-active");
    at = { r: -1, c: -1 };
    tip.hide();
  }

  plot.addEventListener("pointermove", (event) => {
    const p = localPoint(svg, event);
    const c = Math.floor((p.x - left) / (o.cell + gap));
    const r = Math.floor((p.y - top) / (o.cell + gap));
    if (c < 0 || r < 0 || c >= cols.length || r >= rows.length) {
      clearFocus();
      return;
    }
    if (r !== at.r || c !== at.c) focusCell(r, c, false);
  });
  plot.addEventListener("pointerleave", () => {
    if (globalThis.document.activeElement !== plot) clearFocus();
  });
  plot.addEventListener("blur", clearFocus);
  plot.addEventListener("keydown", (event) => {
    const moves = { ArrowRight: [0, 1], ArrowLeft: [0, -1], ArrowDown: [1, 0], ArrowUp: [-1, 0] };
    if (!(event.key in moves) || rows.length === 0 || cols.length === 0) return;
    event.preventDefault();
    const [dr, dc] = moves[event.key];
    focusCell(at.r < 0 ? 0 : at.r + dr, at.c < 0 ? 0 : at.c + dc, true);
  });

  el.tableData = () => ({
    columns: [o.rowLabel || ""].concat(cols.map(String)),
    rows: rows.map((label, r) => [String(label)].concat(cols.map((unused, c) => format(Number((values[r] || [])[c]) || 0)))),
  });
  return el;
}

// statTile({label, value, hint, delta: {text, tone: "good" | "bad" | "neutral", direction: "up" | "down"},
//           spark: [..], sparkLabel, href})
// A number that is the point by itself. `value` is already formatted text.
export function statTile(opts) {
  const o = opts || {};
  const arrow = o.delta && o.delta.direction ? (o.delta.direction === "up" ? "\u25b2 " : "\u25bc ") : "";
  const el = h(
    o.href ? "a" : "div",
    { class: "stat" + (o.href ? " stat-link" : ""), href: o.href },
    h("div", { class: "stat-label" }, o.label),
    h("div", { class: "stat-value" }, o.value),
    o.delta ? h("div", { class: "stat-delta stat-delta-" + (o.delta.tone || "neutral") }, arrow + o.delta.text) : null,
    o.hint ? h("div", { class: "stat-hint" }, o.hint) : null,
    o.spark ? h("div", { class: "stat-spark" }, sparkline(o.spark, { label: o.sparkLabel || o.label + " trend", width: 120, height: 28 })) : null,
  );
  return el;
}
