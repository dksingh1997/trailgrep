// Shared chart parts: the frame with its table view, the legend, the hover tooltip and
// the responsive wrapper.
//
// Rules the charts follow (the dataviz method): one y-axis; series colours are fixed
// slots in order; two or more series get a legend; every chart has a table view;
// tooltips add detail but never hold the only copy of a value; text is in text colours.

import { h, s, clear } from "../../lib/dom.js";
import { printable } from "../../lib/safe.js";
import { segmented } from "../button.js";

export const SERIES_SLOTS = 8;

// The colour class for series i of n. Series past the eighth share "Other".
export function seriesClass(index, palette) {
  if (palette === "severity") return "c-ramp-" + Math.min(5, index + 1);
  return index < SERIES_SLOTS ? "c-series-" + (index + 1) : "c-series-other";
}

// Severity names map to ramp steps by meaning, not by position, so a chart that has no
// critical alerts still draws "high" in the same colour as everywhere else.
const SEVERITY_STEP = { critical: 1, high: 2, medium: 3, low: 4, info: 5 };

export function colorClassFor(name, index, palette) {
  if (palette === "severity" && SEVERITY_STEP[String(name).toLowerCase()]) {
    return "c-ramp-" + SEVERITY_STEP[String(name).toLowerCase()];
  }
  return seriesClass(index, palette);
}

// Fold series past the eighth into one "Other" series (never a ninth colour).
export function foldSeries(series) {
  if (series.length <= SERIES_SLOTS) return series;
  const keep = series.slice(0, SERIES_SLOTS - 1);
  const rest = series.slice(SERIES_SLOTS - 1);
  const length = rest.reduce((n, x) => Math.max(n, x.values.length), 0);
  const values = [];
  for (let i = 0; i < length; i += 1) values.push(rest.reduce((sum, x) => sum + (Number(x.values[i]) || 0), 0));
  return keep.concat([{ name: "Other (" + rest.length + ")", values, other: true }]);
}

// legend([{label, colorClass, shape: "rect" | "line"}])
export function legend(items) {
  return h(
    "ul",
    { class: "legend", "aria-label": "Legend" },
    items.map((item) => h("li", { class: "legend-item" }, h("span", { class: "legend-swatch " + item.colorClass + (item.shape === "line" ? " is-line" : ""), "aria-hidden": "true" }), h("span", null, printable(item.label, 60)))),
  );
}

// A plain table of the chart's data: the accessible twin of the picture.
export function dataTable(columns, rows, caption) {
  return h(
    "div",
    { class: "chart-table-wrap", tabindex: "0", role: "region", "aria-label": caption || "Chart data" },
    h(
      "table",
      { class: "chart-table" },
      caption ? h("caption", { class: "sr-only" }, caption) : null,
      h("thead", null, h("tr", null, columns.map((c, i) => h("th", { scope: "col", class: i === 0 ? null : "num" }, c)))),
      h("tbody", null, rows.map((row) => h("tr", null, row.map((cell, i) => (i === 0 ? h("th", { scope: "row" }, printable(cell)) : h("td", { class: "num" }, printable(cell))))))),
    ),
  );
}

// chartFrame({title, subtitle, chart, legend: [...], tableData: {columns, rows}, actions})
// Wraps a chart in a <figure> with a heading, the legend and a Chart/Table switch.
// Methods: setChart(node), setTableData({columns, rows}), setSubtitle(text)
export function chartFrame(opts) {
  const o = opts || {};
  let tableData = o.tableData || null;
  let view = "chart";
  const subtitle = h("p", { class: "chart-subtitle" }, o.subtitle || "");
  const body = h("div", { class: "chart-body" }, o.chart);
  const tableSlot = h("div", { class: "chart-table-slot", hidden: true });
  const legendSlot = h("div", { class: "chart-legend" }, o.legend && o.legend.length > 1 ? legend(o.legend) : null);
  // Named after the chart, so two charts on one page do not have two groups called the same.
  const toggle = segmented({
    label: o.title ? "Show \u201c" + o.title + "\u201d as" : "Show the chart as",
    value: "chart",
    options: [
      { value: "chart", label: "Chart" },
      { value: "table", label: "Table" },
    ],
    onChange: (next) => {
      view = next;
      draw();
    },
  });
  toggle.hidden = !tableData;

  function draw() {
    const showTable = view === "table" && tableData;
    body.hidden = Boolean(showTable);
    legendSlot.hidden = Boolean(showTable);
    tableSlot.hidden = !showTable;
    if (showTable) clear(tableSlot).appendChild(dataTable(tableData.columns, tableData.rows, o.title));
  }

  const el = h(
    "figure",
    { class: "chart" },
    o.title || tableData || o.actions
      ? h("figcaption", { class: "chart-head" }, h("div", { class: "grow" }, o.title ? h("h3", { class: "chart-title" }, o.title) : null, subtitle), o.actions || null, toggle)
      : null,
    legendSlot,
    body,
    tableSlot,
  );
  subtitle.hidden = !o.subtitle;

  el.setChart = (node) => {
    clear(body).appendChild(node);
  };
  el.setLegend = (items) => {
    clear(legendSlot);
    if (items && items.length > 1) legendSlot.appendChild(legend(items));
  };
  el.setTableData = (next) => {
    tableData = next;
    toggle.hidden = !tableData;
    draw();
  };
  el.setSubtitle = (text) => {
    subtitle.textContent = text || "";
    subtitle.hidden = !text;
  };
  return el;
}

// One tooltip shared by a chart. show(x, y, heading, rows) where rows are
// [{label, value, colorClass}]; values lead, labels follow.
export function chartTip(host) {
  const tip = h("div", { class: "chart-tip", role: "status", hidden: true });
  host.appendChild(tip);
  return {
    show(x, y, heading, rows) {
      clear(tip);
      tip.appendChild(h("div", { class: "chart-tip-head" }, heading));
      for (const row of rows) {
        tip.appendChild(
          h("div", { class: "chart-tip-row" }, row.colorClass ? h("span", { class: "chart-tip-key " + row.colorClass, "aria-hidden": "true" }) : null, h("strong", null, row.value), row.label ? h("span", { class: "chart-tip-label" }, printable(row.label, 60)) : null),
        );
      }
      tip.hidden = false;
      const hostW = host.clientWidth || 600;
      const w = tip.offsetWidth || 140;
      let left = x + 12;
      if (left + w > hostW) left = Math.max(0, x - w - 12);
      tip.style.setProperty("left", Math.round(left) + "px");
      tip.style.setProperty("top", Math.max(0, Math.round(y - 8)) + "px");
    },
    hide() {
      tip.hidden = true;
    },
  };
}

// Draw now at a default width, and again whenever the container's width changes.
// `draw(width)` must rebuild the chart's contents. Returns a function that stops it.
export function autosize(el, draw, fallbackWidth) {
  let width = 0;
  const run = () => {
    const w = Math.round(el.clientWidth) || fallbackWidth || 640;
    if (w === width) return;
    width = w;
    draw(w);
  };
  run();
  if (typeof globalThis.ResizeObserver === "function") {
    const observer = new globalThis.ResizeObserver(run);
    observer.observe(el);
    return () => observer.disconnect();
  }
  return () => {};
}

// The x position of a pointer event inside an element, in that element's pixels.
export function localPoint(el, event) {
  const box = el.getBoundingClientRect();
  return { x: event.clientX - box.left, y: event.clientY - box.top };
}

// The horizontal grid lines and y tick labels every bar and line chart shares.
export function drawYAxis(svg, ticks, yScale, left, right, format) {
  for (const tick of ticks) {
    const y = Math.round(yScale(tick)) + 0.5;
    svg.appendChild(s("line", { class: tick === 0 ? "chart-axis" : "chart-grid", x1: left, x2: right, y1: y, y2: y }));
    svg.appendChild(s("text", { class: "chart-tick", x: left - 6, y: y + 3.5, "text-anchor": "end" }, format(tick)));
  }
}

export function emptyChart(message, height) {
  const el = h("div", { class: "chart-empty" }, h("span", null, message));
  el.style.setProperty("height", (height || 120) + "px");
  return el;
}
