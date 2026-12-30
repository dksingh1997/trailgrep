// Line or area time chart, and stacked bars. Both: one y-axis, a legend for two or more
// series (drawn by chartFrame from .legendItems()), a tooltip listing every series at the
// pointer, and keyboard access with Left and Right.

import { h, s, clear } from "../../lib/dom.js";
import { linearScale, niceTicks, bandLayout, bandIndex, stackValues, stackTotals, linePath, areaPath, barPath, timeTicks, labelEvery } from "../../lib/scale.js";
import { formatCompact, formatNumber } from "../../lib/format.js";
import { formatDateTime } from "../../lib/time.js";
import { autosize, chartTip, localPoint, drawYAxis, emptyChart, colorClassFor, foldSeries } from "./common.js";

const MARGIN = { top: 10, right: 12, bottom: 22, left: 48 };

// timeChart({series: [{name, points: [[t, value], ...]}], area: false, height: 180,
//            yFormat, utc, label, maxSeries: 8})
//   Every series should share the same t values (time buckets). A null value is a gap.
//   At most `maxSeries` series are drawn, the first ones. A caller that must not leave
//   one out passes how many it has; series past the eighth share one colour.
// Methods: update({series}), legendItems(), tableData()
export function timeChart(opts) {
  const o = Object.assign({ height: 180 }, opts);
  const yFormat = o.yFormat || formatCompact;
  const valueFormat = o.valueFormat || formatNumber;
  let series = prepare(o.series);
  let width = 640;
  let cursor = -1;

  const plot = h("div", { class: "chart-plot", tabindex: "0", role: "group", "aria-roledescription": "line chart", "aria-label": (o.label || "Chart") + ". Use the arrow keys to read values." });
  const readout = h("div", { class: "sr-only", "aria-live": "polite" });
  const el = h("div", { class: "chart-host" }, plot, readout);
  const tip = chartTip(el);

  function prepare(list) {
    return (list || []).slice(0, o.maxSeries > 0 ? o.maxSeries : 8).map((sr) => ({
      name: sr.name,
      points: (sr.points || []).map((p) => [typeof p[0] === "number" ? p[0] : Date.parse(p[0]), p[1] === null || p[1] === undefined ? null : Number(p[1])]),
    }));
  }

  function times() {
    return series.length ? series[0].points.map((p) => p[0]) : [];
  }

  function geometry() {
    const ts = times();
    const plotW = Math.max(40, width - MARGIN.left - MARGIN.right);
    const plotH = o.height - MARGIN.top - MARGIN.bottom;
    let max = 0;
    for (const sr of series) for (const p of sr.points) if (p[1] !== null && p[1] > max) max = p[1];
    // Counts get whole-number ticks: "1.5 events" is not a thing.
    const whole = o.integer === undefined ? series.every((sr) => sr.points.every((p) => p[1] === null || Number.isInteger(p[1]))) : o.integer;
    const ticks = niceTicks(max, 4, { integer: whole });
    const x = linearScale([ts[0], ts[ts.length - 1]], [MARGIN.left, MARGIN.left + plotW]);
    const y = linearScale([0, ticks[ticks.length - 1]], [MARGIN.top + plotH, MARGIN.top]);
    return { ts, plotW, plotH, ticks, x, y };
  }

  function draw() {
    clear(plot);
    const ts = times();
    if (series.length === 0 || ts.length === 0) {
      plot.appendChild(emptyChart(o.emptyText || "No data in this time range.", o.height));
      return;
    }
    const g = geometry();
    const svg = s("svg", { class: "chart-svg", width, height: o.height, viewBox: "0 0 " + width + " " + o.height, role: "img", "aria-label": (o.label || "Chart") + ": " + series.map((sr) => sr.name).join(", ") });
    drawYAxis(svg, g.ticks, g.y, MARGIN.left, MARGIN.left + g.plotW, yFormat);
    for (const tick of timeTicks(ts[0], ts[ts.length - 1], Math.max(2, Math.min(7, Math.floor(g.plotW / 90))), o.utc)) {
      svg.appendChild(s("text", { class: "chart-tick", x: g.x(tick.t), y: o.height - 6, "text-anchor": tick.t === ts[0] ? "start" : tick.t === ts[ts.length - 1] ? "end" : "middle" }, tick.label));
    }
    series.forEach((sr, i) => {
      const pts = sr.points.map((p) => (p[1] === null ? null : [ts.length === 1 ? MARGIN.left + g.plotW / 2 : g.x(p[0]), g.y(p[1])]));
      const cls = colorClassFor(sr.name, i, o.palette);
      if (o.area && series.length === 1) svg.appendChild(s("path", { class: "area mark-fill " + cls, d: areaPath(pts, MARGIN.top + g.plotH) }));
      svg.appendChild(s("path", { class: "line mark-stroke " + cls, d: linePath(pts) }));
      if (ts.length === 1 && pts[0]) svg.appendChild(s("circle", { class: "dot mark-fill " + cls, cx: pts[0][0], cy: pts[0][1], r: 4 }));
    });
    if (cursor >= 0) {
      const cx = ts.length === 1 ? MARGIN.left + g.plotW / 2 : g.x(ts[cursor]);
      svg.appendChild(s("line", { class: "chart-crosshair", x1: cx, x2: cx, y1: MARGIN.top, y2: MARGIN.top + g.plotH }));
      series.forEach((sr, i) => {
        const v = sr.points[cursor] ? sr.points[cursor][1] : null;
        if (v !== null) svg.appendChild(s("circle", { class: "dot mark-fill " + colorClassFor(sr.name, i, o.palette), cx, cy: g.y(v), r: 4 }));
      });
    }
    plot.appendChild(svg);
  }

  function rowsAt(i) {
    return series.map((sr, k) => ({ value: sr.points[i] && sr.points[i][1] !== null ? valueFormat(sr.points[i][1]) : "\u2013", label: sr.name, colorClass: colorClassFor(sr.name, k, o.palette) }));
  }

  function setCursor(i, announce) {
    const ts = times();
    cursor = Math.max(0, Math.min(ts.length - 1, i));
    draw();
    const g = geometry();
    const cx = ts.length === 1 ? MARGIN.left + g.plotW / 2 : g.x(ts[cursor]);
    tip.show(cx, MARGIN.top, formatDateTime(ts[cursor], { utc: o.utc }), rowsAt(cursor));
    if (announce) readout.textContent = formatDateTime(ts[cursor], { utc: o.utc }) + ": " + rowsAt(cursor).map((r) => r.label + " " + r.value).join(", ");
  }

  plot.addEventListener("pointermove", (event) => {
    const ts = times();
    if (ts.length === 0) return;
    const g = geometry();
    const t = g.x.invert(localPoint(plot, event).x);
    let best = 0;
    for (let i = 1; i < ts.length; i += 1) if (Math.abs(ts[i] - t) < Math.abs(ts[best] - t)) best = i;
    if (best !== cursor) setCursor(best, false);
  });
  const leave = () => {
    cursor = -1;
    tip.hide();
    draw();
  };
  plot.addEventListener("pointerleave", () => {
    if (globalThis.document.activeElement !== plot) leave();
  });
  plot.addEventListener("blur", leave);
  plot.addEventListener("keydown", (event) => {
    const n = times().length;
    if (n === 0) return;
    if (event.key === "ArrowRight") setCursor(cursor < 0 ? 0 : cursor + 1, true);
    else if (event.key === "ArrowLeft") setCursor(cursor < 0 ? n - 1 : cursor - 1, true);
    else if (event.key === "Home") setCursor(0, true);
    else if (event.key === "End") setCursor(n - 1, true);
    else if (event.key === "Escape" && cursor >= 0) leave();
    else return;
    event.preventDefault();
  });

  autosize(el, (w) => {
    width = w;
    draw();
  });

  el.update = (next) => {
    if (next.series) series = prepare(next.series);
    cursor = -1;
    tip.hide();
    draw();
  };
  el.legendItems = () => series.map((sr, i) => ({ label: sr.name, colorClass: colorClassFor(sr.name, i, o.palette), shape: "line" }));
  el.tableData = () => ({
    columns: ["Time"].concat(series.map((sr) => sr.name)),
    rows: times().map((t, i) => [formatDateTime(t, { utc: o.utc })].concat(series.map((sr) => (sr.points[i] && sr.points[i][1] !== null ? valueFormat(sr.points[i][1]) : "")))),
  });
  return el;
}

// stackedBars({categories: ["18 Dec", ...], series: [{name, values: [n, ...]}],
//              palette: "categorical" | "severity", height: 180, valueFormat, label})
//   Series stack bottom-up in the order given. More than eight series fold into "Other".
// Methods: update({categories, series}), legendItems(), tableData()
export function stackedBars(opts) {
  const o = Object.assign({ height: 180 }, opts);
  const valueFormat = o.valueFormat || formatNumber;
  const yFormat = o.yFormat || formatCompact;
  let categories = o.categories || [];
  let series = foldSeries(o.series || []);
  let width = 640;
  let cursor = -1;

  const plot = h("div", { class: "chart-plot", tabindex: "0", role: "group", "aria-roledescription": "stacked bar chart", "aria-label": (o.label || "Chart") + ". Use the arrow keys to read values." });
  const readout = h("div", { class: "sr-only", "aria-live": "polite" });
  const el = h("div", { class: "chart-host" }, plot, readout);
  const tip = chartTip(el);

  function geometry() {
    const plotW = Math.max(40, width - MARGIN.left - MARGIN.right);
    const plotH = o.height - MARGIN.top - MARGIN.bottom;
    const totals = stackTotals(series);
    const max = totals.reduce((m, v) => Math.max(m, v), 0);
    const whole = o.integer === undefined ? series.every((sr) => (sr.values || []).every((v) => v === null || v === undefined || Number.isInteger(Number(v)))) : o.integer;
    const ticks = niceTicks(max, 4, { integer: whole });
    const y = linearScale([0, ticks[ticks.length - 1]], [MARGIN.top + plotH, MARGIN.top]);
    const bands = bandLayout(categories.length, plotW, { gap: 6, maxBand: 24 });
    return { plotW, plotH, totals, ticks, y, bands };
  }

  function draw() {
    clear(plot);
    const g = geometry();
    const any = g.totals.some((v) => v > 0);
    if (categories.length === 0 || !any) {
      plot.appendChild(emptyChart(o.emptyText || "No data in this time range.", o.height));
      return;
    }
    const svg = s("svg", { class: "chart-svg", width, height: o.height, viewBox: "0 0 " + width + " " + o.height, role: "img", "aria-label": (o.label || "Chart") + ": " + series.map((sr) => sr.name).join(", ") + " across " + categories.length + " periods" });
    drawYAxis(svg, g.ticks, g.y, MARGIN.left, MARGIN.left + g.plotW, yFormat);
    const stacked = stackValues(series);
    const every = labelEvery(categories.length, g.plotW, 56);
    categories.forEach((label, i) => {
      const x = MARGIN.left + g.bands.x(i);
      // Find the topmost non-empty segment: only it gets the rounded data end.
      let topSeries = -1;
      for (let k = series.length - 1; k >= 0; k -= 1) {
        if (stacked[k][i][1] - stacked[k][i][0] > 0) {
          topSeries = k;
          break;
        }
      }
      series.forEach((sr, k) => {
        const [v0, v1] = stacked[k][i];
        if (v1 - v0 <= 0) return;
        const yTop = g.y(v1);
        const yBottom = g.y(v0);
        // A 2px gap in the surface colour separates segments; no outlines.
        const gap = k === 0 ? 0 : 2;
        const height = Math.max(1, yBottom - yTop - gap);
        const cls = "bar mark-fill " + colorClassFor(sr.name, k, o.palette) + (sr.other ? " c-series-other" : "") + (i === cursor ? " is-active" : "");
        if (k === topSeries) svg.appendChild(s("path", { class: cls, d: barPath(x, yTop, g.bands.band, height, 4) }));
        else svg.appendChild(s("rect", { class: cls, x, y: yTop, width: g.bands.band, height }));
      });
      if (i % every === 0) svg.appendChild(s("text", { class: "chart-tick", x: x + g.bands.band / 2, y: o.height - 6, "text-anchor": "middle" }, String(label)));
    });
    if (cursor >= 0) svg.appendChild(s("rect", { class: "chart-cursor", x: MARGIN.left + cursor * g.bands.step, y: MARGIN.top, width: g.bands.step, height: g.plotH }));
    plot.appendChild(svg);
  }

  function rowsAt(i) {
    const rows = series
      .map((sr, k) => ({ value: valueFormat(Number(sr.values[i]) || 0), label: sr.name, colorClass: sr.other ? "c-series-other" : colorClassFor(sr.name, k, o.palette) }))
      .reverse();
    if (series.length > 1) rows.push({ value: valueFormat(stackTotals(series)[i] || 0), label: "total" });
    return rows;
  }

  function setCursor(i, announce) {
    cursor = Math.max(0, Math.min(categories.length - 1, i));
    draw();
    const g = geometry();
    tip.show(MARGIN.left + g.bands.x(cursor) + g.bands.band, MARGIN.top, String(categories[cursor]), rowsAt(cursor));
    if (announce) readout.textContent = categories[cursor] + ": " + rowsAt(cursor).map((r) => r.label + " " + r.value).join(", ");
  }

  plot.addEventListener("pointermove", (event) => {
    if (categories.length === 0) return;
    const g = geometry();
    const i = bandIndex(localPoint(plot, event).x - MARGIN.left, categories.length, g.plotW);
    if (i !== cursor) setCursor(i, false);
  });
  const leave = () => {
    cursor = -1;
    tip.hide();
    draw();
  };
  plot.addEventListener("pointerleave", () => {
    if (globalThis.document.activeElement !== plot) leave();
  });
  plot.addEventListener("blur", leave);
  plot.addEventListener("keydown", (event) => {
    const n = categories.length;
    if (n === 0) return;
    if (event.key === "ArrowRight") setCursor(cursor < 0 ? 0 : cursor + 1, true);
    else if (event.key === "ArrowLeft") setCursor(cursor < 0 ? n - 1 : cursor - 1, true);
    else if (event.key === "Home") setCursor(0, true);
    else if (event.key === "End") setCursor(n - 1, true);
    else if (event.key === "Escape" && cursor >= 0) leave();
    else return;
    event.preventDefault();
  });

  autosize(el, (w) => {
    width = w;
    draw();
  });

  el.update = (next) => {
    if (next.categories) categories = next.categories;
    if (next.series) series = foldSeries(next.series);
    cursor = -1;
    tip.hide();
    draw();
  };
  el.legendItems = () => series.map((sr, k) => ({ label: sr.name, colorClass: sr.other ? "c-series-other" : colorClassFor(sr.name, k, o.palette), shape: "rect" }));
  el.tableData = () => ({
    columns: [o.categoryLabel || "Period"].concat(series.map((sr) => sr.name), series.length > 1 ? ["Total"] : []),
    rows: categories.map((label, i) => [String(label)].concat(series.map((sr) => valueFormat(Number(sr.values[i]) || 0)), series.length > 1 ? [valueFormat(stackTotals(series)[i] || 0)] : [])),
  });
  return el;
}
