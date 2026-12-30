// Drawing one dashboard panel from what POST /v1/dashboards/{id}/run returns for it:
// {id, title, chart, render, status, error, data, resolved_query, range}. The chart
// components of web/components/charts do the drawing; every chart keeps a table view.

import { h } from "../../lib/dom.js";
import { formatCompact, formatNumber, formatPercent } from "../../lib/format.js";
import { formatDateTime } from "../../lib/time.js";
import { button, chartFrame, emptyState, heatGrid, notice, stackedBars, statTile, table, timeChart, topN, truthMarks } from "../../components/index.js";
import { searchHref } from "../alerts/kit.js";

export const CHART_TYPES = Object.freeze([
  { value: "stat", label: "Single number" },
  { value: "line", label: "Line over time" },
  { value: "area", label: "Area over time" },
  { value: "bar", label: "Bars" },
  { value: "pie", label: "Shares" },
  { value: "table", label: "Table" },
  { value: "heatmap", label: "Heat map" },
  { value: "map-table", label: "By country" },
]);

// Twelve columns. Panels are placed left to right in order and wrap when a row is full,
// so moving a panel is changing its place in the list.
export function packPanels(panels) {
  let x = 0;
  let y = 0;
  let rowH = 0;
  return (panels || []).map((panel) => {
    const w = Math.max(1, Math.min(12, Number(panel.w) || 6));
    const hgt = Math.max(1, Math.min(12, Number(panel.h) || 4));
    if (x + w > 12) {
      x = 0;
      y += rowH;
      rowH = 0;
    }
    const placed = Object.assign({}, panel, { x, y, w, h: hgt });
    x += w;
    rowH = Math.max(rowH, hgt);
    return placed;
  });
}

function timeLabel(iso, spanSeconds) {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return String(iso);
  const text = formatDateTime(ms, { utc: true });
  return spanSeconds && spanSeconds >= 86400 ? text.split(",")[0] : text;
}

// A panel that ran and found nothing to draw.
export function panelIsEmpty(data) {
  return isEmpty(data);
}

function isEmpty(data) {
  if (!data) return true;
  if (data.kind === "stat") return data.value === null || data.value === undefined;
  if (data.kind === "table") return (data.rows || []).length === 0;
  if (data.kind === "pie") return (data.slices || []).length === 0;
  if (data.kind === "heatmap") return (data.cells || []).length === 0;
  if (data.kind === "map-table") return (data.rows || []).length === 0;
  const series = data.series || [];
  return series.length === 0 || series.every((sr) => (sr.values || []).every((v) => !v));
}

function framed(title, chart) {
  return chartFrame({ title, chart, legend: chart.legendItems ? chart.legendItems() : null, tableData: chart.tableData ? chart.tableData() : null });
}

// What a table that does not hold every row says under itself. `total_rows` is how many
// rows there are; with `at_least` it is a lower bound (more events match than were
// read, and nothing counted them), and then no number is given as the total.
export function tableCutText(data) {
  if (!data || !data.truncated) return null;
  const shown = (data.rows || []).length;
  const total = Number(data.total_rows) || 0;
  if (data.at_least) return total > shown ? "Showing the first " + formatNumber(shown) + " of at least " + formatNumber(total) + " rows." : "Showing the first " + formatNumber(shown) + " rows. More match; how many is not known.";
  return "Showing the first " + formatNumber(shown) + " of " + formatNumber(total) + " rows.";
}

// A cell of a table as text. A time is printed in the reader's form only when it is an
// instant; a value that cannot be read as one is shown as it is, never as an empty cell.
function cellText(type, value) {
  if (value === null || value === undefined) return "";
  if (type === "time" && typeof value === "string" && !Number.isNaN(Date.parse(value))) return formatDateTime(Date.parse(value), { seconds: true });
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

function tableOf(title, data) {
  const columns = (data.columns || []).map((c, i) => ({ key: "c" + i, label: c.name, align: c.type === "number" ? "right" : null, mono: c.type !== "number", render: (row) => cellText(c.type, row[i]) }));
  return h("div", { class: "dashboards-table" }, table({ label: title, columns, rows: data.rows || [], height: 220 }), data.truncated ? h("p", { class: "muted", dataset: { cut: "true" } }, tableCutText(data)) : null);
}

// One measure by a field, not over time: drawn as ranked bars, not as a chart frame.
function isRanked(data) {
  return Boolean(data) && data.kind === "bar" && !data.time && Array.isArray(data.categories) && (data.series || []).length === 1;
}

// The chart for a panel's data. `title` names the chart and its table view.
export function drawData(title, data) {
  const kind = data.kind;
  if (kind === "stat") {
    const value = typeof data.value === "number" ? formatCompact(data.value) + (data.unit ? " " + data.unit : "") : String(data.value);
    // `at_least`: the number counts what was read, and more match. `sparkline_cut`: the
    // number is whole and the trend line is a part of the buckets. Each is said in words.
    const cut = data.sparkline_cut;
    // `total_rows`: the result has several rows and the number is the first row's.
    const hint = data.at_least ? "At least: more match than were counted" : cut ? "Trend: the last " + formatNumber(cut.kept) + " of " + formatNumber(cut.of) + " points" : data.total_rows > 1 ? "The first of " + formatNumber(data.total_rows) + " rows" : null;
    // The trend line is a list of {t, v} points; the line is drawn from their numbers.
    const spark = Array.isArray(data.sparkline) && data.sparkline.length > 1 ? data.sparkline.map((point) => (point && typeof point === "object" ? point.v : point)) : null;
    return statTile({ label: data.label || title, value: data.at_least && typeof data.value === "number" ? value + "+" : value, hint, spark, sparkLabel: title + " over time" });
  }
  if (kind === "table") return tableOf(title, data);
  if (kind === "line" || kind === "area") {
    const times = (data.x || []).map((iso) => Date.parse(iso));
    // Every series the server sent is drawn: it has cut them to the limit of the panel
    // already, and says so. A line left out here would be left out without a word.
    const lines = (data.series || []).map((sr) => ({ name: sr.name, points: times.map((t, i) => [t, sr.values[i] === undefined ? null : sr.values[i]]) }));
    return framed(title, timeChart({ series: lines, maxSeries: lines.length, area: kind === "area", yFormat: formatCompact, label: title, height: 200 }));
  }
  if (kind === "bar") {
    // One measure by a field ("top callers"): ranked horizontal bars, the name on the
    // left and the value on the right, as on the Search page. Upright bars are for time
    // and for several series side by side.
    if (isRanked(data)) {
      const values = data.series[0].values || [];
      const items = data.categories.map((name, i) => ({ label: name === null || name === "" ? "(none)" : String(name), value: values[i] }));
      const what = (data.series[0].name || "Value") + (data.x_label ? " by " + data.x_label : "");
      return h("div", { class: "dashboards-ranked" }, h("p", { class: "dashboards-ranked-title muted small" }, what), topN({ label: title + ": " + what, limit: items.length, items, valueFormat: formatNumber }));
    }
    const categories = data.time || !data.categories ? (data.x || []).map((iso) => timeLabel(iso, data.span_seconds)) : data.categories.map(String);
    return framed(title, stackedBars({ categories, series: data.series || [], palette: "categorical", height: 200, label: title, valueFormat: formatNumber }));
  }
  if (kind === "pie") {
    const total = data.total || (data.slices || []).reduce((sum, sl) => sum + (sl.value || 0), 0);
    const slices = (data.slices || []).map((sl) => ({ label: String(sl.name), value: sl.value, hint: total ? formatPercent(sl.value / total) : null }));
    return topN({ label: title, limit: slices.length, items: slices, valueFormat: formatNumber });
  }
  if (kind === "map-table") {
    // A row without a code is the events whose country is not known: it is listed with
    // the others, under the name the server gives it.
    const countries = (data.rows || []).map((row) => ({ label: String(row.code || row.name || "Unknown"), value: row.value, hint: row.share === undefined || row.share === null ? null : formatPercent(row.share) }));
    return topN({ label: title, limit: countries.length, items: countries, valueFormat: formatNumber });
  }
  if (kind === "heatmap") {
    const xs = data.x || [];
    const ys = data.y || [];
    const values = ys.map(() => xs.map(() => 0));
    for (const cell of data.cells || []) if (values[cell[1]] && cell[0] < xs.length) values[cell[1]][cell[0]] = cell[2];
    return heatGrid({ rows: ys.map(String), cols: xs.map((v) => (/^\d{4}-\d\d-\d\dT/.test(String(v)) ? timeLabel(v, 86400) : String(v))), values, label: title, valueFormat: formatNumber });
  }
  return notice("This panel returned a kind of data this version cannot draw: " + String(kind) + ".", { tone: "warn" });
}

// One panel as a card: heading, the chart or its state, and "Open in Search".
export function panelCard(ctx, panel, opts) {
  const o = opts || {};
  const title = panel.title || "Untitled panel";
  const data = panel.data || null;
  const charted = data && ["line", "area", "bar"].includes(data.kind) && !isRanked(data) && panel.status !== "error" && !isEmpty(data);
  let body;
  if (panel.status === "error" || panel.error) {
    const err = panel.error || {};
    body = h("div", { class: "dashboards-panel-error", role: "alert" }, h("strong", null, "This panel could not run."), h("p", null, err.message || "The query failed."), typeof err.position === "number" ? h("p", { class: "muted" }, "At character " + err.position + " of the query.") : null);
  } else if (isEmpty(data)) {
    // With a note the server says why there is nothing to draw: the query did match.
    body = data && data.note ? emptyState({ compact: true, title: "Nothing to draw", body: String(data.note), note: "Open the query in Search to see its result." }) : emptyState({ compact: true, title: "No data in this time range", body: "The query ran and matched nothing.", note: "Widen the time range, or open the query in Search to check it." });
  } else {
    body = drawData(title, data);
  }
  // `note`: what the server says of this drawing in a sentence (rows it could not place,
  // the one series a number shows, why a chart is shown as a table). Printed with it.
  const said = data && data.note && !(panel.status === "error" || panel.error) && !isEmpty(data) ? h("p", { class: "dashboards-panel-note muted small", role: "note", dataset: { note: "true" } }, String(data.note)) : null;
  const query = panel.resolved_query || panel.query || "";
  const range = panel.range || {};
  const search = query && ctx.can("query:run") ? button({ label: "Open in Search", size: "sm", variant: "ghost", icon: "search", ariaLabel: "Open " + title + " in Search", href: searchHref(ctx, query, { start: range.start, end: range.end }) }) : null;
  const el = h(
    "section",
    { class: "card dashboards-panel", dataset: { panel: panel.id || "" }, "aria-label": title },
    charted ? null : h("h3", { class: "dashboards-panel-title" }, title),
    panel.description ? h("p", { class: "dashboards-panel-text muted" }, panel.description) : null,
    h("div", { class: "dashboards-panel-body" }, body),
    said,
    // Never a capped count without a word beside it: what the server says about the read.
    panel.status === "error" || panel.error ? null : truthMarks(Object.assign({}, panel.meta || {}, { partial: Boolean(panel.partial || (panel.meta && panel.meta.partial)), more: Boolean((panel.meta && panel.meta.more) || (data && (data.at_least || (data.truncated && data.kind !== "table")))) })),
    h("div", { class: "dashboards-panel-foot" }, range.inherited === false ? h("span", { class: "muted" }, "Own time range") : null, panel.cached ? h("span", { class: "muted" }, "Cached") : null, search, o.actions || null),
  );
  if (o.place !== false) {
    el.style.setProperty("grid-column", (Number(panel.x) || 0) + 1 + " / span " + (Number(panel.w) || 6));
    el.style.setProperty("grid-row", (Number(panel.y) || 0) + 1 + " / span " + (Number(panel.h) || 4));
  }
  return el;
}
