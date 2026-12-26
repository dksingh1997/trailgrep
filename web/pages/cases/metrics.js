// Case figures: the block at the top of the Cases page. It draws what
// GET /v1/cases/metrics?start= returns (src/trailgrep/cases/metrics.py):
//
//   {window: {start, end}, cases, merged, opened, resolved,
//    open_now: {total, by_status: {open, in_progress}, by_severity: {critical, ... info}},
//    time_to_resolve: {cases, median_seconds, p90_seconds},
//    by_owner: [{owner, opened, resolved, open_now, median_seconds_to_resolve}],
//    by_resolution: [{resolution, cases}], other_resolutions, partial, note}
//
// `opened`, `resolved` and the times count the period. `open_now` is every case that is
// not resolved at this moment, whenever it was opened. The period is in the URL
// (?period=7d|90d|all, 30 days without it) so a link opens on the same figures. The
// block fails on its own: the list below does not wait for it.

import { h } from "../../lib/dom.js";
import { formatDuration, formatNumber, plural } from "../../lib/format.js";
import { notice, segmented, severityPill, statTile, table, truthMarks } from "../../components/index.js";
import { caseStatus, section, words } from "../alerts/kit.js";
import { ALERT_SEVERITIES } from "../alerts/model.js";

// `start` is what the route is sent; `when` ends the sentences about the period.
export const PERIODS = Object.freeze([
  { value: "7d", label: "7 days", start: "-7d", when: "in the last 7 days" },
  { value: "30d", label: "30 days", start: "-30d", when: "in the last 30 days" },
  { value: "90d", label: "90 days", start: "-90d", when: "in the last 90 days" },
  { value: "all", label: "All time", start: "all", when: "since the first case" },
]);
const DEFAULT_PERIOD = "30d";
const CANCEL_KEY = "case-metrics";

const periodNamed = (value) => PERIODS.find((period) => period.value === value) || PERIODS.find((period) => period.value === DEFAULT_PERIOD);

// The period a URL asks for; anything else is the last 30 days.
export function periodOf(query) {
  return periodNamed(query && query.period).value;
}

// The query of GET /v1/cases/metrics for a period.
export function metricsParams(period) {
  return { start: periodNamed(period).start };
}

const span = (seconds) => (seconds === null || seconds === undefined ? "\u2013" : formatDuration(seconds * 1000));
const count = (n) => formatNumber(Number(n) || 0);
const sentence = (text) => text[0].toUpperCase() + text.slice(1);

// One line of marks with their numbers: "Open 3  In progress 1".
function countList(label, entries) {
  return h(
    "ul",
    { class: "cases-metrics-counts", "aria-label": label },
    entries.map((entry) =>
      h("li", null, entry.mark, " ", entry.href ? h("a", { class: "cases-metrics-count num", href: entry.href, "aria-label": entry.name }, count(entry.count)) : h("span", { class: "cases-metrics-count num" }, count(entry.count))),
    ),
  );
}

function ownerTable(rows) {
  return table({
    label: "Case figures by owner",
    rows: rows.map((row, index) => Object.assign({ key: "owner-" + index }, row)),
    rowKey: "key",
    virtual: false,
    columns: [
      { key: "owner", label: "Owner", primary: true, minWidth: 160, render: (row) => (row.owner ? h("span", { class: "truncate" }, row.owner) : h("span", { class: "dim" }, "Nobody")) },
      { key: "open_now", label: "Open now", width: 100, align: "right", render: (row) => count(row.open_now) },
      { key: "opened", label: "Opened", width: 90, align: "right", render: (row) => count(row.opened) },
      { key: "resolved", label: "Resolved", width: 90, align: "right", render: (row) => count(row.resolved) },
      { key: "median_seconds_to_resolve", label: "Median time to resolve", width: 180, render: (row) => span(row.median_seconds_to_resolve) },
    ],
  });
}

function resolutionTable(rows) {
  return table({
    label: "Resolved cases by resolution",
    rows: rows.map((row, index) => Object.assign({ key: "resolution-" + index }, row)),
    rowKey: "key",
    virtual: false,
    columns: [
      { key: "resolution", label: "Resolution", primary: true, minWidth: 220, render: (row) => (row.resolution ? h("span", { class: "truncate", title: row.resolution }, row.resolution) : h("span", { class: "dim" }, "No resolution written")) },
      { key: "cases", label: "Cases", width: 90, align: "right", render: (row) => count(row.cases) },
    ],
  });
}

function fold(title, body, extra) {
  return h("details", { class: "cases-metrics-fold" }, h("summary", null, title), body, extra || null);
}

// The figures as nodes. `ctx` builds the links, `period` words the sentences.
export function metricsBody(ctx, found, period) {
  const m = found || {};
  const chosen = periodNamed(period);
  const marks = m.partial ? truthMarks({ partial: true, notes: m.note ? [m.note] : [] }) : null;
  if (!m.cases) {
    return [h("p", { class: "muted" }, "No case has been opened yet, so there is nothing to count. The figures fill in with the first case."), marks];
  }
  const open = m.open_now || {};
  const took = m.time_to_resolve || {};
  const measured = Number(took.cases) || 0;
  const tookHint = !measured ? "No case was resolved " + chosen.when : measured === 1 ? "From 1 resolved case" : "From " + count(measured) + " resolved cases, 9 in 10 within " + span(took.p90_seconds);
  const tiles = h(
    "div",
    { class: "cases-metrics-tiles" },
    statTile({ label: "Open now", value: count(open.total), hint: "Not resolved, whenever they were opened" }),
    statTile({ label: "Opened", value: count(m.opened), hint: sentence(chosen.when) }),
    statTile({ label: "Resolved", value: count(m.resolved), hint: sentence(chosen.when) }),
    statTile({ label: "Median time to resolve", value: span(took.median_seconds), hint: tookHint }),
  );
  const keep = chosen.value === DEFAULT_PERIOD ? {} : { period: chosen.value };
  const byStatus = Object.keys(open.by_status || {}).map((name) => ({ mark: caseStatus(name), count: open.by_status[name] }));
  const bySeverity = Object.keys(open.by_severity || {}).map((name) => {
    const n = Number(open.by_severity[name]) || 0;
    const known = ALERT_SEVERITIES.includes(name);
    return { mark: severityPill(name), count: n, href: known && n ? ctx.href("/alerts/cases", Object.assign({ severity: name }, keep)) : null, name: "Show the " + plural(n, "open case", "open cases") + " of severity " + words(name).toLowerCase() };
  });
  const owners = Array.isArray(m.by_owner) ? m.by_owner : [];
  const resolutions = Array.isArray(m.by_resolution) ? m.by_resolution : [];
  const others = Number(m.other_resolutions) || 0;
  const merged = Number(m.merged) || 0;
  return [
    tiles,
    h(
      "div",
      { class: "cases-metrics-open" },
      h("div", null, h("h3", { class: "cases-metrics-sub" }, "Open now, by status"), countList("Open cases by status", byStatus)),
      h("div", null, h("h3", { class: "cases-metrics-sub" }, "Open now, by severity"), countList("Open cases by severity", bySeverity)),
    ),
    owners.length ? fold("By owner", ownerTable(owners)) : null,
    resolutions.length ? fold("How cases were resolved", resolutionTable(resolutions), others ? h("p", { class: "muted small" }, plural(others, "more case", "more cases") + " had other resolutions.") : null) : null,
    merged ? h("p", { class: "cases-metrics-note muted small" }, plural(merged, "case", "cases") + " merged into another case " + (merged === 1 ? "is" : "are") + " left out, so no investigation is counted twice.") : null,
    marks,
  ];
}

// caseMetrics(ctx) -> the section, with load(), update(ctx) and destroy(). The caller
// decides when the first read starts (after the list's own, which matters more).
export function caseMetrics(context) {
  let ctx = context;
  let period = periodOf(ctx.query);
  const body = h("div", { class: "cases-metrics-body", "aria-live": "polite" });
  const pick = segmented({
    label: "Period of the case figures",
    value: period,
    options: PERIODS.map((item) => ({ value: item.value, label: item.label })),
    onChange(value) {
      period = value;
      ctx.setQuery({ period: value === DEFAULT_PERIOD ? null : value }, { push: true });
      load();
    },
  });
  const el = section("Case figures", body, { class: "cases-metrics", actions: pick });

  async function load() {
    const asked = period;
    body.replaceChildren(h("p", { class: "muted" }, "Reading the case figures\u2026"));
    try {
      const found = await ctx.api.getCaseMetrics(metricsParams(asked), { cancelKey: CANCEL_KEY });
      if (asked === period) body.replaceChildren(...metricsBody(ctx, found, asked).filter(Boolean));
    } catch (err) {
      if ((err && err.cancelled) || asked !== period) return;
      body.replaceChildren(notice("Could not read the case figures. " + ((err && err.message) || "The server did not answer."), { tone: "warn", action: { label: "Retry", onClick: load } }));
    }
  }

  el.load = load;
  // The URL changed (Back, a link): follow its period, and read again only if it differs.
  el.update = (next) => {
    ctx = next;
    const wanted = periodOf(ctx.query);
    if (wanted === period) return;
    period = wanted;
    pick.setValue(period);
    load();
  };
  el.destroy = () => ctx.api.cancel(CANCEL_KEY);
  return el;
}
