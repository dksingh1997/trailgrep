// The results area of Search. An event query shows events as a table or as JSON, with a
// column picker. A query with a table-making stage shows its table, and a chart when the
// shape allows one (timechart, stats ... by, top, rare).

import { h, clear } from "../../lib/dom.js";
import { formatNumber } from "../../lib/format.js";
import { flattenEvent } from "../../lib/jsonview.js";
import { printable } from "../../lib/safe.js";
import { formatDateTime } from "../../lib/time.js";
import { button, chartFrame, columnPicker, jsonTree, notice, segmented, table, timeChart, topN, truthMarks } from "../../components/index.js";
import { chartFor, columnChoices, eventSummary, eventsShown, nextLimit, resultKind, resultQuery } from "./model.js";

const JSON_PAGE = 25;
const flatCache = new WeakMap();

// The first leaf of an event at a field path. Flattening is cached per event because a
// table reads the same event once per column and again on every sort.
export function leafOf(event, path) {
  let flat = flatCache.get(event);
  if (!flat) {
    flat = flattenEvent(event);
    flatCache.set(event, flat);
  }
  const leaves = flat.get(path);
  return leaves && leaves.length ? leaves[0] : undefined;
}

function timeText(value) {
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? printable(value) : formatDateTime(ms, { seconds: true });
}

function eventColumn(key) {
  const column = { key, label: key, sortable: true, value: (event) => leafOf(event, key) };
  if (key === "_time" || key === "_ingest_time") {
    column.width = 216;
    column.render = (event) => timeText(leafOf(event, key));
  }
  return column;
}

// resultsView({onOpenEvent(event), onInclude(field, value), onColumns(keys), onView(view),
//              onDisplay(display), onMore(limit)})
// Methods: show({result, text, columns, view, display, fields}), setStale(bool)
export function resultsView(opts) {
  const o = opts || {};
  const toolbar = h("div", { class: "search-results-bar" });
  const body = h("div", { class: "search-results-body" });
  const el = h("section", { class: "search-results", "aria-label": "Results" }, toolbar, body);
  let jsonShown = JSON_PAGE;

  function showEvents(state) {
    const events = state.result.events;
    const columns = state.columns;
    const viewToggle = segmented({ label: "View", value: state.view, options: [{ value: "table", label: "Table", icon: "table" }, { value: "json", label: "JSON", icon: "braces" }], onChange: (next) => o.onView(next) });
    const picker = state.view === "table" ? columnPicker({ columns: columnChoices(state.fields, columns), visible: columns, onChange: (keys) => o.onColumns(keys) }) : null;
    toolbar.append(h("span", { class: "search-results-count" }, formatNumber(events.length) + (events.length === 1 ? " event" : " events")), h("span", { class: "grow" }), picker || "", viewToggle);
    if (state.view === "json") {
      const list = h("ol", { class: "search-json-list" });
      const more = h("div", { class: "search-json-more" });
      const draw = () => {
        clear(list);
        clear(more);
        for (const event of events.slice(0, jsonShown)) {
          list.appendChild(
            h(
              "li",
              { class: "search-json-event card" },
              h("div", { class: "search-json-head" }, h("time", { class: "mono", datetime: event._time }, timeText(event._time)), h("span", { class: "muted" }, printable(event._type, 40)), h("span", { class: "grow truncate" }, printable(eventSummary(event), 120)), button({ label: "Details", size: "sm", variant: "ghost", onClick: () => o.onOpenEvent(event) })),
              jsonTree(event, { expandDepth: 1, label: "Event", onValueClick: ({ path, value }) => o.onInclude(path, value) }),
            ),
          );
        }
        if (events.length > jsonShown) {
          more.appendChild(button({ label: "Show " + Math.min(JSON_PAGE, events.length - jsonShown) + " more", onClick: () => { jsonShown += JSON_PAGE; draw(); } }));
        } else {
          const foot = moreEvents(state);
          if (foot) more.appendChild(foot);
        }
      };
      draw();
      body.append(list, more);
      return;
    }
    const grid = table({
      label: "Events",
      columns: columns.map(eventColumn),
      rows: events,
      sort: { key: "_time", dir: "desc" },
      onRowClick: (event) => o.onOpenEvent(event),
      rowClass: (event) => (state.eventId && event._id === state.eventId ? "is-selected" : null),
    });
    body.appendChild(grid);
    const foot = moreEvents(state);
    if (foot) body.appendChild(foot);
    // After "Load more" the list is longer, not new: stay where the reader was.
    if (state.keepPlace && state.keepTop) grid.scrollTop = state.keepTop;
  }

  // Under a list that is not the whole answer: how much of it this is, and the way to
  // more. The limit is raised a step at a time; at the most, the way on is a filter.
  function moreEvents(state) {
    // The query that gave the result says whether a stage stands behind the filter.
    const asked = typeof state.resultText === "string" ? state.resultText : state.text;
    const told = eventsShown(state.result, asked);
    if (!told || told.whole) return null;
    const next = o.onMore ? nextLimit(state.limit, state.result.events.length) : null;
    const partial = Boolean(state.result.meta && state.result.meta.partial);
    return h(
      "div",
      { class: "search-more" },
      h("span", { class: "search-more-text" }, told.text + "."),
      next
        ? button({ label: "Load more", ariaLabel: "Load more events, up to " + formatNumber(next), onClick: () => o.onMore(next) })
        : h("span", { class: "muted" }, partial ? "The search stopped early. Narrow the time range or add a filter." : told.staged ? "This is the most one search shows. Narrow the time range or add a filter to see the rest." : "This is the most one search shows. Narrow the time range or add a filter to reach older events."),
    );
  }

  function showTable(state) {
    const result = state.result;
    // The query that gave the table says how to draw it (`timechart ... by`, `top`), not
    // what stands in the editor now: that may have been typed since and never run.
    const chart = chartFor(result, resultQuery(state).text);
    const display = chart ? state.display : "table";
    toolbar.append(h("span", { class: "search-results-count" }, formatNumber(result.rows.length) + (result.rows.length === 1 ? " row" : " rows")), h("span", { class: "grow" }));
    if (chart) {
      toolbar.appendChild(segmented({ label: "Show the result as", value: display, options: [{ value: "chart", label: "Chart", icon: "chart" }, { value: "table", label: "Table", icon: "table" }], onChange: (next) => o.onDisplay(next) }));
    }
    if (chart && display === "chart") {
      if (chart.type === "time") {
        const node = timeChart({ series: chart.series, area: chart.series.length === 1, height: 260, label: "Result over time" });
        // No table twin inside the frame: the Chart / Table switch in the toolbar is it.
        body.appendChild(h("div", { class: "card search-chart" }, chartFrame({ title: chart.series.length === 1 ? chart.series[0].name + " over time" : chart.measure ? chart.measure + " over time" : "Over time", subtitle: chart.truncated ? "The " + chart.series.length + " largest groups. Switch to the table for all of them." : "", chart: node, legend: node.legendItems() })));
      } else {
        const bars = topN({ label: chart.measure + " by " + chart.dimension, limit: 20, items: chart.items.map((item) => ({ label: item.label, value: item.value })) });
        body.appendChild(h("div", { class: "card search-chart" }, chartFrame({ title: chart.measure + " by " + chart.dimension, subtitle: chart.truncated ? "The first 20 rows. Switch to the table for all " + formatNumber(result.rows.length) + "." : "", chart: bars })));
      }
      return;
    }
    const numeric = result.columns.map((_, c) => result.rows.length > 0 && result.rows.every((row) => row[c] === null || typeof row[c] === "number"));
    body.appendChild(
      table({
        label: "Result table",
        columns: result.columns.map((name, c) => ({
          key: c,
          label: name,
          sortable: true,
          align: numeric[c] ? "right" : null,
          render: name === "_time" ? (row) => timeText(row[c]) : (row) => (Array.isArray(row[c]) ? row[c].join(", ") : typeof row[c] === "number" ? formatNumber(row[c]) : row[c]),
        })),
        rows: result.rows,
      }),
    );
  }

  el.show = (state) => {
    const before = body.querySelector(".table-wrap");
    state.keepTop = before ? before.scrollTop : 0;
    clear(toolbar);
    clear(body);
    const meta = state.result.meta || {};
    const isTable = resultKind(state.result) === "table";
    // A list of events cut at the limit is right as far as it goes: the count and "Load
    // more" under it say so. A table, a chart or a read that stopped early can be a
    // different answer from the whole one, and that is said above it.
    if (isTable || meta.partial) {
      const marks = truthMarks(meta, { notes: false });
      if (marks) body.appendChild(marks);
      for (const text of meta.notes || []) body.appendChild(notice(text, { tone: meta.partial ? "warn" : "info" }));
    }
    if (isTable) showTable(state);
    else showEvents(state);
    state.keepPlace = false;
  };
  el.setBody = (node) => {
    clear(toolbar);
    clear(body).appendChild(node);
  };
  el.setStale = (stale) => {
    el.classList.toggle("is-stale", Boolean(stale));
    el.setAttribute("aria-busy", stale ? "true" : "false");
  };
  el.resetPaging = () => {
    jsonShown = JSON_PAGE;
  };
  return el;
}
