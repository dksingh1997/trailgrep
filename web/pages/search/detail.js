// The event detail drawer: every field with include and exclude, the JSON tree, the raw
// JSON, and the "surrounding events" pivots (the same user, IP address, host or key
// around this moment).
//
// Everything shown here is log data and goes in as text only.

import { h, clear } from "../../lib/dom.js";
import { flattenEvent, valueText } from "../../lib/jsonview.js";
import { printable } from "../../lib/safe.js";
import { formatDateTime } from "../../lib/time.js";
import { button, codeBlock, copyButton, drawer, errorPanel, iconButton, jsonTree, kvList, notice, select, skeleton, tabs } from "../../components/index.js";
import { eventSummary, pivotSearch, pivotsFor } from "./model.js";

const WINDOWS = [
  { value: "60", label: "1 minute before and after" },
  { value: "300", label: "5 minutes before and after" },
  { value: "1800", label: "30 minutes before and after" },
  { value: "3600", label: "1 hour before and after" },
];

function fieldsTable(event, o) {
  const body = h("tbody");
  for (const [path, leaves] of flattenEvent(event)) {
    const shown = leaves.slice(0, 8);
    const values = h("td", { class: "search-detail-value" });
    for (const leaf of shown) {
      const text = printable(typeof leaf === "string" ? leaf : valueText(leaf), 400);
      values.appendChild(
        h(
          "div",
          { class: "search-detail-leaf" },
          h("span", { class: "mono" }, text === "" ? "(empty text)" : text),
          h(
            "span",
            { class: "search-detail-actions" },
            iconButton({ icon: "plus", label: "Include " + path + " = " + text, size: "sm", onClick: () => o.onInclude(path, leaf) }),
            iconButton({ icon: "minus", label: "Exclude " + path + " = " + text, size: "sm", onClick: () => o.onExclude(path, leaf) }),
          ),
        ),
      );
    }
    if (leaves.length > shown.length) values.appendChild(h("div", { class: "muted small" }, leaves.length - shown.length + " more values; see the JSON tab"));
    const column = iconButton({ icon: "columns", label: (o.isColumn(path) ? "Remove column " : "Add column ") + path, size: "sm", onClick: () => { o.onToggleColumn(path); column.setAttribute("aria-pressed", String(o.isColumn(path))); } });
    column.setAttribute("aria-pressed", String(o.isColumn(path)));
    body.appendChild(h("tr", null, h("th", { scope: "row", class: "search-detail-field mono" }, path), values, h("td", { class: "search-detail-col" }, column)));
  }
  return h("table", { class: "search-detail-table" }, h("caption", { class: "sr-only" }, "Fields of this event"), h("thead", null, h("tr", null, h("th", { scope: "col" }, "Field"), h("th", { scope: "col" }, "Value"), h("th", { scope: "col" }, h("span", { class: "sr-only" }, "Column")))), body);
}

// The list of events around the anchor that share the pivot's value, newest first.
//
// `after_problem` is the server's sentence for a window in which so many events follow
// the anchor that they could not be read in order: it then lists none of them, because
// one from further on would look like the next one. The sentence stands above the list,
// where those events would be, and the list is never called all there is.
function contextList(found, anchorId, onOpen) {
  const events = found.events || [];
  const problem = typeof found.after_problem === "string" ? found.after_problem.trim() : "";
  const unread = problem ? h("div", { class: "search-context-unread" }, notice(problem, { tone: "warn" })) : null;
  if (events.length <= 1) {
    if (unread) return h("div", null, unread, h("p", { class: "muted small" }, "No event before this one was found with this value in that window."));
    return h("p", { class: "muted small" }, "No other events share this value in that window. Try a wider window.");
  }
  const list = h("ol", { class: "search-context-list" });
  for (const event of events.slice(0, 100)) {
    const isAnchor = event._id === anchorId;
    const label = h("span", { class: "search-context-text truncate" }, printable(eventSummary(event), 160), isAnchor ? h("span", { class: "search-context-here" }, " (this event)") : null);
    list.appendChild(
      h(
        "li",
        { class: "search-context-row" + (isAnchor ? " is-anchor" : ""), "aria-current": isAnchor ? "true" : null },
        h("time", { class: "search-context-time mono", datetime: event._time }, formatDateTime(Date.parse(event._time), { seconds: true })),
        h("span", { class: "search-context-type" }, printable(event._type, 40)),
        isAnchor ? label : h("button", { type: "button", class: "search-link search-context-open", onClick: () => onOpen(event) }, label),
      ),
    );
  }
  // `truncated` is one mark for both sides of the event, and it is always set with the
  // sentence: the line says what is known (more exist than are listed, and none of the
  // listed ones is later), and the sentence says what to do, which is not a narrower
  // window.
  const more = unread ? ", none of them after this event; there are more than the server returns" : found.truncated ? "; there are more than the server returns, so narrow the window" : "";
  return h("div", null, h("p", { class: "muted small" }, events.length + " events in the window" + (events.length > 100 ? ", showing the first 100" : "") + more), unread, list);
}

// openEventDetail({event, api, onInclude, onExclude, onToggleColumn, isColumn,
//                  onPivot({text, range}), onOpenEvent(event), onClose})
// Opens the drawer and returns it (with .close()).
export function openEventDetail(opts) {
  const o = opts;
  const event = o.event;
  const pivots = pivotsFor(event);
  let windowSeconds = 300;
  let activePivot = null;
  const contextSlot = h("div", { class: "search-context-slot", "aria-live": "polite" });

  async function loadContext(pivot) {
    activePivot = pivot;
    clear(contextSlot).appendChild(skeleton({ kind: "table", rows: 4, label: "Loading surrounding events" }));
    try {
      // `index` is optional: an event carries no _index (it is not stored on the event),
      // and without it the server looks in every index the caller may read.
      const params = { event_id: event._id, before: windowSeconds + "s", after: windowSeconds + "s", fields: pivot.field };
      if (event._index) params.index = event._index;
      const found = await o.api.getQueryContext(params, { cancelKey: "search-context" });
      clear(contextSlot).append(
        contextList(found, event._id, (other) => o.onOpenEvent(other)),
        h("div", { class: "search-context-foot" }, button({ label: "Open these in search", icon: "search", size: "sm", onClick: () => { panel.close(); o.onPivot(pivotSearch(event, pivot, windowSeconds)); } })),
      );
    } catch (err) {
      if (err && err.cancelled) return;
      clear(contextSlot).appendChild(errorPanel({ what: "Could not load surrounding events", error: err, onRetry: () => loadContext(pivot), compact: true }));
    }
  }

  const pivotButtons = pivots.map((pivot) => {
    const text = printable(pivot.value, 48);
    return button({ label: "Around " + pivot.label + ": " + text, size: "sm", onClick: () => loadContext(pivot) });
  });
  const windowSelect = select({ label: "Window", name: "window", value: String(windowSeconds), options: WINDOWS, onChange: (value) => { windowSeconds = Number(value); if (activePivot) loadContext(activePivot); } });
  const surrounding = h(
    "section",
    { class: "search-detail-section", "aria-label": "Surrounding events" },
    h("h3", { class: "search-detail-heading" }, "Surrounding events"),
    pivots.length
      ? h("div", null, h("div", { class: "search-pivots" }, pivotButtons), h("div", { class: "search-pivot-window" }, windowSelect), contextSlot)
      : h("p", { class: "muted small" }, "This event names no user, IP address, host or access key to pivot on."),
  );

  const meta = kvList(
    [
      { key: "Time", value: formatDateTime(Date.parse(event._time), { seconds: true }) + "  (" + event._time + ")" },
      { key: "Source type", value: event._type },
      event._index ? { key: "Index", value: event._index } : null,
      { key: "Event ID", value: event._id, mono: true, copy: true },
      event._file ? { key: "File", value: event._file, mono: true, maxLength: 200 } : null,
    ],
    { compact: true },
  );

  const handlers = { onInclude: (path, value) => { panel.close(); o.onInclude(path, value); }, onExclude: (path, value) => { panel.close(); o.onExclude(path, value); }, onToggleColumn: o.onToggleColumn, isColumn: o.isColumn };
  const views = tabs({
    label: "Event views",
    active: "fields",
    tabs: [
      { id: "fields", label: "Fields", render: () => fieldsTable(event, handlers) },
      {
        id: "json",
        label: "JSON",
        render: () =>
          h(
            "div",
            null,
            h("p", { class: "muted small" }, "Select a value to search for it."),
            jsonTree(event, { expandDepth: 2, label: "Event as a tree", onValueClick: ({ path, value }) => handlers.onInclude(path, value) }),
          ),
      },
      { id: "raw", label: "Raw", render: () => codeBlock(JSON.stringify(event, null, 2), { label: "Raw event", wrap: true }) },
    ],
  });

  const body = h("div", { class: "search-detail" }, meta, surrounding, views);
  const panel = drawer({
    title: printable(eventSummary(event), 120),
    body,
    width: 640,
    headActions: copyButton(() => JSON.stringify(event, null, 2), { label: "Copy event as JSON" }),
    onClose: () => {
      o.api.cancel("search-context");
      if (o.onClose) o.onClose();
    },
  });
  return panel;
}
