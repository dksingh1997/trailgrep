// The field sidebar: the fields in the loaded events with how many events have each,
// and under each field its top values with include and exclude buttons. The page turns
// a click into an edit of the query text (lib/query/edit.js).
//
// Field names and values come from log data. They are only ever set as text.

import { h, clear, uid } from "../../lib/dom.js";
import { formatNumber, formatPercent } from "../../lib/format.js";
import { printable } from "../../lib/safe.js";
import { icon, iconButton, input } from "../../components/index.js";

const RESERVED_LAST = new Set(["_id", "_file", "_ingest_time"]);
const SHOW_FIELDS = 60;

// fieldSidebar({onInclude(field, value), onExclude(field, value), onRequire(field, present),
//               onToggleColumn(field), isColumn(field)})
// Methods: update({fields, total}) where fields is lib/jsonview.js fieldStats output.
export function fieldSidebar(opts) {
  const o = opts || {};
  let fields = [];
  let total = 0;
  let filterText = "";
  let showAll = false;
  const open = new Set();

  const filter = input({ ariaLabel: "Filter fields", placeholder: "Filter fields", name: "field-filter", onInput: (value) => { filterText = String(value || "").trim().toLowerCase(); draw(); } });
  const count = h("span", { class: "search-fields-count" });
  const list = h("ul", { class: "search-fields-list" });
  const foot = h("div", { class: "search-fields-foot" });
  const el = h("aside", { class: "search-fields", "aria-label": "Fields" }, h("div", { class: "search-fields-head" }, h("h2", { class: "search-fields-title" }, "Fields"), count), filter, list, foot);

  function valueRow(field, entry) {
    const shown = printable(entry.value, 120);
    const share = total > 0 ? entry.count / total : 0;
    const bar = h("span", { class: "search-value-bar", "aria-hidden": "true" }, h("span", { class: "search-value-fill", style: { width: Math.max(2, Math.round(share * 100)) + "%" } }));
    return h(
      "li",
      { class: "search-value" },
      h("button", { type: "button", class: "search-value-text truncate", title: "Only events where " + field.field + " is " + shown, onClick: () => o.onInclude(field.field, entry.value) }, shown === "" ? "(empty text)" : shown),
      h("span", { class: "search-value-count num" }, formatNumber(entry.count)),
      bar,
      iconButton({ icon: "plus", label: "Include " + field.field + " = " + shown, size: "sm", onClick: () => o.onInclude(field.field, entry.value) }),
      iconButton({ icon: "minus", label: "Exclude " + field.field + " = " + shown, size: "sm", onClick: () => o.onExclude(field.field, entry.value) }),
    );
  }

  function fieldRow(field) {
    const isOpen = open.has(field.field);
    const panelId = uid("field");
    const share = total > 0 ? field.count / total : 0;
    const toggle = h(
      "button",
      // aria-controls only while the panel exists: a reference to nothing is an error.
      { type: "button", class: "search-field-toggle", "aria-expanded": isOpen ? "true" : "false", "aria-controls": isOpen ? panelId : null, onClick: () => { if (isOpen) open.delete(field.field); else open.add(field.field); draw(); } },
      icon(isOpen ? "chevron-down" : "chevron-right", { size: 12 }),
      h("span", { class: "search-field-name truncate", title: field.field }, field.field),
      h("span", { class: "search-field-share num", title: formatNumber(field.count) + " of " + formatNumber(total) + " events have this field" }, formatPercent(share)),
    );
    const row = h("li", { class: "search-field" + (isOpen ? " is-open" : "") }, toggle);
    if (!isOpen) return row;
    const isColumn = o.isColumn ? o.isColumn(field.field) : false;
    const actions = h(
      "div",
      { class: "search-field-actions" },
      h("button", { type: "button", class: "search-link", onClick: () => o.onToggleColumn(field.field) }, isColumn ? "Remove column" : "Add as column"),
      h("button", { type: "button", class: "search-link", onClick: () => o.onRequire(field.field, true) }, "Has this field"),
      h("button", { type: "button", class: "search-link", onClick: () => o.onRequire(field.field, false) }, "Missing this field"),
    );
    const values = h("ul", { class: "search-values", "aria-label": "Top values of " + field.field }, field.top.map((entry) => valueRow(field, entry)));
    const note = field.distinct > field.top.length ? h("p", { class: "search-values-note" }, "Top " + field.top.length + " of " + formatNumber(field.distinct) + " values in the loaded events") : null;
    row.appendChild(h("div", { class: "search-field-panel", id: panelId }, values, note, actions));
    return row;
  }

  function draw() {
    clear(list);
    clear(foot);
    const ordered = fields.filter((f) => !RESERVED_LAST.has(f.field)).concat(fields.filter((f) => RESERVED_LAST.has(f.field)));
    const matching = filterText ? ordered.filter((f) => f.field.toLowerCase().includes(filterText)) : ordered;
    const visible = showAll || filterText ? matching : matching.slice(0, SHOW_FIELDS);
    count.textContent = fields.length ? formatNumber(matching.length) + (filterText ? " of " + formatNumber(fields.length) : "") : "";
    if (fields.length === 0) {
      list.appendChild(h("li", { class: "search-fields-empty" }, "Fields appear here when a search returns events."));
      return;
    }
    if (matching.length === 0) {
      list.appendChild(h("li", { class: "search-fields-empty" }, "No field name contains \u201c" + filterText + "\u201d."));
      return;
    }
    for (const field of visible) list.appendChild(fieldRow(field));
    if (visible.length < matching.length) {
      foot.appendChild(h("button", { type: "button", class: "search-link", onClick: () => { showAll = true; draw(); } }, "Show all " + formatNumber(matching.length) + " fields"));
    }
  }

  el.update = (next) => {
    fields = (next && next.fields) || [];
    total = (next && next.total) || 0;
    draw();
  };
  el.refresh = draw;
  draw();
  return el;
}
