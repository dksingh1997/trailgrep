// Data table: sticky header, sortable columns, hidden columns, and virtualised rows so
// 10,000 rows scroll like 40. Rows are a fixed height; cell text that does not fit is
// cut with an ellipsis and shown in full in the title.

import { h, clear, rafThrottle } from "../lib/dom.js";
import { sortRows, nextSort, visibleWindow } from "../lib/sort.js";
import { printable } from "../lib/safe.js";
import { icon } from "./icons.js";

const VIRTUAL_ABOVE = 80;
const DEFAULT_ROW_HEIGHT = 48;

// A column shared with other flexible columns still needs room for its heading.
// Cap the allowance so a long field path cannot create a huge horizontal canvas.
function readingWidth(column) {
  return column.minWidth || Math.max(column.align === "right" ? 104 : 148, Math.min(240, String(column.label || "").length * 8 + 48));
}

function narrow(column) {
  return column.width && column.width <= 132 && !column.primary;
}

function cellValue(column, row) {
  if (column.value) return column.value(row);
  return row === null || row === undefined ? undefined : row[column.key];
}

// table({columns, rows, rowKey, sort, onSort, onRowClick, height, rowHeight, visible,
//        label, empty, virtual})
//   columns  [{key, label, sortable, align: "right", width: 120, mono, render(row), value(row),
//              primary, minWidth, labelHidden, optional}]
//            One column may be `primary`: the one people read (a title, a name). It takes
//            every spare pixel and never less than `minWidth` (default 220); the others
//            keep their `width` (default 130). The table's least width is then known
//            (data-min-width), so a list can be checked not to overflow its page.
//            `labelHidden` keeps a header for screen readers only (a checkbox column).
//            `optional` columns leave when the table's box is narrower than that least
//            width: the lowest number first, the right-most first among equals.
//   sort     {key, dir}; sorted here unless onSort is given (then the caller sorts)
//   visible  keys of the columns to show (default: all)
//   height   px height of the scroll area; without it the table grows to 70vh
// Methods: setRows(rows), setColumns(columns), setVisible(keys), setSort(sort),
//          setActive(index), scrollToTop()
const DEFAULT_COLUMN_WIDTH = 130;
const PRIMARY_MIN_WIDTH = 220;

// The least width a list needs: its fixed columns plus the least its primary column
// may be. 0 when no column is primary (the columns then share the room equally).
export function tableWidth(columns) {
  const primary = (columns || []).find((column) => column.primary) || null;
  if (!primary) return 0;
  let total = primary.minWidth || PRIMARY_MIN_WIDTH;
  for (const column of columns) if (column !== primary) total += column.width || DEFAULT_COLUMN_WIDTH;
  return total;
}

// The columns that fit in `room` pixels. Optional columns leave one at a time until the
// rest fits; with no room known (the table is not in the page yet) every column stays.
export function fitColumns(columns, room) {
  let shown = (columns || []).slice();
  if (!room || !shown.some((column) => column.primary)) return shown;
  const order = shown
    .filter((column) => column.optional)
    .reverse()
    .sort((a, b) => Number(a.optional) - Number(b.optional));
  for (const column of order) {
    if (tableWidth(shown) <= room) break;
    shown = shown.filter((other) => other !== column);
  }
  return shown;
}

export function table(opts) {
  const o = Object.assign({}, opts);
  const rowHeight = o.rowHeight || DEFAULT_ROW_HEIGHT;
  let columns = o.columns || [];
  let visible = o.visible ? o.visible.slice() : null;
  let sort = o.sort || null;
  let source = o.rows || [];
  let rows = [];
  let active = 0;
  let drawn = { start: -1, end: -1 };
  let room = 0;

  const colgroup = h("colgroup");
  const headRow = h("tr");
  const thead = h("thead", { class: "table-head" }, headRow);
  const tbody = h("tbody");
  const tableEl = h("table", { class: "table", "aria-label": o.label }, colgroup, thead, tbody);
  const emptySlot = h("div", { class: "table-empty", hidden: true });
  const wrap = h("div", { class: "table-wrap" + (o.onRowClick ? " is-clickable" : ""), tabindex: o.onRowClick ? null : "0", role: o.onRowClick ? null : "region", "aria-label": o.onRowClick ? null : o.label || "Table" }, tableEl, emptySlot);
  if (o.height) wrap.style.setProperty("height", o.height + "px");
  wrap.style.setProperty("--table-row-h", rowHeight + "px");

  function chosenColumns() {
    if (!visible) return columns;
    const byKey = new Map(columns.map((c) => [c.key, c]));
    return visible.map((key) => byKey.get(key)).filter(Boolean);
  }

  function shownColumns() {
    return fitColumns(chosenColumns(), room);
  }

  // The box changed size: columns that no longer fit leave, and come back when they do.
  function measure() {
    const next = wrap.clientWidth || 0;
    if (next === room) return;
    const before = shownColumns().length;
    room = next;
    if (shownColumns().length === before) return;
    drawHead();
    redraw(true);
  }

  function applySort() {
    if (sort && sort.key && !o.onSort) {
      const column = columns.find((c) => c.key === sort.key);
      rows = sortRows(source, sort, (row) => (column ? cellValue(column, row) : row[sort.key]));
    } else {
      rows = source;
    }
  }

  function drawHead() {
    clear(colgroup);
    clear(headRow);
    const shown = shownColumns();
    const primary = shown.find((column) => column.primary) || null;
    let fixed = 0;
    let flexible = 0;
    let widest = 0;
    for (const column of shown) {
      const col = h("col");
      const width = column === primary ? null : column.width || (primary ? DEFAULT_COLUMN_WIDTH : null);
      if (width) {
        col.style.setProperty("width", width + "px");
        fixed += width;
      } else if (!primary) {
        flexible += 1;
        widest = Math.max(widest, readingWidth(column));
      }
      colgroup.appendChild(col);
      const sorted = sort && sort.key === column.key ? sort.dir : null;
      const th = h("th", { scope: "col", class: column.align === "right" ? "num" : null, "aria-sort": sorted ? (sorted === "asc" ? "ascending" : "descending") : column.sortable ? "none" : null });
      if (narrow(column)) th.classList.add("table-narrow");
      if (column.sortable) {
        th.appendChild(
          h(
            "button",
            {
              type: "button",
              class: "table-sort",
              title: "Sort by " + column.label,
              onClick: () => {
                sort = nextSort(sort, column.key);
                if (o.onSort) o.onSort(sort);
                applySort();
                drawHead();
                redraw(true);
              },
            },
            h("span", { class: "truncate" }, column.label),
            sorted ? icon(sorted === "asc" ? "arrow-up" : "arrow-down", { size: 12 }) : null,
          ),
        );
      } else {
        th.appendChild(column.labelHidden ? h("span", { class: "sr-only" }, column.label) : h("span", { class: "truncate", title: column.label }, column.label));
      }
      headRow.appendChild(th);
    }
    // With fixed table layout the browser divides spare room equally. Ensure
    // horizontal scrolling stays in the table before any free column collapses.
    const least = fixed + (primary ? primary.minWidth || PRIMARY_MIN_WIDTH : flexible * widest);
    tableEl.style.setProperty("min-width", least ? least + "px" : "0");
    // For checks: what the table needs with every column, and with the optional ones gone.
    const chosen = chosenColumns();
    tableEl.dataset.minWidth = least ? String(tableWidth(chosen)) : "";
    tableEl.dataset.leastWidth = least ? String(tableWidth(chosen.filter((column) => !column.optional))) : "";
  }

  function drawRow(row, index) {
    const tr = h("tr", { "aria-rowindex": index + 2, dataset: { index } });
    if (o.onRowClick) {
      tr.tabIndex = index === active ? 0 : -1;
      tr.classList.add("table-row-link");
    }
    if (o.rowClass) {
      const extra = o.rowClass(row);
      if (extra) tr.classList.add(extra);
    }
    for (const column of shownColumns()) {
      const td = h("td", { class: [column.align === "right" ? "num" : null, column.mono ? "mono" : null].filter(Boolean).join(" ") || null });
      if (narrow(column)) td.classList.add("table-narrow");
      const out = column.render ? column.render(row, index) : undefined;
      if (out !== undefined && out !== null && typeof out === "object" && typeof out.nodeType === "number") {
        td.appendChild(out);
        // A rendered pill, time or link may still be wider than the cell. Keep
        // any more specific tooltip on the child (for example the exact time).
        const label = out.textContent;
        if (label && !out.title && !out.childElementCount) td.title = label.length > 600 ? label.slice(0, 600) + "\u2026" : label;
      } else {
        const text = printable(out === undefined ? cellValue(column, row) : out);
        td.textContent = text;
        if (text.length > 0) td.title = text.length > 600 ? text.slice(0, 600) + "\u2026" : text;
      }
      tr.appendChild(td);
    }
    return tr;
  }

  function spacer(height) {
    const td = h("td", { colspan: Math.max(1, shownColumns().length) });
    const tr = h("tr", { class: "table-spacer", "aria-hidden": "true" }, td);
    td.style.setProperty("height", height + "px");
    return tr;
  }

  function redraw(force) {
    const total = rows.length;
    emptySlot.hidden = total !== 0;
    tableEl.setAttribute("aria-rowcount", String(total + 1));
    const virtual = o.virtual === undefined ? total > VIRTUAL_ABOVE : o.virtual;
    let win;
    if (virtual) {
      const headH = thead.offsetHeight || rowHeight;
      win = visibleWindow({ scrollTop: wrap.scrollTop - headH, viewportHeight: wrap.clientHeight || 600, rowHeight, total });
    } else {
      win = { start: 0, end: total, padTop: 0, padBottom: 0 };
    }
    if (!force && win.start === drawn.start && win.end === drawn.end) return;
    drawn = { start: win.start, end: win.end };
    const hadFocus = tbody.contains(globalThis.document.activeElement);
    clear(tbody);
    if (win.padTop > 0) tbody.appendChild(spacer(win.padTop));
    for (let i = win.start; i < win.end; i += 1) tbody.appendChild(drawRow(rows[i], i));
    if (win.padBottom > 0) tbody.appendChild(spacer(win.padBottom));
    if (hadFocus) focusActive();
  }

  function focusActive() {
    const tr = tbody.querySelector('tr[data-index="' + active + '"]');
    if (tr) tr.focus({ preventScroll: true });
  }

  function setActive(index, focus) {
    if (rows.length === 0) return;
    active = Math.max(0, Math.min(rows.length - 1, index));
    // Bring the row into view before drawing so it exists to take focus.
    const headH = thead.offsetHeight || rowHeight;
    const top = active * rowHeight;
    const viewTop = wrap.scrollTop;
    const viewH = (wrap.clientHeight || 600) - headH;
    if (top < viewTop) wrap.scrollTop = top;
    else if (top + rowHeight > viewTop + viewH) wrap.scrollTop = top + rowHeight - viewH;
    redraw(true);
    if (focus) focusActive();
  }

  wrap.addEventListener("scroll", rafThrottle(() => redraw(false)), { passive: true });

  if (o.onRowClick) {
    tbody.addEventListener("click", (event) => {
      const tr = event.target.closest ? event.target.closest("tr[data-index]") : null;
      if (!tr) return;
      // A click on a link or button inside a cell is that control's own action.
      if (event.target.closest("a, button, input, select") && event.target.closest("a, button, input, select") !== tr) return;
      const index = Number(tr.dataset.index);
      active = index;
      o.onRowClick(rows[index], index);
    });
    tbody.addEventListener("keydown", (event) => {
      const tr = event.target.closest ? event.target.closest("tr[data-index]") : null;
      if (!tr || event.target !== tr) return;
      const index = Number(tr.dataset.index);
      const page = Math.max(1, Math.floor((wrap.clientHeight || 600) / rowHeight) - 1);
      const moves = { ArrowDown: index + 1, ArrowUp: index - 1, PageDown: index + page, PageUp: index - page, Home: 0, End: rows.length - 1 };
      if (event.key in moves) {
        event.preventDefault();
        setActive(moves[event.key], true);
      } else if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        o.onRowClick(rows[index], index);
      }
    });
  }

  if (o.empty) emptySlot.appendChild(o.empty);
  else emptySlot.appendChild(h("p", { class: "muted" }, "No rows."));

  applySort();
  drawHead();
  redraw(true);
  // The first draw happens before the table is in the page, when it has no height;
  // draw again once it has one.
  if (typeof globalThis.requestAnimationFrame === "function") {
    globalThis.requestAnimationFrame(() => {
      measure();
      redraw(true);
    });
  }
  if (typeof globalThis.ResizeObserver === "function") new globalThis.ResizeObserver(rafThrottle(measure)).observe(wrap);

  wrap.setRows = (next) => {
    source = next || [];
    active = 0;
    applySort();
    wrap.scrollTop = 0;
    redraw(true);
  };
  // For checks without a layout engine: lay the table out for a box `width` pixels wide
  // and answer what it then needs.
  wrap.fit = (width) => {
    room = width || 0;
    drawHead();
    redraw(true);
    return tableWidth(shownColumns());
  };
  wrap.setColumns = (next) => {
    columns = next || [];
    applySort();
    drawHead();
    redraw(true);
  };
  wrap.setVisible = (keys) => {
    visible = keys ? keys.slice() : null;
    drawHead();
    redraw(true);
  };
  wrap.setSort = (next) => {
    sort = next;
    applySort();
    drawHead();
    redraw(true);
  };
  wrap.setActive = (index) => setActive(index, false);
  wrap.scrollToTop = () => {
    wrap.scrollTop = 0;
    redraw(true);
  };
  wrap.getRows = () => rows;
  wrap.refresh = () => redraw(true);
  return wrap;
}
