// Tabs, pagination, the stepper for multi-step flows, and the column picker.

import { h, clear, uid } from "../lib/dom.js";
import { pageInfo } from "../lib/sort.js";
import { formatNumber } from "../lib/format.js";
import { button, iconButton } from "./button.js";
import { icon } from "./icons.js";
import { popover } from "./popover.js";

// tabs({label, active, tabs: [{id, label, count, render: () => node}], onChange(id)})
// Left and Right move between tabs, Home and End jump. A panel is rendered the first
// time its tab is shown and kept. Methods: select(id), setCount(id, n).
export function tabs(opts) {
  const o = opts || {};
  const base = uid("tabs");
  const list = h("div", { class: "tabs-list", role: "tablist", "aria-label": o.label });
  const panels = h("div", { class: "tabs-panels" });
  const el = h("div", { class: "tabs" }, list, panels);
  const items = new Map();
  let current = null;

  for (const tab of o.tabs) {
    const tabId = base + "-tab-" + tab.id;
    const panelId = base + "-panel-" + tab.id;
    const count = h("span", { class: "tabs-count", hidden: tab.count === undefined || tab.count === null }, tab.count === undefined || tab.count === null ? "" : formatNumber(tab.count));
    const btn = h("button", { type: "button", class: "tabs-tab", role: "tab", id: tabId, "aria-controls": panelId, "aria-selected": "false", tabindex: "-1", onClick: () => select(tab.id, true) }, tab.label, count);
    const panel = h("div", { class: "tabs-panel", role: "tabpanel", id: panelId, "aria-labelledby": tabId, tabindex: "0", hidden: true });
    items.set(tab.id, { tab, btn, panel, count, rendered: false });
    list.appendChild(btn);
    panels.appendChild(panel);
  }

  function select(id, notify) {
    if (!items.has(id) || id === current) return;
    current = id;
    for (const [key, item] of items) {
      const on = key === id;
      item.btn.setAttribute("aria-selected", String(on));
      item.btn.tabIndex = on ? 0 : -1;
      item.panel.hidden = !on;
      if (on && !item.rendered && item.tab.render) {
        item.rendered = true;
        const node = item.tab.render();
        if (node) item.panel.appendChild(node);
      }
    }
    if (notify && o.onChange) o.onChange(id);
  }

  list.addEventListener("keydown", (event) => {
    const ids = Array.from(items.keys());
    const i = ids.indexOf(current);
    let next = null;
    if (event.key === "ArrowRight") next = ids[(i + 1) % ids.length];
    else if (event.key === "ArrowLeft") next = ids[(i - 1 + ids.length) % ids.length];
    else if (event.key === "Home") next = ids[0];
    else if (event.key === "End") next = ids[ids.length - 1];
    if (next) {
      event.preventDefault();
      select(next, true);
      items.get(next).btn.focus();
    }
  });

  select(o.active && items.has(o.active) ? o.active : o.tabs[0].id, false);
  el.select = (id) => select(id, false);
  el.setCount = (id, n) => {
    const item = items.get(id);
    if (!item) return;
    item.count.hidden = n === undefined || n === null;
    item.count.textContent = n === undefined || n === null ? "" : formatNumber(n);
  };
  el.panel = (id) => (items.has(id) ? items.get(id).panel : null);
  return el;
}

// pagination({page, pageSize, total, onChange(page)}); update({page, total, pageSize})
export function pagination(opts) {
  const state = { page: opts.page || 1, pageSize: opts.pageSize || 50, total: opts.total || 0 };
  const summary = h("span", { class: "pagination-summary", "aria-live": "polite" });
  const prev = iconButton({ icon: "chevron-left", label: "Previous page", onClick: () => go(state.page - 1) });
  const next = iconButton({ icon: "chevron-right", label: "Next page", onClick: () => go(state.page + 1) });
  const el = h("nav", { class: "pagination", "aria-label": opts.label || "Pages" }, summary, prev, next);

  function draw() {
    const info = pageInfo(state.page, state.pageSize, state.total);
    state.page = info.page;
    summary.textContent = state.total === 0 ? "0 results" : formatNumber(info.from) + "\u2013" + formatNumber(info.to) + " of " + formatNumber(state.total);
    prev.disabled = !info.hasPrev;
    next.disabled = !info.hasNext;
  }

  function go(page) {
    const info = pageInfo(page, state.pageSize, state.total);
    if (info.page === state.page) return;
    state.page = info.page;
    draw();
    if (opts.onChange) opts.onChange(state.page);
  }

  el.update = (patch) => {
    Object.assign(state, patch);
    draw();
  };
  draw();
  return el;
}

// stepper({steps: [{id, label, hint}], current, onSelect(id)}); setCurrent(id)
// Earlier steps are links back; later steps are not reachable until the flow gets there.
export function stepper(opts) {
  const o = opts || {};
  const el = h("ol", { class: "stepper", "aria-label": o.label || "Steps" });
  let current = o.current || o.steps[0].id;

  function draw() {
    clear(el);
    const at = o.steps.findIndex((step) => step.id === current);
    o.steps.forEach((step, i) => {
      const state = i < at ? "done" : i === at ? "current" : "todo";
      const marker = h("span", { class: "stepper-marker", "aria-hidden": "true" }, state === "done" ? icon("check", { size: 12 }) : String(i + 1));
      const text = h("span", { class: "stepper-text" }, h("span", { class: "stepper-label" }, step.label), step.hint ? h("span", { class: "stepper-hint" }, step.hint) : null);
      const status = h("span", { class: "sr-only" }, state === "done" ? " (done)" : state === "current" ? " (current step)" : " (not started)");
      const inner =
        state === "done" && o.onSelect
          ? h("button", { type: "button", class: "stepper-step", onClick: () => o.onSelect(step.id) }, marker, text, status)
          : h("span", { class: "stepper-step" }, marker, text, status);
      el.appendChild(h("li", { class: "stepper-item is-" + state, "aria-current": state === "current" ? "step" : null }, inner));
    });
    const progress = h("div", { class: "stepper-progress", role: "progressbar", "aria-valuemin": "1", "aria-valuemax": String(o.steps.length), "aria-valuenow": String(at + 1), "aria-label": "Step " + (at + 1) + " of " + o.steps.length }, h("div", { class: "stepper-progress-fill" }));
    progress.firstChild.style.setProperty("width", Math.round(((at + 1) / o.steps.length) * 100) + "%");
    el.appendChild(h("li", { class: "stepper-progress-row", "aria-hidden": "false" }, progress));
  }

  draw();
  el.setCurrent = (id) => {
    current = id;
    draw();
  };
  return el;
}

// columnPicker({columns: [{key, label}], visible: [keys], onChange(keys), label})
// A button that opens a checklist with a filter box. Order follows `columns`.
export function columnPicker(opts) {
  const o = opts || {};
  let columns = o.columns || [];
  let visible = new Set(o.visible || columns.map((c) => c.key));
  let panel = null;

  const trigger = button({ icon: "columns", label: o.label || "Columns", size: "sm" });
  trigger.setAttribute("aria-haspopup", "dialog");
  trigger.setAttribute("aria-expanded", "false");

  function emit() {
    if (o.onChange) o.onChange(columns.map((c) => c.key).filter((key) => visible.has(key)));
  }

  function open() {
    const list = h("div", { class: "colpicker-list" });
    const filter = h("input", { class: "input", type: "search", placeholder: "Filter columns", "aria-label": "Filter columns" });
    function draw() {
      clear(list);
      const needle = filter.value.trim().toLowerCase();
      const shown = columns.filter((c) => !needle || String(c.label || c.key).toLowerCase().includes(needle));
      if (shown.length === 0) list.appendChild(h("p", { class: "muted small" }, "No column matches."));
      for (const column of shown) {
        const id = uid("col");
        const box = h("input", { type: "checkbox", id });
        box.checked = visible.has(column.key);
        box.addEventListener("change", () => {
          if (box.checked) visible.add(column.key);
          else visible.delete(column.key);
          emit();
        });
        list.appendChild(h("label", { class: "check", for: id }, box, h("span", null, column.label || column.key)));
      }
    }
    filter.addEventListener("input", draw);
    draw();
    const foot = h(
      "div",
      { class: "colpicker-foot" },
      button({
        label: "Show all",
        size: "sm",
        variant: "ghost",
        onClick: () => {
          visible = new Set(columns.map((c) => c.key));
          emit();
          draw();
        },
      }),
      o.defaults
        ? button({
            label: "Reset",
            size: "sm",
            variant: "ghost",
            onClick: () => {
              visible = new Set(o.defaults());
              emit();
              draw();
            },
          })
        : null,
    );
    trigger.setAttribute("aria-expanded", "true");
    panel = popover({
      anchor: trigger,
      align: "end",
      label: "Choose columns",
      class: "colpicker",
      content: [h("div", { class: "colpicker-search" }, filter), list, foot],
      onClose: () => {
        panel = null;
        trigger.setAttribute("aria-expanded", "false");
      },
    });
  }

  trigger.addEventListener("click", () => {
    if (panel) panel.close();
    else open();
  });
  trigger.setColumns = (nextColumns, nextVisible) => {
    columns = nextColumns || [];
    if (nextVisible) visible = new Set(nextVisible);
  };
  trigger.setVisibleKeys = (keys) => {
    visible = new Set(keys);
  };
  return trigger;
}
