// Date-time range picker: preset rows first (nobody fights a calendar for "last 7
// days"), then a custom absolute range. Emits {start, end} in the same form the API
// takes: relative ("-24h", "now") or RFC 3339.

import { h, uid } from "../lib/dom.js";
import { PRESETS, rangeLabel, validateRange, resolveTime, toLocalInputValue, fromLocalInputValue } from "../lib/time.js";
import { icon } from "./icons.js";
import { button } from "./button.js";
import { popover } from "./popover.js";

// timeRangePicker({value: {start: "-24h", end: "now"}, onChange(range), presets?})
// Returns the trigger button with .setValue(range) and .getValue().
export function timeRangePicker(opts) {
  const o = opts || {};
  const presets = o.presets || PRESETS;
  let value = { start: o.value ? o.value.start : "-24h", end: o.value ? o.value.end : "now" };
  let panel = null;

  const labelEl = h("span", { class: "btn-label" }, rangeLabel(value));
  const trigger = h(
    "button",
    { type: "button", class: "btn btn-secondary timepicker-trigger", "aria-haspopup": "dialog", "aria-expanded": "false", title: "Time range" },
    icon("clock"),
    h("span", { class: "sr-only" }, "Time range: "),
    labelEl,
    icon("chevron-down"),
  );

  function commit(next) {
    value = { start: next.start, end: next.end };
    labelEl.textContent = rangeLabel(value);
    if (panel) panel.close();
    if (o.onChange) o.onChange({ start: value.start, end: value.end });
  }

  function open() {
    const now = Date.now();
    const fromId = uid("from");
    const toId = uid("to");
    const errorId = uid("err");
    const startMs = resolveTime(value.start, now);
    const endMs = resolveTime(value.end, now);
    const from = h("input", { type: "datetime-local", id: fromId, class: "input", "aria-describedby": errorId });
    const to = h("input", { type: "datetime-local", id: toId, class: "input", "aria-describedby": errorId });
    // "All time" has no start to show: the field is left empty, not set to 1970.
    from.value = Number.isNaN(startMs) || String(value.start) === "all" ? "" : toLocalInputValue(startMs);
    to.value = Number.isNaN(endMs) ? "" : toLocalInputValue(endMs);
    const error = h("p", { class: "field-error", id: errorId, role: "alert", hidden: true });

    const rows = presets.map((preset) => {
      const selected = preset.start === value.start && preset.end === value.end;
      return h(
        "button",
        { type: "button", class: "timepicker-preset", role: "option", "aria-selected": String(selected), onClick: () => commit(preset) },
        h("span", { class: "timepicker-check" }, selected ? icon("check") : null),
        preset.label,
      );
    });

    const apply = () => {
      const start = fromLocalInputValue(from.value);
      const end = fromLocalInputValue(to.value);
      const range = { start: start || "", end: end || "" };
      const problem = !start || !end ? "Enter both a start and an end." : validateRange(range, Date.now());
      if (problem) {
        error.textContent = problem;
        error.hidden = false;
        (start ? to : from).focus();
        return;
      }
      commit(range);
    };

    const custom = h(
      "form",
      {
        class: "timepicker-custom",
        onSubmit: (event) => {
          event.preventDefault();
          apply();
        },
      },
      h("p", { class: "timepicker-heading" }, "Custom range (your local time)"),
      h("div", { class: "timepicker-fields" }, h("label", { for: fromId }, "From"), from, h("label", { for: toId }, "To"), to),
      error,
      button({ label: "Apply", variant: "primary", size: "sm", type: "submit" }),
    );

    trigger.setAttribute("aria-expanded", "true");
    panel = popover({
      anchor: trigger,
      align: o.align || "end",
      label: "Time range",
      class: "timepicker",
      content: [h("div", { class: "timepicker-presets", role: "listbox", "aria-label": "Presets" }, rows), custom],
      onClose: () => {
        panel = null;
        trigger.setAttribute("aria-expanded", "false");
      },
    });
    // Arrow keys move through the presets.
    panel.addEventListener("keydown", (event) => {
      const i = rows.indexOf(globalThis.document.activeElement);
      if (i === -1) return;
      if (event.key === "ArrowDown" && rows[i + 1]) {
        event.preventDefault();
        rows[i + 1].focus();
      } else if (event.key === "ArrowUp" && rows[i - 1]) {
        event.preventDefault();
        rows[i - 1].focus();
      }
    });
    const current = rows.find((row) => row.getAttribute("aria-selected") === "true");
    (current || rows[0]).focus();
  }

  trigger.addEventListener("click", () => {
    if (panel) panel.close();
    else open();
  });

  trigger.setValue = (next) => {
    value = { start: next.start, end: next.end };
    labelEl.textContent = rangeLabel(value);
  };
  trigger.getValue = () => ({ start: value.start, end: value.end });
  return trigger;
}
