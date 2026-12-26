// Combobox: a text field with a filtered list of options (ARIA 1.2 combobox pattern).
// Options are given up front or loaded as the user types.

import { h, clear, uid, debounce } from "../lib/dom.js";

// Options that match the typed text, best first: prefix matches before substring
// matches. Pure, so it is tested without a DOM.
export function filterOptions(options, text, limit) {
  const needle = String(text || "").trim().toLowerCase();
  const max = limit || 50;
  if (needle === "") return options.slice(0, max);
  const starts = [];
  const contains = [];
  for (const option of options) {
    const label = String(option.label === undefined ? option.value : option.label).toLowerCase();
    const value = String(option.value).toLowerCase();
    if (label.startsWith(needle) || value.startsWith(needle)) starts.push(option);
    else if (label.includes(needle) || value.includes(needle)) contains.push(option);
  }
  return starts.concat(contains).slice(0, max);
}

// combobox({label, value, placeholder, hint, options: [{value, label, hint}],
//           load: async (text) => options, onSelect(option), allowCustom, name})
// Methods: getValue(), setValue(value), setOptions(options), control
export function combobox(opts) {
  const o = opts || {};
  const id = uid("combo");
  const listId = id + "-list";
  let options = (o.options || []).map((x) => (typeof x === "string" ? { value: x, label: x } : x));
  let shown = [];
  let active = -1;
  let value = o.value === undefined || o.value === null ? "" : String(o.value);
  let loadSeq = 0;

  const control = h("input", {
    id,
    type: "text",
    class: o.mono ? "is-mono" : null,
    role: "combobox",
    "aria-expanded": "false",
    "aria-controls": listId,
    "aria-autocomplete": "list",
    autocomplete: "off",
    spellcheck: "false",
    placeholder: o.placeholder,
  });
  const selected = options.find((x) => String(x.value) === value);
  control.value = selected ? String(selected.label === undefined ? selected.value : selected.label) : value;
  const list = h("ul", { class: "suggest-list", id: listId, role: "listbox", "aria-label": o.label || o.ariaLabel || "Options", hidden: true });
  const el = h(
    "div",
    { class: "field" },
    o.label ? h("label", { class: "field-label", for: id }, o.label) : null,
    h("div", { class: "combo" }, control, list),
    o.hint ? h("p", { class: "field-hint" }, o.hint) : null,
  );
  if (!o.label && o.ariaLabel) control.setAttribute("aria-label", o.ariaLabel);

  function close() {
    list.hidden = true;
    control.setAttribute("aria-expanded", "false");
    control.removeAttribute("aria-activedescendant");
    active = -1;
  }

  function draw(message) {
    clear(list);
    if (shown.length === 0) {
      list.appendChild(h("li", { class: "suggest-empty", role: "presentation" }, message || (o.allowCustom ? "Press Enter to use what you typed." : "No match.")));
    }
    shown.forEach((option, i) => {
      const row = h(
        "li",
        { class: "suggest-item", id: listId + "-" + i, role: "option", "aria-selected": String(i === active) },
        h("span", { class: "truncate" }, option.label === undefined ? String(option.value) : option.label),
        option.hint ? h("span", { class: "suggest-kind" }, option.hint) : null,
      );
      row.addEventListener("pointerdown", (event) => {
        event.preventDefault();
        choose(option);
      });
      list.appendChild(row);
    });
    list.hidden = false;
    control.setAttribute("aria-expanded", "true");
    if (active >= 0) control.setAttribute("aria-activedescendant", listId + "-" + active);
    else control.removeAttribute("aria-activedescendant");
  }

  function choose(option) {
    value = String(option.value);
    control.value = option.label === undefined ? String(option.value) : String(option.label);
    close();
    if (o.onSelect) o.onSelect(option);
  }

  const loadRemote = debounce(async (text) => {
    const seq = (loadSeq += 1);
    try {
      const result = await o.load(text);
      if (seq !== loadSeq) return;
      shown = (result || []).map((x) => (typeof x === "string" ? { value: x, label: x } : x));
      active = shown.length ? 0 : -1;
      draw();
    } catch (err) {
      if (seq !== loadSeq) return;
      shown = [];
      draw("Could not load options: " + err.message);
    }
  }, 150);

  function refresh() {
    if (o.load) {
      loadRemote(control.value);
      return;
    }
    shown = filterOptions(options, control.value);
    active = shown.length ? 0 : -1;
    draw();
  }

  control.addEventListener("input", refresh);
  control.addEventListener("focus", refresh);
  control.addEventListener("blur", () => {
    close();
    if (o.allowCustom) value = control.value;
  });
  control.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (list.hidden) refresh();
      else if (shown.length) {
        active = (active + 1) % shown.length;
        draw();
      }
    } else if (event.key === "ArrowUp" && !list.hidden && shown.length) {
      event.preventDefault();
      active = (active - 1 + shown.length) % shown.length;
      draw();
    } else if (event.key === "Enter") {
      if (!list.hidden && active >= 0 && shown[active]) {
        event.preventDefault();
        choose(shown[active]);
      } else if (o.allowCustom && control.value.trim() !== "") {
        event.preventDefault();
        choose({ value: control.value.trim(), label: control.value.trim(), custom: true });
      }
    } else if (event.key === "Escape" && !list.hidden) {
      event.stopPropagation();
      close();
    }
  });

  el.control = control;
  el.name = o.name;
  el.getValue = () => value;
  el.setValue = (next) => {
    value = next === null || next === undefined ? "" : String(next);
    const match = options.find((x) => String(x.value) === value);
    control.value = match && match.label !== undefined ? String(match.label) : value;
  };
  el.setOptions = (next) => {
    options = (next || []).map((x) => (typeof x === "string" ? { value: x, label: x } : x));
  };
  el.setError = () => {};
  return el;
}
