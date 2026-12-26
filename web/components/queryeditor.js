// Query editor: a textarea with a highlighted layer under it, autocomplete, an error
// underline, history, and Cmd/Ctrl+Enter to run.
//
// Typing is never blocked: highlighting is a synchronous pass over the text, and
// suggestions arrive later and are dropped if the text moved on.
//
// Keys: Cmd/Ctrl+Enter run · Enter new line · Ctrl+Space suggest · Up/Down choose ·
// Enter or Tab accept · Escape close · Alt+Up / Alt+Down history.

import { h, clear, uid, debounce } from "../lib/dom.js";
import { highlight } from "../lib/query/tokenize.js";
import { suggestContext, localSuggestions, applySuggestion, mergeServerSuggestions } from "../lib/query/suggest.js";
import { icon } from "./icons.js";

// queryEditor({value, label, placeholder, rows: 1, onChange(text), onRun(text),
//              suggest: async (text, cursor) => ({items, replace}) | null,
//              known: () => ({fields, columns}), history: () => [text, ...]})
// Methods: getValue(), setValue(text), setError({message, position} | null), focus(),
//          control (the textarea)
export function queryEditor(opts) {
  const o = opts || {};
  const id = uid("qe");
  const listId = id + "-list";
  const errorId = id + "-error";
  let error = null;
  let items = [];
  let ctx = null;
  let active = 0;
  let open = false;
  let seq = 0;
  let historyIndex = -1;
  let draft = "";

  const layer = h("pre", { class: "qe-layer", "aria-hidden": "true" });
  const input = h("textarea", {
    class: "qe-input",
    id,
    rows: o.rows || 1,
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
    placeholder: o.placeholder || "Search events. Try  eventName:ConsoleLogin  or  errorCode:* | top 10 eventName",
    "aria-label": o.label || "Query",
    "aria-autocomplete": "list",
    "aria-controls": listId,
    "aria-describedby": errorId,
  });
  input.value = o.value || "";
  const list = h("ul", { class: "suggest-list qe-suggest", id: listId, role: "listbox", "aria-label": "Suggestions", hidden: true });
  const errorLine = h("div", { class: "qe-error", id: errorId, role: "alert", hidden: true });
  const status = h("div", { class: "sr-only", "aria-live": "polite" });
  const el = h("div", { class: "qe" }, h("div", { class: "qe-scroll" }, layer, input), list, errorLine, status);

  // Draw the highlighted layer. A marker at the cursor lets us place the suggestion
  // list under the word being typed.
  function paint() {
    const text = input.value;
    const cursor = input.selectionStart === undefined || input.selectionStart === null ? text.length : input.selectionStart;
    clear(layer);
    let offset = 0;
    let marked = false;
    const mark = () => {
      marked = true;
      layer.appendChild(h("span", { class: "qe-caret-mark" }));
    };
    for (const span of highlight(text, error ? error.position : undefined)) {
      const end = offset + span.text.length;
      if (!marked && cursor >= offset && cursor <= end && (ctx ? ctx.start >= offset && ctx.start <= end : true)) {
        const at = (ctx ? ctx.start : cursor) - offset;
        if (at > 0) layer.appendChild(h("span", { class: span.cls || null }, span.text.slice(0, at)));
        mark();
        if (at < span.text.length) layer.appendChild(h("span", { class: span.cls || null }, span.text.slice(at)));
      } else {
        layer.appendChild(h("span", { class: span.cls || null }, span.text));
      }
      offset = end;
    }
    if (!marked) mark();
    // A trailing newline has no height in a <pre>; a space gives the last line a box.
    layer.appendChild(globalThis.document.createTextNode(text.endsWith("\n") || text === "" ? " " : ""));
  }

  function close() {
    open = false;
    list.hidden = true;
    input.removeAttribute("aria-activedescendant");
    seq += 1;
  }

  function drawList() {
    clear(list);
    if (items.length === 0) {
      close();
      return;
    }
    if (active >= items.length) active = 0;
    items.forEach((item, i) => {
      const row = h(
        "li",
        { class: "suggest-item", id: listId + "-" + i, role: "option", "aria-selected": String(i === active) },
        h("span", { class: "truncate" }, item.text),
        item.detail ? h("span", { class: "suggest-detail" }, item.detail) : null,
        h("span", { class: "suggest-kind" }, item.kind),
      );
      row.addEventListener("pointerdown", (event) => {
        event.preventDefault();
        accept(i);
      });
      list.appendChild(row);
    });
    const markEl = layer.querySelector(".qe-caret-mark");
    if (markEl) {
      const scroller = input.parentNode;
      list.style.setProperty("left", Math.max(0, Math.min(markEl.offsetLeft, Math.max(0, el.clientWidth - 280))) + "px");
      list.style.setProperty("top", markEl.offsetTop - scroller.scrollTop + markEl.offsetHeight + 6 + "px");
    }
    list.hidden = false;
    open = true;
    input.setAttribute("aria-activedescendant", listId + "-" + active);
    const row = list.children[active];
    if (row && row.scrollIntoView) row.scrollIntoView({ block: "nearest" });
  }

  function accept(i) {
    const item = items[i];
    if (!item || !ctx) return;
    const next = applySuggestion(input.value, ctx, item);
    input.value = next.text;
    input.setSelectionRange(next.cursor, next.cursor);
    close();
    changed();
    // Choosing a field or a stage leads straight into the next choice.
    if (/[:=( ]$/.test(item.insert || "")) requestSuggestions(true);
  }

  async function requestSuggestions(force) {
    const text = input.value;
    const cursor = input.selectionStart;
    const mine = (seq += 1);
    ctx = suggestContext(text, cursor);
    if (ctx.kind === "none" || (!force && ctx.prefix === "" && ctx.kind === "field")) {
      items = [];
      drawList();
      return;
    }
    // Local answer first, at once; the server's replaces it when it arrives.
    items = localSuggestions(ctx, o.known ? o.known() : null);
    active = 0;
    paint();
    drawList();
    if (!o.suggest) return;
    try {
      const response = await o.suggest(text, cursor);
      if (mine !== seq || input.value !== text) return;
      const merged = mergeServerSuggestions(ctx, response);
      if (!merged || merged.items.length === 0) return;
      ctx = merged.ctx;
      items = merged.items;
      active = 0;
      paint();
      drawList();
      status.textContent = items.length + (items.length === 1 ? " suggestion" : " suggestions");
    } catch (err) {
      // The local list stays; autocomplete must never interrupt typing.
    }
  }
  const suggestSoon = debounce(() => requestSuggestions(false), 120);

  function changed() {
    if (error) setError(null);
    paint();
    if (o.onChange) o.onChange(input.value);
  }

  function setError(next) {
    error = next && next.message ? { message: next.message, position: typeof next.position === "number" ? next.position : null } : null;
    clear(errorLine);
    errorLine.hidden = !error;
    if (error) {
      // The server's message for a query error already ends with where it is.
      const located = /\(at character \d+\)\s*$/.test(error.message);
      errorLine.append(icon("warning"), h("span", null, error.message + (error.position !== null && !located ? " (at character " + (error.position + 1) + ")" : "")));
      input.setAttribute("aria-invalid", "true");
    } else {
      input.removeAttribute("aria-invalid");
    }
    paint();
  }

  function recall(step) {
    const past = o.history ? o.history() : [];
    if (past.length === 0) return;
    if (historyIndex === -1) draft = input.value;
    historyIndex = Math.max(-1, Math.min(past.length - 1, historyIndex + step));
    input.value = historyIndex === -1 ? draft : past[historyIndex];
    input.setSelectionRange(input.value.length, input.value.length);
    close();
    changed();
    status.textContent = historyIndex === -1 ? "Back to your draft" : "History " + (historyIndex + 1) + " of " + past.length;
  }

  input.addEventListener("input", () => {
    historyIndex = -1;
    changed();
    suggestSoon();
  });
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
      event.preventDefault();
      close();
      suggestSoon.cancel();
      if (o.onRun) o.onRun(input.value);
      return;
    }
    if (event.key === " " && event.ctrlKey) {
      event.preventDefault();
      requestSuggestions(true);
      return;
    }
    if (event.altKey && (event.key === "ArrowUp" || event.key === "ArrowDown")) {
      event.preventDefault();
      recall(event.key === "ArrowUp" ? 1 : -1);
      return;
    }
    if (!open) return;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      active = (active + 1) % items.length;
      drawList();
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      active = (active - 1 + items.length) % items.length;
      drawList();
    } else if (event.key === "Enter" || event.key === "Tab") {
      event.preventDefault();
      accept(active);
    } else if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      close();
    }
  });
  input.addEventListener("blur", close);
  input.addEventListener("click", () => {
    if (open) close();
  });
  // Keep the layer scrolled with the textarea's container.
  input.addEventListener("scroll", () => {
    layer.scrollTop = input.scrollTop;
  });

  paint();

  el.control = input;
  el.getValue = () => input.value;
  el.setValue = (text) => {
    input.value = text === null || text === undefined ? "" : String(text);
    historyIndex = -1;
    close();
    if (error) setError(null);
    else paint();
  };
  el.setError = setError;
  el.focus = () => {
    input.focus();
    input.setSelectionRange(input.value.length, input.value.length);
  };
  el.closeSuggestions = close;
  return el;
}
