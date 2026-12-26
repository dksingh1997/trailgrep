// JSON tree viewer: collapsible, keyboard-reachable, and every leaf value is a button
// that reports its field path so a page can turn a click into a filter.
//
// Everything is put in the page as text nodes. An event containing "<script>" shows
// those eight characters; it never becomes an element.

import { h } from "../lib/dom.js";
import { valueType, valueText, preview, childPath, entries } from "../lib/jsonview.js";
import { isWebLink } from "../lib/safe.js";

const MAX_CHILDREN = 200;
const MAX_STRING = 2000;

// jsonTree(value, {expandDepth: 1, onValueClick({path, value, event}), actions(path, value) -> node})
//   expandDepth   how many levels start open (0 = collapsed root)
//   onValueClick  called when a leaf value is activated (click, Enter or Space)
//   actions       optional extra controls shown after a leaf (include / exclude buttons)
// Methods: expandAll(), collapseAll()
export function jsonTree(value, opts) {
  const o = opts || {};
  const expandDepth = o.expandDepth === undefined ? 1 : o.expandDepth;
  const toggles = [];

  function leaf(v, path) {
    const type = valueType(v);
    let textValue = valueText(v);
    let cut = false;
    if (textValue.length > MAX_STRING) {
      textValue = textValue.slice(0, MAX_STRING) + "\u2026";
      cut = true;
    }
    const cls = "json-value json-" + type;
    let node;
    if (o.onValueClick && path) {
      node = h(
        "button",
        {
          type: "button",
          class: cls,
          title: "Filter on " + path,
          onClick: (event) => o.onValueClick({ path, value: v, event }),
        },
        textValue,
      );
    } else {
      node = h("span", { class: cls }, textValue);
    }
    const extras = [];
    if (cut) extras.push(h("span", { class: "json-note" }, " (" + String(v).length + " characters, shortened)"));
    // A web link is offered as a link, opened in a new tab with no opener and no
    // referrer. Anything that is not plain http(s) stays text.
    if (type === "string" && isWebLink(v)) {
      extras.push(h("a", { class: "json-link", href: v, target: "_blank", rel: "noopener noreferrer nofollow" }, "open"));
    }
    if (o.actions && path) {
      const more = o.actions(path, v);
      if (more) extras.push(more);
    }
    return extras.length ? [node, extras] : node;
  }

  function branch(v, path, depth, keyNode) {
    const type = valueType(v);
    const kids = entries(v);
    const open = depth < expandDepth;
    const children = h("div", { class: "json-children", role: "group", hidden: !open });
    let built = false;

    function build() {
      if (built) return;
      built = true;
      const shown = kids.slice(0, MAX_CHILDREN);
      for (const [key, child] of shown) {
        children.appendChild(row(key, child, childPath(path, key, type === "array"), depth + 1, type === "array"));
      }
      if (kids.length > shown.length) {
        children.appendChild(h("div", { class: "json-row json-note" }, kids.length - shown.length + " more not shown. Use the raw JSON to see all."));
      }
    }

    const summary = h("span", { class: "json-preview" }, preview(v));
    const toggle = h(
      "button",
      {
        type: "button",
        class: "json-toggle",
        "aria-expanded": String(open),
        onClick: () => set(toggle.getAttribute("aria-expanded") !== "true"),
      },
      h("span", { class: "json-caret", "aria-hidden": "true" }),
      keyNode,
      summary,
    );

    function set(next) {
      if (next) build();
      toggle.setAttribute("aria-expanded", String(next));
      children.hidden = !next;
    }
    toggles.push(set);
    if (open) build();
    return h("div", { class: "json-node" }, toggle, children);
  }

  function row(key, v, path, depth, inArray) {
    const type = valueType(v);
    const keyNode = key === null ? null : h("span", { class: inArray ? "json-index" : "json-key" }, inArray ? String(key) : String(key), h("span", { class: "json-colon" }, ": "));
    if ((type === "object" || type === "array") && entries(v).length > 0) {
      return branch(v, path, depth, keyNode);
    }
    return h("div", { class: "json-row" }, h("span", { class: "json-caret-space", "aria-hidden": "true" }), keyNode, leaf(v, path));
  }

  const el = h("div", { class: "json-tree", role: "tree", "aria-label": o.label || "Event fields" }, row(null, value, "", 0, false));
  el.expandAll = () => {
    // Opening a node can add new nodes, so walk until none are left.
    for (let i = 0; i < toggles.length; i += 1) toggles[i](true);
  };
  el.collapseAll = () => {
    for (let i = toggles.length - 1; i >= 1; i -= 1) toggles[i](false);
  };
  return el;
}
