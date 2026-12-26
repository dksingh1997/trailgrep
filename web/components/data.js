// Code block and key-value list.

import { h } from "../lib/dom.js";
import { isSecretMarker, printable, secretLabel } from "../lib/safe.js";
import { copyButton } from "./feedback.js";

// codeBlock(text, {label: "Terraform", copy: true, wrap: false, maxHeight: 320})
// The text is shown exactly as given, in a text node. setText(text) replaces it.
export function codeBlock(text, opts) {
  const o = opts || {};
  let current = String(text === null || text === undefined ? "" : text);
  const code = h("code", null, current);
  const pre = h("pre", { class: "code-pre" + (o.wrap ? " is-wrap" : ""), tabindex: "0", "aria-label": o.label || "Code" }, code);
  if (o.maxHeight) pre.style.setProperty("max-height", o.maxHeight + "px");
  const el = h(
    "div",
    { class: "code" },
    o.label || o.copy !== false
      ? h("div", { class: "code-head" }, h("span", { class: "code-label" }, o.label || ""), o.copy === false ? null : copyButton(() => current, { label: "Copy " + (o.label || "code") }))
      : null,
    pre,
  );
  el.setText = (next) => {
    current = String(next === null || next === undefined ? "" : next);
    code.textContent = current;
  };
  el.getText = () => current;
  return el;
}

// kvList([{key: "Index", value: "main"},
//         {key: "ARN", value: arn, mono: true, copy: true},
//         {key: "Rule", value: "Root login", href: "#/detections/r1"},
//         {key: "Status", value: statusDot("ok")}])        // a node is used as is
// An item with value null or undefined shows a dash, never the word "undefined".
export function kvList(items, opts) {
  const o = opts || {};
  const el = h("dl", { class: "kv" + (o.columns === 2 ? " kv-2" : "") + (o.compact ? " kv-compact" : "") });
  for (const item of items || []) {
    if (!item) continue;
    let valueNode;
    const v = item.value;
    if (v !== null && v !== undefined && typeof v === "object" && typeof v.nodeType === "number") {
      valueNode = v;
    } else if (isSecretMarker(v)) {
      // A stored secret: say that it is saved, never print the marker or copy it.
      valueNode = h("span", { class: "muted" }, secretLabel(v) + " (hidden)");
    } else if (v === null || v === undefined || v === "") {
      valueNode = h("span", { class: "dim" }, "\u2013");
    } else if (item.href) {
      valueNode = h("a", { href: item.href }, printable(v));
    } else {
      valueNode = h("span", { class: item.mono ? "mono" : null }, printable(v, item.maxLength));
    }
    el.appendChild(h("dt", null, item.key));
    el.appendChild(h("dd", null, valueNode, item.copy && v !== null && v !== undefined && !isSecretMarker(v) ? copyButton(String(v), { label: "Copy " + item.key }) : null, item.after || null));
  }
  return el;
}
