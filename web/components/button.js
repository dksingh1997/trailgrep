// Buttons. A button with `href` is a link styled as a button.

import { h } from "../lib/dom.js";
import { icon } from "./icons.js";

// button({label: "Save", variant: "primary", icon: "save", onClick})
//   variant  "primary" | "secondary" (default) | "ghost" | "danger"
//   size     "md" (default) | "sm"
//   href     makes it a link (hash route or http/https URL)
//   busy     shows a spinner and blocks clicks; set later with el.setBusy(true)
export function button(opts) {
  const o = opts || {};
  const classes = ["btn", "btn-" + (o.variant || "secondary")];
  if (o.size === "sm") classes.push("btn-sm");
  if (o.block) classes.push("btn-block");
  const content = [];
  if (o.icon) content.push(icon(o.icon));
  if (o.label !== undefined && o.label !== null) content.push(h("span", { class: "btn-label" }, o.label));
  if (o.kbd) content.push(h("kbd", null, o.kbd));
  if (o.iconAfter) content.push(icon(o.iconAfter));

  let el;
  if (o.href) {
    el = h("a", { class: classes, href: o.href, title: o.title, "aria-label": o.ariaLabel, target: o.external ? "_blank" : null, rel: o.external ? "noopener noreferrer" : null }, content);
    if (o.onClick) el.addEventListener("click", o.onClick);
  } else {
    el = h(
      "button",
      {
        class: classes,
        type: o.type || "button",
        title: o.title,
        "aria-label": o.ariaLabel,
        "aria-pressed": o.pressed === undefined ? null : String(o.pressed),
        disabled: Boolean(o.disabled),
        onClick: o.onClick,
      },
      content,
    );
  }
  el.setBusy = (busy) => {
    el.classList.toggle("is-busy", Boolean(busy));
    if (busy) el.setAttribute("aria-busy", "true");
    else el.removeAttribute("aria-busy");
    if (!o.href) el.disabled = Boolean(busy) || Boolean(o.disabled);
  };
  el.setLabel = (label) => {
    const span = el.querySelector(".btn-label");
    if (span) span.textContent = label;
  };
  if (o.busy) el.setBusy(true);
  return el;
}

// An icon-only button. `label` is required: it is the accessible name and the tooltip.
export function iconButton(opts) {
  const o = opts || {};
  if (!o.label) throw new Error("iconButton needs a label for screen readers");
  const el = button({
    icon: o.icon,
    variant: o.variant || "ghost",
    size: o.size,
    onClick: o.onClick,
    disabled: o.disabled,
    href: o.href,
    ariaLabel: o.label,
    title: o.label,
    pressed: o.pressed,
  });
  el.classList.add("btn-icon");
  return el;
}

// A row of buttons where one is selected (table / JSON view). Arrow keys are not
// needed: each is a normal button with aria-pressed.
export function segmented(opts) {
  const o = opts || {};
  const el = h("div", { class: "segmented", role: "group", "aria-label": o.label });
  let current = o.value;
  const buttons = new Map();
  for (const item of o.options) {
    const b = button({
      label: item.label,
      icon: item.icon,
      size: "sm",
      variant: "ghost",
      pressed: item.value === current,
      onClick: () => {
        if (item.value === current) return;
        el.setValue(item.value);
        if (o.onChange) o.onChange(item.value);
      },
    });
    buttons.set(item.value, b);
    el.appendChild(b);
  }
  el.setValue = (value) => {
    current = value;
    for (const [v, b] of buttons) b.setAttribute("aria-pressed", String(v === value));
  };
  return el;
}
