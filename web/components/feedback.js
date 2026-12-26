// Toasts, tooltips and the copy button.

import { h, uid } from "../lib/dom.js";
import { icon } from "./icons.js";
import { button } from "./button.js";

function toastRoot() {
  const doc = globalThis.document;
  return doc.getElementById("toasts") || doc.body;
}

// toast("Saved")                                   info, gone after 4 seconds
// toast("Could not save", {kind: "error"})         stays until dismissed
// toast("Rule paused", {action: {label: "Undo", onClick}})
// The container is an aria-live region, so the message is announced.
export function toast(message, opts) {
  const o = opts || {};
  const kind = o.kind || "info";
  const el = h(
    "div",
    { class: "toast toast-" + kind, role: kind === "error" ? "alert" : null },
    icon(kind === "error" ? "error" : kind === "success" ? "ok" : "info"),
    h("span", { class: "grow" }, message),
    o.action
      ? button({
          label: o.action.label,
          size: "sm",
          variant: "ghost",
          onClick: () => {
            el.dismiss();
            o.action.onClick();
          },
        })
      : null,
    h("button", { type: "button", class: "toast-x", "aria-label": "Dismiss", onClick: () => el.dismiss() }, icon("x")),
  );
  let timer = null;
  el.dismiss = () => {
    if (timer) clearTimeout(timer);
    el.remove();
  };
  toastRoot().appendChild(el);
  const timeout = o.timeout !== undefined ? o.timeout : kind === "error" ? 0 : 4000;
  if (timeout > 0) timer = setTimeout(el.dismiss, timeout);
  return el;
}

// tooltip(target, "Text") shows on hover and on keyboard focus, hides on Escape, and is
// wired with aria-describedby. Returns the target so calls can be chained.
export function tooltip(target, content) {
  const doc = globalThis.document;
  const id = uid("tip");
  let tip = null;
  let timer = null;

  function show() {
    if (tip) return;
    tip = h("div", { class: "tooltip", role: "tooltip", id }, typeof content === "function" ? content() : content);
    (doc.getElementById("overlays") || doc.body).appendChild(tip);
    const a = target.getBoundingClientRect();
    const t = tip.getBoundingClientRect();
    const viewW = doc.documentElement.clientWidth;
    let left = a.left + a.width / 2 - t.width / 2;
    left = Math.max(4, Math.min(left, viewW - t.width - 4));
    let top = a.top - t.height - 6;
    if (top < 4) top = a.bottom + 6;
    tip.style.left = Math.round(left) + "px";
    tip.style.top = Math.round(top) + "px";
    target.setAttribute("aria-describedby", id);
  }

  function hide() {
    if (timer) clearTimeout(timer);
    timer = null;
    if (!tip) return;
    tip.remove();
    tip = null;
    target.removeAttribute("aria-describedby");
  }

  target.addEventListener("pointerenter", () => {
    timer = setTimeout(show, 350);
  });
  target.addEventListener("pointerleave", hide);
  target.addEventListener("focus", show);
  target.addEventListener("blur", hide);
  target.addEventListener("keydown", (event) => {
    if (event.key === "Escape") hide();
  });
  target.addEventListener("click", hide);
  return target;
}

// Copy text without the Clipboard API when it is unavailable (plain http on a LAN).
export async function copyText(value) {
  const text = String(value);
  const nav = globalThis.navigator;
  if (nav && nav.clipboard && nav.clipboard.writeText) {
    try {
      await nav.clipboard.writeText(text);
      return true;
    } catch (err) {
      // Fall through to the selection method.
    }
  }
  const doc = globalThis.document;
  const area = h("textarea", { class: "sr-only", readonly: true, "aria-hidden": "true", tabindex: "-1" });
  area.value = text;
  doc.body.appendChild(area);
  area.select();
  let ok = false;
  try {
    ok = doc.execCommand("copy");
  } catch (err) {
    ok = false;
  }
  area.remove();
  return ok;
}

// copyButton("text") or copyButton(() => currentText, {label: "Copy query"})
// Confirms in place ("Copied") and through the live region.
export function copyButton(value, opts) {
  const o = opts || {};
  const label = o.label || "Copy";
  const el = button({
    icon: "copy",
    label: o.showLabel ? label : undefined,
    ariaLabel: label,
    title: label,
    variant: "ghost",
    size: "sm",
    onClick: async (event) => {
      event.stopPropagation();
      const ok = await copyText(typeof value === "function" ? value() : value);
      if (ok) {
        el.classList.add("is-done");
        toast(o.done || "Copied", { kind: "success", timeout: 1500 });
        setTimeout(() => el.classList.remove("is-done"), 1500);
      } else {
        toast("Could not copy. Select the text and copy it by hand.", { kind: "error" });
      }
    },
  });
  if (!o.showLabel) el.classList.add("btn-icon");
  return el;
}
