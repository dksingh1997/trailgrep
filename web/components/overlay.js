// Modal, drawer and the two confirm dialogs. All trap focus, close on Escape, and give
// focus back to whatever had it.

import { h, clear, trapFocus, focusable, uid } from "../lib/dom.js";
import { iconButton, button } from "./button.js";
import { errorPanel } from "./states.js";

function overlayRoot() {
  const doc = globalThis.document;
  return doc.getElementById("overlays") || doc.body;
}

// What is open, each as the function that closes it the way Escape does.
const openOverlays = new Set();

// Close every dialog and drawer that may be dismissed. The app calls this when the
// address moves to another page: a dialog belongs to the page it was opened on, and
// it used to stay on top of the next page (the Back button with a dialog open).
// A dialog that is not dismissable stays, as it does on Escape.
export function closeOverlays() {
  for (const close of Array.from(openOverlays)) close();
}

function wireDialog(surface, onClose, initialFocus) {
  const doc = globalThis.document;
  const previous = doc.activeElement;
  const offTrap = trapFocus(surface);
  openOverlays.add(onClose);
  const onKey = (event) => {
    if (event.key === "Escape" && !event.defaultPrevented) {
      event.stopPropagation();
      onClose();
    }
  };
  surface.addEventListener("keydown", onKey);
  const target = initialFocus || focusable(surface.querySelector(".modal-body, .drawer-body") || surface)[0] || focusable(surface)[0] || surface;
  target.focus();
  return () => {
    openOverlays.delete(onClose);
    offTrap();
    surface.removeEventListener("keydown", onKey);
    if (previous && typeof previous.focus === "function" && doc.contains(previous)) previous.focus();
  };
}

// modal({title, body, footer: [buttons], size: "sm" | "md" | "lg", onClose, dismissable})
// Opens at once and returns the dialog element with .close().
export function modal(opts) {
  const o = opts || {};
  const titleId = uid("modal-title");
  let closed = false;
  let release = null;

  const dialog = h(
    "div",
    { class: "modal modal-" + (o.size || "md"), role: "dialog", "aria-modal": "true", "aria-labelledby": titleId, tabindex: "-1" },
    h("div", { class: "modal-head" }, h("h2", { id: titleId }, o.title), o.dismissable === false ? null : iconButton({ icon: "x", label: "Close", onClick: () => close() })),
    h("div", { class: "modal-body" }, o.body),
    o.footer ? h("div", { class: "modal-foot" }, o.footer) : null,
  );
  const backdrop = h("div", { class: "modal-backdrop" }, dialog);
  backdrop.addEventListener("pointerdown", (event) => {
    if (event.target === backdrop && o.dismissable !== false) close();
  });

  function close(result) {
    if (closed) return;
    closed = true;
    backdrop.remove();
    if (release) release();
    if (o.onClose) o.onClose(result);
  }

  overlayRoot().appendChild(backdrop);
  release = wireDialog(dialog, () => {
    if (o.dismissable !== false) close();
  }, o.initialFocus);
  dialog.close = close;
  return dialog;
}

// drawer({title, body, footer, width: 560, onClose, modal: true})
// A panel on the right for detail that keeps the page behind it in view.
// Returns the element with .close(), .setBody(node), .setTitle(text).
export function drawer(opts) {
  const o = opts || {};
  const titleId = uid("drawer-title");
  let closed = false;
  let release = null;
  const title = h("h2", { id: titleId }, o.title);
  const body = h("div", { class: "drawer-body" }, o.body);
  const foot = o.footer ? h("div", { class: "drawer-foot" }, o.footer) : null;
  const panel = h(
    "aside",
    { class: "drawer", role: "dialog", "aria-modal": "true", "aria-labelledby": titleId, tabindex: "-1" },
    h("div", { class: "drawer-head" }, title, o.headActions || null, iconButton({ icon: "x", label: "Close", onClick: () => close() })),
    body,
    foot,
  );
  if (o.width) panel.style.setProperty("width", "min(" + o.width + "px, 100vw)");
  const backdrop = h("div", { class: "drawer-backdrop" });
  backdrop.addEventListener("pointerdown", () => close());

  function close() {
    if (closed) return;
    closed = true;
    backdrop.remove();
    panel.remove();
    if (release) release();
    if (o.onClose) o.onClose();
  }

  overlayRoot().appendChild(backdrop);
  overlayRoot().appendChild(panel);
  release = wireDialog(panel, close, panel);
  panel.close = close;
  panel.setBody = (node) => {
    clear(body).appendChild(node);
    body.scrollTop = 0;
  };
  panel.setTitle = (text) => {
    title.textContent = text;
  };
  return panel;
}

// await confirmDialog({title, body, actionLabel: "Pause", danger: false}) -> true | false
export function confirmDialog(opts) {
  const o = opts || {};
  return new Promise((resolve) => {
    let answered = false;
    const answer = (value) => {
      if (answered) return;
      answered = true;
      resolve(value);
      dialog.close();
    };
    const confirm = button({ label: o.actionLabel || "Confirm", variant: o.danger ? "danger" : "primary", onClick: () => answer(true) });
    const cancel = button({ label: o.cancelLabel || "Cancel", onClick: () => answer(false) });
    const dialog = modal({
      title: o.title,
      size: "sm",
      body: typeof o.body === "string" ? h("p", null, o.body) : o.body,
      footer: [cancel, confirm],
      initialFocus: o.danger ? cancel : confirm,
      onClose: () => answer(false),
    });
  });
}

// For actions that cannot be undone. The action button stays disabled until the user
// types `expected` exactly (the thing's name). `onConfirm` may be async; a failure is
// shown in the dialog and the dialog stays open.
//
// confirmByTyping({title: "Delete connection", body: "...", expected: "prod-cloudtrail",
//                  actionLabel: "Delete", onConfirm: async () => api.deleteConnection(id)})
export function confirmByTyping(opts) {
  const o = opts || {};
  const inputId = uid("confirm");
  const input = h("input", { id: inputId, class: "input is-mono", type: "text", autocomplete: "off", spellcheck: "false", autocapitalize: "off" });
  const errorSlot = h("div", null);
  const act = button({ label: o.actionLabel || "Delete", variant: "danger", disabled: true, type: "submit" });
  const cancel = button({ label: "Cancel", onClick: () => dialog.close() });

  input.addEventListener("input", () => {
    act.disabled = input.value !== o.expected;
  });

  const formEl = h(
    "form",
    {
      class: "form",
      onSubmit: async (event) => {
        event.preventDefault();
        if (input.value !== o.expected) return;
        act.setBusy(true);
        clear(errorSlot);
        try {
          await o.onConfirm();
          dialog.close(true);
        } catch (err) {
          act.setBusy(false);
          act.disabled = false;
          errorSlot.appendChild(errorPanel({ what: "Could not " + (o.actionLabel || "delete").toLowerCase(), error: err, compact: true }));
        }
      },
    },
    typeof o.body === "string" ? h("p", null, o.body) : o.body,
    h(
      "div",
      { class: "field" },
      h("label", { class: "field-label", for: inputId }, "Type ", h("code", null, o.expected), " to confirm"),
      input,
    ),
    errorSlot,
    h("div", { class: "form-actions" }, cancel, act),
  );

  const dialog = modal({ title: o.title, size: "sm", body: formEl, initialFocus: input, onClose: o.onClose });
  return dialog;
}
