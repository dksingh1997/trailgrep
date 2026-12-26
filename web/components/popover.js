// Popover: a panel anchored to a control. Used by menus, the time picker, the column
// picker and the combobox. It closes on Escape, on a click outside and when focus
// leaves, and gives focus back to its anchor.

import { h, on, focusable } from "../lib/dom.js";

function overlayRoot() {
  const doc = globalThis.document;
  return doc.getElementById("overlays") || doc.body;
}

// Where to put a panel of `size` next to `anchor` inside `viewport`. Pure: all three
// are {left, top, width, height} boxes. Prefers below and left-aligned; flips up or
// right-aligns when it would not fit, and never leaves the viewport.
export function placePopover(anchor, size, viewport, align) {
  const gap = 4;
  let left = align === "end" ? anchor.left + anchor.width - size.width : anchor.left;
  if (left + size.width > viewport.width - gap) left = viewport.width - gap - size.width;
  if (left < gap) left = gap;
  let top = anchor.top + anchor.height + gap;
  const fitsBelow = top + size.height <= viewport.height - gap;
  const fitsAbove = anchor.top - gap - size.height >= gap;
  if (!fitsBelow && fitsAbove) top = anchor.top - gap - size.height;
  else if (!fitsBelow) top = Math.max(gap, viewport.height - gap - size.height);
  return { left: Math.round(left), top: Math.round(top) };
}

// popover({anchor, content, align: "start" | "end", label, onClose, focus: true})
// Returns the panel element with .close(). Opening is immediate.
export function popover(opts) {
  const doc = globalThis.document;
  const panel = h("div", { class: "popover" + (opts.class ? " " + opts.class : ""), role: opts.role || "dialog", "aria-label": opts.label, tabindex: "-1" }, opts.content);
  overlayRoot().appendChild(panel);

  function position() {
    const a = opts.anchor.getBoundingClientRect();
    const p = panel.getBoundingClientRect();
    const view = { width: doc.documentElement.clientWidth, height: doc.documentElement.clientHeight };
    const at = placePopover({ left: a.left, top: a.top, width: a.width, height: a.height }, { width: p.width, height: p.height }, view, opts.align);
    panel.style.left = at.left + "px";
    panel.style.top = at.top + "px";
    if (opts.matchWidth) panel.style.minWidth = Math.round(a.width) + "px";
  }
  position();

  const offs = [];
  let closed = false;
  function close(returnFocus) {
    if (closed) return;
    closed = true;
    for (const off of offs) off();
    panel.remove();
    if (returnFocus !== false && opts.anchor && typeof opts.anchor.focus === "function") opts.anchor.focus();
    if (opts.onClose) opts.onClose();
  }

  offs.push(
    on(doc, "keydown", (event) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        close();
      }
    }, true),
  );
  offs.push(
    on(doc, "pointerdown", (event) => {
      if (panel.contains(event.target) || opts.anchor.contains(event.target)) return;
      close(false);
    }, true),
  );
  offs.push(
    on(panel, "focusout", (event) => {
      const next = event.relatedTarget;
      if (next && !panel.contains(next) && !opts.anchor.contains(next)) close(false);
    }),
  );
  offs.push(on(globalThis.window, "resize", position));

  if (opts.focus !== false) {
    const first = focusable(panel)[0];
    (first || panel).focus();
  }
  panel.close = close;
  panel.reposition = position;
  return panel;
}

// menu({anchor, label, items: [{label, icon, onSelect, href, danger, disabled, hint} | "divider" | {heading}]})
// A list of actions. Up and Down move, Home and End jump, Enter or Space selects.
export function menu(opts) {
  const list = h("div", { class: "menu", role: "menu", "aria-label": opts.label });
  const rows = [];
  let panel = null;
  for (const item of opts.items) {
    if (!item) continue;
    if (item === "divider") {
      list.appendChild(h("div", { class: "menu-divider", role: "separator" }));
      continue;
    }
    if (item.heading !== undefined) {
      list.appendChild(h("div", { class: "menu-heading" }, item.heading));
      continue;
    }
    const content = [item.icon ? item.icon : null, h("span", { class: "grow" }, item.label), item.hint ? h("span", { class: "menu-hint" }, item.hint) : null];
    const select = (event) => {
      if (item.disabled) {
        event.preventDefault();
        return;
      }
      panel.close();
      if (item.onSelect) item.onSelect();
    };
    const row = item.href
      ? h("a", { class: "menu-item", role: "menuitem", href: item.href, tabindex: "-1", onClick: select }, content)
      : h("button", { class: "menu-item" + (item.danger ? " is-danger" : ""), type: "button", role: item.checked === undefined ? "menuitem" : "menuitemradio", "aria-checked": item.checked === undefined ? null : String(item.checked), "aria-disabled": item.disabled ? "true" : null, tabindex: "-1", onClick: select }, content);
    rows.push(row);
    list.appendChild(row);
  }
  list.addEventListener("keydown", (event) => {
    const doc = globalThis.document;
    const i = rows.indexOf(doc.activeElement);
    let next = null;
    if (event.key === "ArrowDown") next = rows[(i + 1) % rows.length];
    else if (event.key === "ArrowUp") next = rows[(i - 1 + rows.length) % rows.length];
    else if (event.key === "Home") next = rows[0];
    else if (event.key === "End") next = rows[rows.length - 1];
    if (next) {
      event.preventDefault();
      next.focus();
    }
  });
  panel = popover({ anchor: opts.anchor, content: list, align: opts.align || "end", label: opts.label, role: "presentation", focus: false, onClose: opts.onClose });
  if (rows[0]) rows[0].focus();
  return panel;
}

// Wire a button so it opens a menu and reflects the open state for screen readers.
export function menuButton(buttonEl, makeItems, opts) {
  let open = null;
  buttonEl.setAttribute("aria-haspopup", "menu");
  buttonEl.setAttribute("aria-expanded", "false");
  buttonEl.addEventListener("click", () => {
    if (open) {
      open.close();
      return;
    }
    buttonEl.setAttribute("aria-expanded", "true");
    open = menu({
      anchor: buttonEl,
      label: (opts && opts.label) || buttonEl.getAttribute("aria-label") || buttonEl.textContent,
      align: opts && opts.align,
      items: makeItems(),
      onClose: () => {
        open = null;
        buttonEl.setAttribute("aria-expanded", "false");
      },
    });
  });
  return buttonEl;
}
