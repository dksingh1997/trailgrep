// DOM building without HTML strings.
//
// Log data is attacker-controlled, so nothing in this app turns a string into markup.
// `h()` and `s()` create elements with DOM APIs, put text in text nodes, and refuse
// dangerous attributes. There is no innerHTML anywhere; tests/web enforces that.

import { safeUrl } from "./safe.js";

const SVG_NS = "http://www.w3.org/2000/svg";

// Attributes that take a URL. They pass through safeUrl(), which drops javascript:,
// data: and anything else that is not http(s), mailto or a same-page link.
const URL_ATTRS = new Set(["href", "src", "action", "formaction", "xlink:href"]);

function appendChildren(el, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false || child === true) continue;
    if (Array.isArray(child)) {
      appendChildren(el, child);
    } else if (typeof child === "object" && typeof child.nodeType === "number") {
      el.appendChild(child);
    } else {
      el.appendChild(el.ownerDocument.createTextNode(String(child)));
    }
  }
}

function applyProps(el, props) {
  if (!props) return;
  for (const key of Object.keys(props)) {
    const value = props[key];
    if (value === null || value === undefined || value === false) continue;
    if (key === "class" || key === "className") {
      el.setAttribute("class", Array.isArray(value) ? value.filter(Boolean).join(" ") : String(value));
    } else if (key === "text") {
      el.textContent = String(value);
    } else if (key === "dataset") {
      for (const name of Object.keys(value)) el.dataset[name] = String(value[name]);
    } else if (key === "style") {
      // CSSOM only: a style attribute would be blocked by the Content-Security-Policy.
      for (const name of Object.keys(value)) el.style.setProperty(name, String(value[name]));
    } else if (key.length > 2 && key.startsWith("on") && typeof value === "function") {
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key.toLowerCase().startsWith("on")) {
      // A string event handler would be script-from-data. Never allowed.
      throw new Error("Event handlers must be functions: " + key);
    } else if (URL_ATTRS.has(key.toLowerCase())) {
      const url = safeUrl(String(value));
      if (url !== null) el.setAttribute(key, url);
    } else if (key === "value" || key === "checked" || key === "disabled" || key === "selected" || key === "indeterminate") {
      el[key] = value;
      if (value === true) el.setAttribute(key, "");
    } else if (value === true) {
      el.setAttribute(key, "");
    } else {
      el.setAttribute(key, String(value));
    }
  }
}

function doc() {
  return globalThis.document;
}

// h("div", {class: "card", onClick: fn}, "text", childNode, [more])
export function h(tag, props, ...children) {
  const el = doc().createElement(tag);
  applyProps(el, props);
  appendChildren(el, children);
  return el;
}

// The same for SVG elements.
export function s(tag, props, ...children) {
  const el = doc().createElementNS(SVG_NS, tag);
  applyProps(el, props);
  appendChildren(el, children);
  return el;
}

export function text(value) {
  return doc().createTextNode(String(value));
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function replace(el, ...children) {
  clear(el);
  appendChildren(el, children);
  return el;
}

export function frag(...children) {
  const f = doc().createDocumentFragment();
  appendChildren(f, children);
  return f;
}

let idCounter = 0;

// A document-unique id for label/control and aria-* wiring.
export function uid(prefix) {
  idCounter += 1;
  return (prefix || "id") + "-" + idCounter;
}

export function on(target, type, handler, options) {
  target.addEventListener(type, handler, options);
  return () => target.removeEventListener(type, handler, options);
}

// Elements inside `root` that can take keyboard focus, in order.
export function focusable(root) {
  const selector = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])";
  return Array.from(root.querySelectorAll(selector)).filter((el) => !el.hidden);
}

// Keep Tab inside `root` (modals, drawers, popovers). Returns a function that stops it.
export function trapFocus(root) {
  return on(root, "keydown", (event) => {
    if (event.key !== "Tab") return;
    const items = focusable(root);
    if (items.length === 0) {
      event.preventDefault();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    const active = root.ownerDocument.activeElement;
    if (event.shiftKey && (active === first || !root.contains(active))) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && active === last) {
      event.preventDefault();
      first.focus();
    }
  });
}

export function debounce(fn, ms) {
  let timer = null;
  const wrapped = (...args) => {
    if (timer !== null) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      fn(...args);
    }, ms);
  };
  wrapped.cancel = () => {
    if (timer !== null) clearTimeout(timer);
    timer = null;
  };
  return wrapped;
}

// Run at most once per animation frame (scroll and pointer handlers).
export function rafThrottle(fn) {
  let scheduled = false;
  let lastArgs = null;
  return (...args) => {
    lastArgs = args;
    if (scheduled) return;
    scheduled = true;
    const run = () => {
      scheduled = false;
      fn(...lastArgs);
    };
    if (typeof globalThis.requestAnimationFrame === "function") globalThis.requestAnimationFrame(run);
    else setTimeout(run, 16);
  };
}
