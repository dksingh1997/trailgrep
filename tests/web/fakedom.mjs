// A tiny DOM for unit tests. No packages: Node has no DOM and the house rules allow none.
//
// It implements what the web app uses: element trees, attributes, classList, dataset,
// CSSOM style properties, events with bubbling, focus, and a small selector engine.
// It deliberately has NO HTML parser: innerHTML, outerHTML and insertAdjacentHTML throw,
// so any code path that builds markup from a string fails its test.

const HTML_NS = "http://www.w3.org/1999/xhtml";

class FakeNode {
  constructor(doc, nodeType) {
    this.ownerDocument = doc;
    this.nodeType = nodeType;
    this.parentNode = null;
    this.childNodes = [];
  }
  get firstChild() { return this.childNodes[0] || null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
  get nextSibling() { return sibling(this, 1); }
  get previousSibling() { return sibling(this, -1); }
  get parentElement() { return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null; }
  get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return n === this.ownerDocument.documentElement; }
  get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
  get firstElementChild() { return this.children[0] || null; }
  get lastElementChild() { const c = this.children; return c[c.length - 1] || null; }
  get childElementCount() { return this.children.length; }
  get textContent() { return this.childNodes.map((n) => n.textContent).join(""); }
  set textContent(value) {
    for (const child of this.childNodes) child.parentNode = null;
    this.childNodes = [];
    if (value !== "" && value !== null && value !== undefined) this.appendChild(this.ownerDocument.createTextNode(String(value)));
  }
  contains(other) { for (let n = other; n; n = n.parentNode) if (n === this) return true; return false; }
  appendChild(node) { return this.insertBefore(node, null); }
  insertBefore(node, ref) {
    if (node.nodeType === 11) {
      for (const child of node.childNodes.slice()) this.insertBefore(child, ref);
      return node;
    }
    if (node.contains && node.contains(this)) throw new Error("A node cannot contain itself");
    if (node.parentNode) node.parentNode.removeChild(node);
    const at = ref ? this.childNodes.indexOf(ref) : this.childNodes.length;
    if (at < 0) throw new Error("insertBefore: the reference node is not a child");
    this.childNodes.splice(at, 0, node);
    node.parentNode = this;
    return node;
  }
  removeChild(node) {
    const at = this.childNodes.indexOf(node);
    if (at < 0) throw new Error("removeChild: not a child");
    this.childNodes.splice(at, 1);
    node.parentNode = null;
    return node;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  append(...nodes) { for (const n of nodes) this.appendChild(toNode(this.ownerDocument, n)); }
  prepend(...nodes) { const first = this.firstChild; for (const n of nodes) this.insertBefore(toNode(this.ownerDocument, n), first); }
  replaceChildren(...nodes) { this.textContent = ""; this.append(...nodes); }
  replaceWith(...nodes) {
    const parent = this.parentNode;
    if (!parent) return;
    for (const n of nodes) parent.insertBefore(toNode(this.ownerDocument, n), this);
    parent.removeChild(this);
  }
  before(...nodes) { for (const n of nodes) this.parentNode.insertBefore(toNode(this.ownerDocument, n), this); }
  after(...nodes) { const next = this.nextSibling; for (const n of nodes) this.parentNode.insertBefore(toNode(this.ownerDocument, n), next); }
  querySelectorAll(selector) { return descendants(this).filter((el) => matches(el, selector, this)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  getElementsByTagName(tag) { return descendants(this).filter((el) => tag === "*" || el.localName === tag.toLowerCase()); }

  // Events
  addEventListener(type, fn, options) {
    this._listeners = this._listeners || new Map();
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    const list = this._listeners.get(type);
    if (!list.some((l) => l.fn === fn)) list.push({ fn, once: Boolean(options && options.once) });
  }
  removeEventListener(type, fn) {
    const list = this._listeners && this._listeners.get(type);
    if (list) this._listeners.set(type, list.filter((l) => l.fn !== fn));
  }
  dispatchEvent(event) {
    if (!event.target) define(event, "target", this);
    for (let node = this; node; node = nextTarget(node)) {
      define(event, "currentTarget", node);
      const list = node._listeners && node._listeners.get(event.type);
      for (const l of (list || []).slice()) {
        if (l.once) node.removeEventListener(event.type, l.fn);
        if (typeof l.fn === "function") l.fn.call(node, event); else l.fn.handleEvent(event);
        if (event._stopNow) break;
      }
      if (!event.bubbles || event._stop || event._stopNow) break;
    }
    return !event.defaultPrevented;
  }
}

// The bubbling path: ancestors, then the document, then the window.
function nextTarget(node) {
  if (node.parentNode) return node.parentNode;
  if (node.nodeType === 9) return node.defaultView || null;
  if (node.nodeType === 1 && node.ownerDocument && node === node.ownerDocument.documentElement) return node.ownerDocument;
  return null;
}
function define(obj, key, value) { Object.defineProperty(obj, key, { value, configurable: true, writable: true }); }
function sibling(node, step) {
  if (!node.parentNode) return null;
  const list = node.parentNode.childNodes;
  return list[list.indexOf(node) + step] || null;
}
// A browser turns append(null) into the text "null". No page means that, so the fake DOM
// refuses it: use replace() or h() from web/lib/dom.js, which skip empty children.
function toNode(doc, value) {
  if (value === null || value === undefined || typeof value === "boolean") {
    throw new Error("A DOM insert got " + String(value) + ", which a browser shows as the word " + String(value));
  }
  return typeof value === "object" && typeof value.nodeType === "number" ? value : doc.createTextNode(String(value));
}
function descendants(root) {
  const out = [];
  const walk = (node) => { for (const child of node.childNodes) if (child.nodeType === 1) { out.push(child); walk(child); } };
  walk(root);
  return out;
}

class FakeText extends FakeNode {
  constructor(doc, data) { super(doc, 3); this.data = String(data); }
  get textContent() { return this.data; }
  set textContent(value) { this.data = String(value); }
  get nodeValue() { return this.data; }
  set nodeValue(value) { this.data = String(value); }
}

class FakeFragment extends FakeNode {
  constructor(doc) { super(doc, 11); }
}

class FakeStyle {
  constructor() { this.props = new Map(); }
  setProperty(name, value) { if (value === "" || value === null) this.props.delete(name); else this.props.set(name, String(value)); }
  removeProperty(name) { this.props.delete(name); }
  getPropertyValue(name) { return this.props.get(name) || ""; }
  set cssText(_value) { throw new Error("style.cssText is forbidden: it is an inline style under the Content-Security-Policy"); }
}

class FakeClassList {
  constructor(el) { this.el = el; }
  list() { return (this.el.getAttribute("class") || "").split(/\s+/).filter(Boolean); }
  contains(name) { return this.list().includes(name); }
  add(...names) { const set = new Set(this.list()); names.forEach((n) => set.add(n)); this.el.setAttribute("class", Array.from(set).join(" ")); }
  remove(...names) { this.el.setAttribute("class", this.list().filter((n) => !names.includes(n)).join(" ")); }
  toggle(name, force) {
    const want = force === undefined ? !this.contains(name) : Boolean(force);
    if (want) this.add(name); else this.remove(name);
    return want;
  }
}

const REFLECTED = ["id", "title", "name", "type", "placeholder", "role", "href", "src", "htmlFor", "rel", "target", "lang", "min", "max", "step", "autocomplete", "download"];

class FakeElement extends FakeNode {
  constructor(doc, tag, ns) {
    super(doc, 1);
    this.namespaceURI = ns || HTML_NS;
    this.localName = ns && ns !== HTML_NS ? tag : tag.toLowerCase();
    this.tagName = ns && ns !== HTML_NS ? tag : tag.toUpperCase();
    this.attributes = new Map();
    this.style = new FakeStyle();
    this.classList = new FakeClassList(this);
    this.scrollTop = 0;
    this.scrollLeft = 0;
    this.clientWidth = 0;
    this.clientHeight = 0;
    this.offsetWidth = 0;
    this.offsetHeight = 0;
    this.scrollHeight = 0;
    this.scrollWidth = 0;
    this._value = "";
    this.selectionStart = 0;
    this.selectionEnd = 0;
    const el = this;
    this.dataset = new Proxy({}, {
      get: (_t, key) => (typeof key === "string" ? el.attributes.get("data-" + kebab(key)) : undefined),
      set: (_t, key, value) => { el.attributes.set("data-" + kebab(key), String(value)); return true; },
      has: (_t, key) => el.attributes.has("data-" + kebab(String(key))),
      deleteProperty: (_t, key) => { el.attributes.delete("data-" + kebab(String(key))); return true; },
    });
  }
  setAttribute(name, value) {
    if (/^on/i.test(name)) throw new Error("Event-handler attributes are forbidden: " + name);
    if (name.toLowerCase() === "style") throw new Error("The style attribute is forbidden under the Content-Security-Policy");
    this.attributes.set(name, String(value));
  }
  setAttributeNS(_ns, name, value) { this.setAttribute(name, value); }
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
  hasAttribute(name) { return this.attributes.has(name); }
  removeAttribute(name) { this.attributes.delete(name); }
  toggleAttribute(name, force) {
    const want = force === undefined ? !this.attributes.has(name) : Boolean(force);
    if (want) this.attributes.set(name, ""); else this.attributes.delete(name);
    return want;
  }
  get className() { return this.getAttribute("class") || ""; }
  set className(value) { this.setAttribute("class", value); }
  get hidden() { return this.attributes.has("hidden"); }
  set hidden(value) { this.toggleAttribute("hidden", Boolean(value)); }
  get disabled() { return this.attributes.has("disabled"); }
  set disabled(value) { this.toggleAttribute("disabled", Boolean(value)); }
  get tabIndex() { return Number(this.getAttribute("tabindex") || (["a", "button", "input", "select", "textarea"].includes(this.localName) ? 0 : -1)); }
  set tabIndex(value) { this.setAttribute("tabindex", String(value)); }
  get value() { return this.localName === "select" && this._value === "" && this.querySelector("option") ? optionValue(this) : this._value; }
  set value(v) { this._value = v === null || v === undefined ? "" : String(v); }
  get options() { return this.querySelectorAll("option"); }
  get form() { return this.closest("form"); }
  get innerHTML() { throw new Error("innerHTML is forbidden"); }
  set innerHTML(_v) { throw new Error("innerHTML is forbidden: build nodes with h()"); }
  get outerHTML() { throw new Error("outerHTML is forbidden"); }
  set outerHTML(_v) { throw new Error("outerHTML is forbidden"); }
  insertAdjacentHTML() { throw new Error("insertAdjacentHTML is forbidden"); }
  matches(selector) { return matches(this, selector, null); }
  closest(selector) { for (let n = this; n && n.nodeType === 1; n = n.parentNode) if (n.matches(selector)) return n; return null; }
  focus() { this.ownerDocument.activeElement = this; this.dispatchEvent(makeEvent("focus")); this.dispatchEvent(makeEvent("focusin", { bubbles: true })); }
  blur() { if (this.ownerDocument.activeElement === this) this.ownerDocument.activeElement = this.ownerDocument.body; this.dispatchEvent(makeEvent("blur")); this.dispatchEvent(makeEvent("focusout", { bubbles: true })); }
  click() { if (!this.disabled) this.dispatchEvent(makeEvent("click", { bubbles: true, cancelable: true })); }
  select() {}
  setSelectionRange(start, end) { this.selectionStart = start; this.selectionEnd = end; }
  scrollIntoView() {}
  scrollTo(_x, y) { this.scrollTop = typeof _x === "object" ? _x.top || 0 : y || 0; }
  setPointerCapture() {}
  releasePointerCapture() {}
  getBoundingClientRect() {
    const r = this._rect || { left: 0, top: 0, width: this.clientWidth, height: this.clientHeight };
    return { left: r.left, top: r.top, x: r.left, y: r.top, width: r.width, height: r.height, right: r.left + r.width, bottom: r.top + r.height };
  }
  getTotalLength() { return 0; }
  showModal() { this.setAttribute("open", ""); }
  close() { this.removeAttribute("open"); }
}
// `name` is an attribute only on form controls and a few others; on a <div> it is a
// plain JavaScript property, as in a browser (the app keeps a field's name on its wrapper).
const HAS_NAME = new Set(["input", "select", "textarea", "button", "form", "fieldset", "output", "iframe", "meta", "a", "slot"]);
for (const name of REFLECTED) {
  const attr = name === "htmlFor" ? "for" : name.toLowerCase();
  Object.defineProperty(FakeElement.prototype, name, {
    get() {
      if (name === "name" && !HAS_NAME.has(this.localName)) return this._expandoName;
      return this.getAttribute(attr) || "";
    },
    set(value) {
      if (name === "name" && !HAS_NAME.has(this.localName)) this._expandoName = value;
      else this.setAttribute(attr, value);
    },
    configurable: true,
  });
}
// State that is not an attribute.
for (const name of ["checked", "selected", "indeterminate"]) {
  Object.defineProperty(FakeElement.prototype, name, {
    get() { return Boolean(this["_" + name]); },
    set(value) { this["_" + name] = Boolean(value); },
    configurable: true,
  });
}
// Boolean attributes.
for (const name of ["open", "required", "readOnly", "multiple", "noValidate"]) {
  Object.defineProperty(FakeElement.prototype, name, {
    get() { return this.hasAttribute(name.toLowerCase()); },
    set(value) { this.toggleAttribute(name.toLowerCase(), Boolean(value)); },
    configurable: true,
  });
}

function optionValue(selectEl) {
  const options = selectEl.querySelectorAll("option");
  const chosen = options.find((o) => o.selected) || options[0];
  if (!chosen) return "";
  // option.value reflects the value attribute in a browser; here it is kept in _value.
  return chosen.hasAttribute("value") ? chosen.getAttribute("value") : chosen._value !== "" ? chosen._value : chosen.textContent;
}
function kebab(key) { return key.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase()); }

export function makeEvent(type, init) {
  const event = new Event(type, { bubbles: Boolean(init && init.bubbles), cancelable: !init || init.cancelable !== false });
  for (const key of Object.keys(init || {})) if (key !== "bubbles" && key !== "cancelable") define(event, key, init[key]);
  event.stopPropagation = () => { event._stop = true; };
  event.stopImmediatePropagation = () => { event._stopNow = true; };
  return event;
}

// --- selectors: tag, #id, .class, [attr], [attr=v], [attr^=v], [attr*=v], :not(), :disabled,
// :checked, descendant and child combinators, comma lists. Enough for the app and its tests.

function splitTop(text, separator) {
  const out = [];
  let depth = 0, quote = null, current = "";
  for (const ch of text) {
    if (quote) { if (ch === quote) quote = null; current += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; current += ch; continue; }
    if (ch === "(" || ch === "[") depth += 1;
    if (ch === ")" || ch === "]") depth -= 1;
    if (depth === 0 && separator(ch)) { out.push(current); current = ""; continue; }
    current += ch;
  }
  out.push(current);
  return out;
}

function matchesCompound(el, compound) {
  let rest = compound;
  const tag = /^[A-Za-z][A-Za-z0-9-]*|^\*/.exec(rest);
  if (tag) {
    if (tag[0] !== "*" && el.localName !== tag[0].toLowerCase() && el.localName !== tag[0]) return false;
    rest = rest.slice(tag[0].length);
  }
  while (rest.length) {
    let m;
    if ((m = /^#([\w-]+)/.exec(rest))) { if (el.getAttribute("id") !== m[1]) return false; }
    else if ((m = /^\.([\w-]+)/.exec(rest))) { if (!el.classList.contains(m[1])) return false; }
    else if ((m = /^\[([\w:-]+)(?:([\^*$~]?=)(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/.exec(rest))) {
      const actual = el.getAttribute(m[1]);
      if (actual === null) return false;
      const want = m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : m[5];
      if (m[2] === "=" && actual !== want) return false;
      if (m[2] === "^=" && !actual.startsWith(want)) return false;
      if (m[2] === "$=" && !actual.endsWith(want)) return false;
      if (m[2] === "*=" && !actual.includes(want)) return false;
      if (m[2] === "~=" && !actual.split(/\s+/).includes(want)) return false;
    } else if ((m = /^:not\(([^()]*(?:\([^()]*\))?[^()]*)\)/.exec(rest))) { if (matchesCompound(el, m[1].trim())) return false; }
    else if ((m = /^:disabled/.exec(rest))) { if (!el.disabled) return false; }
    else if ((m = /^:checked/.exec(rest))) { if (!el.checked) return false; }
    else if ((m = /^:first-child/.exec(rest))) { if (!el.parentNode || el.parentNode.children[0] !== el) return false; }
    else throw new Error("fakedom: unsupported selector part '" + rest + "' in '" + compound + "'");
    rest = rest.slice(m[0].length);
  }
  return true;
}

function matchesComplex(el, selector, scope) {
  const tokens = selector.replace(/\s*>\s*/g, " > ").trim();
  const parts = splitTop(tokens, (ch) => ch === " ").filter(Boolean);
  let node = el;
  for (let i = parts.length - 1; i >= 0; i -= 1) {
    if (parts[i] === ">") continue;
    if (i === parts.length - 1) { if (!matchesCompound(node, parts[i])) return false; continue; }
    const direct = parts[i + 1] === ">";
    let found = null;
    for (let up = node.parentNode; up && up.nodeType === 1; up = up.parentNode) {
      if (matchesCompound(up, parts[i])) { found = up; break; }
      if (direct) break;
    }
    if (!found) return false;
    node = found;
  }
  return scope ? scope !== el : true;
}

function matches(el, selector, scope) {
  return splitTop(selector, (ch) => ch === ",").some((one) => one.trim() && matchesComplex(el, one.trim(), scope));
}

class FakeDocument extends FakeNode {
  constructor() {
    super(null, 9);
    this.ownerDocument = this;
    this.documentElement = new FakeElement(this, "html");
    this.head = new FakeElement(this, "head");
    this.body = new FakeElement(this, "body");
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.childNodes = [this.documentElement];
    this.documentElement.parentNode = null;
    this.activeElement = this.body;
    this.cookie = "";
    this.title = "";
    this.visibilityState = "visible";
  }
  contains(other) { return other === this || this.documentElement.contains(other); }
  createElement(tag) { return new FakeElement(this, tag); }
  createElementNS(ns, tag) { return new FakeElement(this, tag, ns); }
  createTextNode(data) { return new FakeText(this, data); }
  createDocumentFragment() { return new FakeFragment(this); }
  getElementById(id) { return descendants(this.documentElement).find((el) => el.getAttribute("id") === id) || null; }
  querySelectorAll(selector) { return [this.documentElement].concat(descendants(this.documentElement)).filter((el) => matches(el, selector, null)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

class FakeStorage {
  constructor() { this.map = new Map(); }
  getItem(key) { return this.map.has(key) ? this.map.get(key) : null; }
  setItem(key, value) { this.map.set(key, String(value)); }
  removeItem(key) { this.map.delete(key); }
  clear() { this.map.clear(); }
}

// A page's refresh timer must not keep a test process alive: a tab's timers die with the
// tab, a Node process waits for them for ever. Intervals are therefore unreferenced.
const realSetInterval = globalThis.setInterval;
function quietInterval(fn, ms, ...args) {
  const timer = realSetInterval(fn, ms, ...args);
  if (timer && typeof timer.unref === "function") timer.unref();
  return timer;
}

// Install a fresh document and window on globalThis. Returns {document, window}.
export function installDom(options) {
  const opts = options || {};
  globalThis.setInterval = quietInterval;
  const document = new FakeDocument();
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.createElement("div");
    el.setAttribute("id", id);
    document.body.appendChild(el);
  }
  const window = new FakeNode(document, 0);
  // As in a browser: assigning location.hash fires "hashchange" a moment later, and
  // history.replaceState changes the URL without firing it.
  let hash = opts.hash || "";
  const origin = "http://127.0.0.1:8290";
  const hashOf = (url) => { const text = String(url); const at = text.indexOf("#"); return at === -1 || at === text.length - 1 ? "" : text.slice(at); };
  const location = {
    origin, pathname: "/", search: "",
    get hash() { return hash; },
    set hash(value) {
      const next = hashOf(String(value).startsWith("#") ? value : "#" + value);
      if (next === hash) return;
      hash = next;
      setTimeout(() => window.dispatchEvent(makeEvent("hashchange")), 0);
    },
    get href() { return origin + "/" + hash; },
    reload() { location.reloads = (location.reloads || 0) + 1; }, assign(url) { location.assigned = url; }, replace(url) { location.replaced = url; },
  };
  Object.assign(window, {
    document, location, innerWidth: opts.width || 1280, innerHeight: opts.height || 800, devicePixelRatio: 1,
    localStorage: new FakeStorage(), sessionStorage: new FakeStorage(),
    history: { replaceState(_s, _t, url) { hash = hashOf(url); }, pushState(_s, _t, url) { hash = hashOf(url); }, back() {} },
    matchMedia: (query) => ({ matches: Boolean(opts.dark) && /dark/.test(query), media: query, addEventListener() {}, removeEventListener() {} }),
    getComputedStyle: (el) => ({ getPropertyValue: (name) => el.style.getPropertyValue(name) }),
    requestAnimationFrame: (fn) => setTimeout(() => fn(Date.now()), 0),
    cancelAnimationFrame: (id) => clearTimeout(id),
    scrollTo() {},
    open() { return null; },
  });
  document.defaultView = window;
  const clipboard = { text: "", writeText(value) { clipboard.text = String(value); return Promise.resolve(); } };
  const assign = { window, document, location, localStorage: window.localStorage, sessionStorage: window.sessionStorage, history: window.history,
    matchMedia: window.matchMedia, getComputedStyle: window.getComputedStyle, requestAnimationFrame: window.requestAnimationFrame,
    cancelAnimationFrame: window.cancelAnimationFrame, innerWidth: window.innerWidth, innerHeight: window.innerHeight };
  for (const key of Object.keys(assign)) Object.defineProperty(globalThis, key, { value: assign[key], configurable: true, writable: true });
  Object.defineProperty(globalThis, "navigator", { value: { clipboard, platform: opts.platform || "MacIntel", userAgent: "fakedom" }, configurable: true, writable: true });
  return { document, window, clipboard };
}

// Helpers for assertions.
export function allElements(root) { return (root.nodeType === 1 ? [root] : []).concat(descendants(root)); }
export function textOf(root) { return root.textContent.replace(/\s+/g, " ").trim(); }
export function fire(el, type, init) { return el.dispatchEvent(makeEvent(type, Object.assign({ bubbles: true }, init || {}))); }
export function key(el, k, init) { return fire(el, "keydown", Object.assign({ key: k, ctrlKey: false, metaKey: false, shiftKey: false, altKey: false }, init || {})); }
export function type(el, value) { el.value = value; el.selectionStart = el.selectionEnd = value.length; return fire(el, "input"); }
export function findByText(root, text, selector) {
  return allElements(root).filter((el) => (!selector || el.matches(selector)) && textOf(el) === text)[0] || null;
}
export function tick(ms) { return new Promise((resolve) => setTimeout(resolve, ms || 0)); }
// Identity check with a short message (deepEqual on nodes prints the whole tree).
export function same(actual, expected, message) {
  const show = (n) => (n && n.nodeType === 1 ? "<" + n.localName + "> '" + textOf(n).slice(0, 40) + "'" : String(n));
  if (actual !== expected) throw new Error((message || "not the same node") + ": got " + show(actual) + ", wanted " + show(expected));
}
