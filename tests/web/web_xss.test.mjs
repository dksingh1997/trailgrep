// Log data is attacker-controlled. These tests render events and API responses that
// carry <script>, <img onerror>, javascript: links and attribute-breaking strings through
// every component and page, and assert that all of it stays inert text.
//
// The fake DOM has no HTML parser and throws on innerHTML, outerHTML, insertAdjacentHTML,
// style attributes and on* attributes, so any code that builds markup from a string fails
// here loudly as well.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { installDom, allElements, textOf, tick, fire, findByText } from "./fakedom.mjs";
import { WEB, fixture, fixtureApi, makeCtx, webFiles } from "./helpers.mjs";

const { document } = installDom();
const C = await import(join(WEB, "components", "index.js"));
const { h, s } = await import(join(WEB, "lib", "dom.js"));

const PAYLOADS = [
  "<script>alert(1)</script>",
  "<img src=x onerror=alert(1)>",
  "javascript:alert(1)",
  '"><svg onload=alert(1)>',
  "' onmouseover='alert(1)",
  "data:text/html,<script>alert(1)</script>",
];

const HOSTILE_EVENT = {
  _time: "2026-12-24T09:14:00.000Z",
  _type: '<script>alert("type")</script>',
  _index: "main",
  _id: 'evt"><img src=x onerror=alert(1)>',
  _file: "javascript:alert(document.cookie)",
  eventName: "<script>alert(1)</script>",
  userAgent: "<img src=x onerror=alert(1)>",
  "<svg onload=alert(1)>": "a hostile key",
  link: "javascript:alert(1)",
  blob: "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
  site: "https://example.com/?q=<script>alert(1)</script>",
  ecs: { user: { name: '"><script>alert(2)</script>' }, source: { ip: "203.0.113.66" }, event: { action: "x' onmouseover='alert(1)", outcome: "success" } },
  nested: [{ note: '"><svg onload=alert(1)>' }, "]]><!-- --><iframe src=javascript:alert(1)>"],
};

const FORBIDDEN_TAGS = new Set(["script", "img", "iframe", "frame", "object", "embed", "link", "meta", "base", "style", "audio", "video", "source", "foreignobject", "animate", "set"]);
const URL_ATTRS = new Set(["href", "src", "action", "formaction", "xlink:href", "data", "poster", "background", "ping"]);

function reset() {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
}

function mount(node) {
  document.getElementById("app").appendChild(node);
  return node;
}

// Nothing in the document can run script or load a resource because of the data.
function assertInert(label) {
  for (const el of allElements(document.documentElement)) {
    assert.ok(!FORBIDDEN_TAGS.has(el.localName.toLowerCase()), label + ": a <" + el.localName + "> element was created");
    for (const [name, value] of el.attributes) {
      const lower = name.toLowerCase();
      assert.ok(!lower.startsWith("on"), label + ": event-handler attribute " + name);
      assert.notEqual(lower, "style", label + ": style attribute");
      assert.notEqual(lower, "srcdoc", label + ": srcdoc attribute");
      if (URL_ATTRS.has(lower)) {
        const cleaned = String(value).replace(/[\u0000-\u0020\u007f-\u009f\u200b-\u200f\u2028\u2029\ufeff]+/g, "").toLowerCase();
        assert.ok(!/^(javascript|data|vbscript|blob|file):/.test(cleaned), label + ": " + name + "=" + value);
        assert.ok(!cleaned.startsWith("//"), label + ": " + name + " leaves the origin: " + value);
        if (/^https?:/.test(cleaned) && el.localName === "a") {
          assert.equal(el.getAttribute("target"), "_blank", label + ": an outside link opens in a new tab");
          assert.match(el.getAttribute("rel") || "", /noopener/, label + ": an outside link has rel=noopener");
        }
      }
    }
  }
}

// Replace every string in a response with a hostile one. Times stay readable.
function poison(value, payload, keep) {
  if (typeof value === "string") return /^\d{4}-\d{2}(-\d{2}(T[\d:.]+(Z|[+-]\d{2}:\d{2}))?)?$/.test(value) ? value : payload + value;
  if (Array.isArray(value)) return value.map((item) => poison(item, payload, keep));
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value)) out[key] = keep && keep.has(key) ? value[key] : poison(value[key], payload, keep);
    return out;
  }
  return value;
}

test("the source has no way to turn a string into markup or code", () => {
  const sinks = [/\binnerHTML\b/, /\bouterHTML\b/, /insertAdjacentHTML/, /document\.write/, /\beval\s*\(/, /new\s+Function\b/, /\bsrcdoc\b/, /DOMParser/, /createContextualFragment/, /\.cssText\b/, /setAttribute\(\s*["']style["']/, /set(Timeout|Interval)\(\s*["'`]/, /\bimportScripts\b/];
  const files = webFiles([".js"]);
  assert.ok(files.length > 40, "the scan covers the app: " + files.length + " files");
  for (const file of files) {
    const lines = readFileSync(file, "utf8").split("\n");
    lines.forEach((line, i) => {
      const code = line.replace(/\/\/.*$/, "");
      for (const sink of sinks) assert.ok(!sink.test(code), relative(WEB, file) + ":" + (i + 1) + " uses " + sink);
    });
  }
  for (const file of webFiles([".html"])) {
    const html = readFileSync(file, "utf8");
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), relative(WEB, file) + " has an inline script");
    assert.ok(!/<style\b/i.test(html), relative(WEB, file) + " has an inline style element");
    assert.ok(!/\son[a-z]+\s*=/i.test(html), relative(WEB, file) + " has an inline event handler");
    assert.ok(!/\sstyle\s*=/i.test(html), relative(WEB, file) + " has a style attribute");
    assert.ok(!/(src|href)\s*=\s*["']?(https?:)?\/\//i.test(html), relative(WEB, file) + " loads from another origin");
  }
});

test("h() and s() make text nodes, refuse string handlers and drop unsafe URLs", () => {
  reset();
  const el = mount(h("div", { title: PAYLOADS[3] }, PAYLOADS[0], [PAYLOADS[1], null, false, 0]));
  assert.equal(el.children.length, 0, "strings become text, never elements");
  assert.equal(el.textContent, PAYLOADS[0] + PAYLOADS[1] + "0");
  assert.equal(el.getAttribute("title"), PAYLOADS[3], "an attribute value is just a value");
  for (const bad of ["javascript:alert(1)", " JaVaScRiPt:alert(1)", "java\tscript:alert(1)", "data:text/html,x", "vbscript:x", "//example.com/x"]) {
    assert.equal(h("a", { href: bad }, "x").hasAttribute("href"), false, bad);
    assert.equal(h("form", { action: bad }).hasAttribute("action"), false, bad);
    assert.equal(s("a", { "xlink:href": bad }).hasAttribute("xlink:href"), false, bad);
  }
  assert.equal(h("a", { href: "#/search?q=x" }).getAttribute("href"), "#/search?q=x");
  assert.throws(() => h("div", { onclick: "alert(1)" }), /Event handlers must be functions/);
  assert.throws(() => h("div", { onClick: "alert(1)" }), /Event handlers must be functions/);
  assert.throws(() => s("svg", { onload: "alert(1)" }), /Event handlers must be functions/);
  assertInert("h");
});

test("every component shows hostile strings as text", async () => {
  for (const payload of PAYLOADS) {
    reset();
    const rows = [{ id: payload, name: payload, n: 1 }, { id: "b", name: { nested: payload }, n: 2 }];
    const parts = [
      C.button({ label: payload, title: payload }),
      C.button({ label: "link", href: payload }),
      C.iconButton({ icon: "refresh", label: payload }),
      C.segmented({ label: payload, value: payload, options: [{ value: payload, label: payload }, { value: "b", label: "B" }] }),
      C.input({ label: payload, name: "x", value: payload, hint: payload, placeholder: payload, error: payload }),
      C.textarea({ label: payload, name: "t", value: payload }),
      C.select({ label: payload, name: "s", value: payload, options: [{ value: payload, label: payload }, payload + "2"] }),
      C.checkbox({ label: payload, name: "c", hint: payload }),
      C.combobox({ label: payload, options: [{ value: payload, label: payload, hint: payload }], onSelect() {} }),
      C.tabs({ label: payload, active: "a", tabs: [{ id: "a", label: payload, render: () => h("p", null, payload) }, { id: "b", label: "B", count: 3, render: () => h("p", null, "b") }] }),
      C.table({ label: payload, columns: [{ key: "name", label: payload, sortable: true }, { key: "n", label: "N", render: () => payload }], rows, rowKey: "id", onRowClick() {} }),
      C.columnPicker({ columns: [{ key: payload, label: payload }, { key: "b", label: "B" }], visible: [payload], onChange() {} }),
      C.badge(payload, { tone: "info" }),
      C.severityPill(payload),
      C.statusDot(payload, { label: payload }),
      C.chip(payload, { onRemove() {} }),
      C.emptyState({ title: payload, body: payload, action: { label: payload, href: payload }, secondary: { label: payload, onClick() {} } }),
      C.errorPanel({ what: payload, error: Object.assign(new Error(payload), { code: payload, status: 500, details: { fix: payload } }), onRetry() {}, action: { label: payload, href: payload } }),
      C.notice(payload, { tone: "warn", action: { label: payload, href: payload } }),
      C.copyButton(payload, { label: payload }),
      C.codeBlock(payload, { label: payload }),
      C.jsonTree({ [payload]: payload, list: [payload, { [payload]: [payload] }] }, { expandDepth: 5, onValueClick() {}, label: payload }),
      C.kvList([{ key: payload, value: payload }, { key: "link", value: payload, href: payload }, { key: "copy", value: payload, mono: true, copy: true }]),
      C.stepper({ steps: [{ id: "a", label: payload }, { id: "b", label: "B" }], current: "a" }),
      C.pagination({ page: 1, pageSize: 50, total: 120, onChange() {} }),
      C.queryEditor({ value: "eventName=" + JSON.stringify(payload) + " | stats count() by x", label: payload, onChange() {}, onRun() {} }),
      C.statTile({ label: payload, value: payload, hint: payload }),
      C.topN({ label: payload, items: [{ label: payload, value: 4, href: payload }, { label: "b", value: 2, href: "#/entities/user/b" }] }),
      C.heatGrid({ rows: [payload], cols: [payload, "01"], values: [[4, 0]], label: payload }),
      C.sparkline([1, 4, 2], { label: payload }),
    ];
    const stacked = C.stackedBars({ categories: [payload, "Tue"], series: [{ name: payload, values: [3, 5] }, { name: "b", values: [1, 2] }], label: payload });
    const line = C.timeChart({ series: [{ name: payload, points: [[Date.UTC(2026, 11, 24, 9), 3], [Date.UTC(2026, 11, 24, 10), 9]] }, { name: "p50", points: [[Date.UTC(2026, 11, 24, 9), 1], [Date.UTC(2026, 11, 24, 10), 2]] }], label: payload });
    parts.push(C.chartFrame({ title: payload, subtitle: payload, chart: stacked, legend: stacked.legendItems(), tableData: stacked.tableData() }));
    parts.push(C.chartFrame({ title: payload, chart: line, legend: line.legendItems(), tableData: line.tableData() }));
    for (const part of parts) mount(part);

    const toasts = [C.toast(payload, { timeout: 0 }), C.toast(payload, { kind: "error", action: { label: payload, onClick() {} } })];
    const modal = C.modal({ title: payload, body: h("p", null, payload), footer: [C.button({ label: payload })] });
    const drawer = C.drawer({ title: payload, body: C.jsonTree(HOSTILE_EVENT, { expandDepth: 4 }) });
    const typed = C.confirmByTyping({ title: payload, body: payload, expected: payload, actionLabel: payload, onConfirm: async () => {} });
    const anchor = mount(C.button({ label: "menu" }));
    C.menuButton(anchor, () => [{ heading: payload }, { label: payload, onSelect() {} }, "divider", { label: payload, href: payload }]);
    anchor.click();
    const tipped = mount(C.tooltip(C.button({ label: "tip" }), payload));
    tipped.focus();
    await tick(5);

    assertInert("components with " + payload);
    assert.ok(textOf(document.body).includes(payload), "the text is shown, not dropped: " + payload);
    for (const t of toasts) t.dismiss();
    typed.close();
    drawer.close();
    modal.close();
  }
});

test("a hostile event is inert in the JSON tree, the table and the detail drawer", async () => {
  reset();
  const { openEventDetail } = await import(join(WEB, "pages", "search", "detail.js"));
  const tree = mount(C.jsonTree(HOSTILE_EVENT, { expandDepth: 0, onValueClick() {} }));
  tree.expandAll();
  const columns = Object.keys(HOSTILE_EVENT).map((key) => ({ key, label: key, sortable: true }));
  mount(C.table({ label: "Events", columns, rows: [HOSTILE_EVENT, HOSTILE_EVENT], onRowClick() {} }));
  const api = { getQueryContext: async () => ({ events: [HOSTILE_EVENT, Object.assign({}, HOSTILE_EVENT, { _id: "other" })] }), cancel() {} };
  const opened = [];
  const panel = openEventDetail({ event: HOSTILE_EVENT, api, onInclude() {}, onExclude() {}, onToggleColumn() {}, isColumn: () => false, onPivot() {}, onOpenEvent: (e) => opened.push(e) });
  for (const tab of panel.querySelectorAll('[role="tab"]')) {
    tab.click();
    await tick(2);
    assertInert("detail tab " + textOf(tab));
  }
  const pivot = panel.querySelectorAll(".search-pivots button")[0];
  assert.ok(pivot, "the event offers a pivot");
  pivot.click();
  await tick(10);
  assert.ok(panel.querySelector(".search-context-list"), "surrounding events are listed");
  assertInert("event detail");
  const all = textOf(document.body);
  assert.ok(all.includes("<script>alert(1)</script>"));
  assert.ok(all.includes("<img src=x onerror=alert(1)>"));
  assert.ok(all.includes("javascript:alert(1)"));
  // The one real web link is offered as a link that cannot reach back to this page.
  const links = allElements(document.body).filter((el) => el.localName === "a" && /^https?:/.test(el.getAttribute("href") || ""));
  assert.ok(links.length >= 1);
  for (const link of links) assert.equal(link.getAttribute("rel"), "noopener noreferrer nofollow");
  panel.close();
});

test("the Search page stays inert with hostile events, fields, suggestions and errors", async () => {
  reset();
  const search = await import(join(WEB, "pages", "search", "index.js"));
  const events = [HOSTILE_EVENT].concat(fixture("_events.json").slice(0, 40).map((e) => poison(e, PAYLOADS[1], new Set(["_id", "_index"]))));
  const stage = poison(fixture("POST_v1_query.json"), PAYLOADS[0]);
  const meta = Object.assign({}, fixture("POST_v1_query.json").meta, { notes: [PAYLOADS[0], PAYLOADS[1]] });
  let fail = false;
  const api = await fixtureApi({
    runQuery: async (body) => {
      if (fail) throw Object.assign(new Error(PAYLOADS[1]), { code: "invalid_query", position: 2, status: 400 });
      return body.query.includes("|") ? stage : { columns: null, rows: null, events, meta };
    },
    suggestQuery: async () => ({ context: "field", replace: { start: 0, end: 1 }, items: PAYLOADS.map((p) => ({ text: p, kind: "field", detail: p, insert: p })) }),
    listIndexFields: async () => poison(fixture("GET_v1_indexes_NAME_fields.json"), PAYLOADS[3]),
    getQueryContext: async () => ({ events }),
  });
  const ctx = await makeCtx({ api, path: "/search", query: { q: "" } });
  const page = search.render(ctx);
  mount(page.el);
  await tick(30);
  assert.ok(page.el.querySelector("tr[data-index]"), "events are listed");
  assertInert("search: table");

  for (const toggle of page.el.querySelectorAll(".search-field-toggle").slice(0, 12)) toggle.click();
  assertInert("search: field sidebar");

  page.el.querySelector("tr[data-index]").click();
  await tick(10);
  assert.ok(document.getElementById("overlays").querySelector(".drawer"), "the detail drawer opened");
  assertInert("search: drawer");
  document.getElementById("overlays").querySelector(".drawer").close();

  findByText(page.el, "JSON", "button").click();
  await tick(10);
  assert.ok(page.el.querySelector(".search-json-list"), "the JSON view is shown");
  assertInert("search: JSON view");

  const area = page.el.querySelector("textarea");
  area.value = "e";
  area.selectionStart = area.selectionEnd = 1;
  fire(area, "input");
  await tick(400);
  assertInert("search: suggestions");

  area.value = "a | stats count() by x";
  fire(area, "input");
  fire(area, "keydown", { key: "Enter", metaKey: true, ctrlKey: true });
  await tick(30);
  assertInert("search: stage result");

  fail = true;
  fire(area, "keydown", { key: "Enter", metaKey: true, ctrlKey: true });
  await tick(30);
  assert.ok(textOf(page.el).includes(PAYLOADS[1]), "the server's error message is shown as text");
  assertInert("search: error");
  page.destroy();
});

test("Home stays inert when every string in the response is hostile", async () => {
  const home = await import(join(WEB, "pages", "home", "index.js"));
  for (const payload of PAYLOADS) {
    reset();
    const data = poison(fixture("GET_v1_home.json"), payload, new Set(["panels"]));
    data.panels = fixture("GET_v1_home.json").panels.concat(["connections", payload]);
    const ctx = await makeCtx({ api: { getHome: async () => data } });
    const page = home.render(ctx);
    mount(page.el);
    await tick(20);
    assert.ok(page.el.querySelectorAll("section").length >= 6, "the panels rendered with " + payload);
    assertInert("home with " + payload);
    assert.ok(textOf(page.el).includes(payload));
    page.destroy();
  }
});

test("the component gallery renders its hostile sample as text", async () => {
  reset();
  const gallery = await import(join(WEB, "pages", "dev", "components.js"));
  const out = gallery.render();
  mount(out.el || out);
  await tick(20);
  assertInert("gallery");
  const all = textOf(document.body);
  assert.ok(all.includes("<script>alert('xss')</script>"));
  assert.ok(all.includes("<img src=x onerror=alert(1)>"));
  assert.ok(Object.isFrozen(gallery.HOSTILE_EVENT));
});
