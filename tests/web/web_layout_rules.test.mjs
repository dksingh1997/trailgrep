// Rules that keep a class of visual bug from coming back: the column people read takes
// the spare room and a list never needs more than its page has; a name is not cut while
// half the row is a bar; things in a row do not touch; a size is never "0.00 GB"; help
// text does not end in two full stops or send a person to an API route.
//
// There is no layout engine here, so widths are checked as the table declares them
// (its fixed columns plus the least its flexible column may be) and CSS as it is written.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { installDom, textOf, tick, findByText } from "./fakedom.mjs";
import { WEB, fixture, makeCtx, a11yProblems } from "./helpers.mjs";

const { document } = installDom();
const C = await import(join(WEB, "components", "index.js"));
const tableLib = await import(join(WEB, "components", "table.js"));
const format = await import(join(WEB, "lib", "format.js"));
const css = (name) => readFileSync(join(WEB, "styles", name), "utf8");
const rule = (sheet, selector) => {
  const at = sheet.indexOf("\n" + selector + " {");
  return at < 0 ? "" : sheet.slice(at, sheet.indexOf("}", at));
};

function reset() {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
}

function mount(node) {
  reset();
  document.getElementById("app").appendChild(node);
  return node;
}

test("a list gives its flexible column the spare room and knows the least width it needs", () => {
  const columns = [
    { key: "pick", label: "Select", labelHidden: true, width: 40, render: () => "" },
    { key: "severity", label: "Severity", width: 100 },
    { key: "title", label: "Alert", primary: true, minWidth: 200 },
    { key: "rule", label: "Rule", width: 140, optional: 1 },
    { key: "assignee", label: "Assignee", width: 104, optional: 2 },
    { key: "count", label: "Events", width: 64, align: "right" },
  ];
  assert.equal(tableLib.tableWidth(columns), 40 + 100 + 200 + 140 + 104 + 64);
  assert.equal(tableLib.tableWidth([{ key: "a", label: "A" }, { key: "b", label: "B", width: 90 }]), 0, "no primary column: the columns share the room");
  // Optional columns leave lowest number first, and only as many as needed.
  assert.deepEqual(tableLib.fitColumns(columns, 648).map((c) => c.key), ["pick", "severity", "title", "rule", "assignee", "count"]);
  assert.deepEqual(tableLib.fitColumns(columns, 600).map((c) => c.key), ["pick", "severity", "title", "assignee", "count"]);
  assert.deepEqual(tableLib.fitColumns(columns, 420).map((c) => c.key), ["pick", "severity", "title", "count"]);
  assert.deepEqual(tableLib.fitColumns(columns, 0).map((c) => c.key).length, 6, "not in the page yet: every column");

  const wrap = mount(C.table({ label: "Alerts", columns, rows: [{ severity: "high", title: "Root login from a new country", rule: "Root login", assignee: "ann", count: 3 }], virtual: false }));
  const table = wrap.querySelector("table");
  const cols = wrap.querySelectorAll("col");
  assert.equal(cols.length, 6);
  assert.equal(cols[2].style.getPropertyValue("width"), "", "the flexible column has no fixed width: it takes what is left");
  assert.deepEqual([0, 1, 3, 4, 5].map((i) => cols[i].style.getPropertyValue("width")), ["40px", "100px", "140px", "104px", "64px"]);
  assert.equal(table.style.getPropertyValue("min-width"), "648px");
  assert.equal(table.dataset.minWidth, "648");
  assert.equal(table.dataset.leastWidth, "404");
  // The checkbox column's header is for screen readers only: nothing to cut off.
  const first = wrap.querySelector("th");
  assert.equal(first.querySelector(".truncate"), null);
  assert.equal(textOf(first.querySelector(".sr-only")), "Select");
  // A narrower box: columns leave, the rest still add up to no more than the box.
  assert.equal(wrap.fit(520), 404 + 104);
  assert.deepEqual(wrap.querySelectorAll("th").map((th) => textOf(th)), ["Select", "Severity", "Alert", "Assignee", "Events"]);
  assert.equal(wrap.querySelectorAll("tbody td").length, 5);
  assert.equal(wrap.fit(0), 648);
  assert.equal(wrap.querySelectorAll("th").length, 6);
  assert.deepEqual(a11yProblems(document), []);

  // The page's lists are laid out fixed and full width, so the least width is the only
  // thing that can make one wider than its box.
  assert.match(rule(css("data.css"), ".table"), /table-layout: fixed/);
  assert.match(rule(css("data.css"), ".table"), /width: 100%/);
});

test("ranked bars give the name the room it needs; an address is never cut", () => {
  const bars = mount(C.topN({ label: "IP addresses by alerts", full: true, items: [{ label: "203.0.113.200", value: 12, href: "#/entities/ip/203.0.113.200" }, { label: "2001:db8:85a3:8d3:1319:8a2e:370:7348", value: 2 }] }));
  assert.ok(bars.classList.contains("topn-full"));
  const labels = bars.querySelectorAll(".topn-label");
  assert.deepEqual(labels.map((label) => [textOf(label), label.getAttribute("title")]), [["203.0.113.200", "203.0.113.200"], ["2001:db8:85a3:8d3:1319:8a2e:370:7348", "2001:db8:85a3:8d3:1319:8a2e:370:7348"]]);
  const long = "maya.patel.with.a.very.long.mailbox.name.that.goes.on.and.on.and.on.for.a.while@example.com";
  const names = mount(C.topN({ label: "Users", items: [{ label: long, value: 4 }] }));
  assert.equal(names.querySelector(".topn-label").getAttribute("title"), long, "the whole name is in the title");
  const sheet = css("charts.css");
  // One grid for the list: the name column is as wide as the longest name, not a fixed
  // share of the row, and the bar takes what is left.
  assert.match(rule(sheet, ".topn"), /grid-template-columns: minmax\(0, max-content\) minmax\(2rem, 1fr\) max-content/);
  assert.match(rule(sheet, ".topn-full"), /grid-template-columns: max-content /);
  assert.match(rule(sheet, ".topn-row"), /grid-template-columns: subgrid/);
  assert.match(rule(sheet, ".topn-full .topn-label"), /overflow: visible/);
});

test("Home: every row of Needs attention has the same four cells, and they share one grid", async () => {
  const panels = await import(join(WEB, "pages", "home", "panels.js"));
  const ctx = await makeCtx({});
  const card = mount(panels.needsAttention({ items: [
    { severity: "critical", title: "A source stopped", detail: "No events for 3 hours", since: "2026-12-24T09:00:00Z", link: { path: "/connections" }, action: "Open connections" },
    { severity: "warning", title: "A rule has errors" },
    { severity: "info", title: "Trial ends soon", since: "2026-12-30T00:00:00Z", link: { path: "/settings/usage" } },
  ] }, ctx));
  const rows = card.querySelectorAll(".home-attention-row");
  assert.equal(rows.length, 3);
  for (const row of rows) assert.deepEqual(row.children.map((cell) => cell.className.split(" ")[0]), ["home-attention-status", "home-attention-text", "home-attention-age", "home-attention-action"]);
  const sheet = css("pages.css");
  const list = sheet.slice(sheet.indexOf(".home-attention,\n.home-connections {"));
  assert.match(list.slice(0, list.indexOf("}")), /grid-template-columns: max-content minmax\(0, 1fr\) max-content max-content/);
  const row = sheet.slice(sheet.indexOf(".home-attention-row,\n.home-connection {"));
  assert.match(row.slice(0, row.indexOf("}")), /grid-template-columns: subgrid/);
  // The mark of a critical row is drawn beside it, not by shifting its cells.
  assert.doesNotMatch(rule(sheet, ".home-attention-critical"), /padding-left|margin-left|border-left/);
  assert.deepEqual(a11yProblems(document), []);
});

test("things in a row do not touch: the helpers are rows by themselves", () => {
  const base = css("base.css");
  const at = base.indexOf(".row,\n.row-wrap,\n.row-between {");
  assert.ok(at > 0, "row, row-wrap and row-between share the flex rule");
  const shared = base.slice(at, base.indexOf("}", at));
  assert.match(shared, /display: flex/);
  assert.match(shared, /gap: var\(--s-2\)/);
});

test("a size is shown in the unit that fits it, never as 0.00 GB", () => {
  assert.equal(format.formatSize(0.0004), "400 KB");
  assert.equal(format.formatSize(0.0123), "12.3 MB");
  assert.equal(format.formatSize(0.5), "500 MB");
  assert.equal(format.formatSize(1.5), "1.50 GB");
  assert.equal(format.formatSize(189.55), "190 GB");
  assert.equal(format.formatSize(0), "0 B");
  assert.equal(format.formatSize(null), "\u2013");
  for (const gb of [0.000001, 0.0004, 0.004, 0.04, 0.4, 4, 40, 400, 4000]) {
    const text = format.formatSize(gb);
    assert.doesNotMatch(text, /^0(\.0+)? /, gb + " GB reads " + text);
    assert.ok(text.replace(/[^0-9]/g, "").replace(/^0+/, "").length <= 4, text + " has two or three significant digits");
  }
});

test("connections: a small day's volume is not 0.00 GB, and the name column is the flexible one", async () => {
  const page = await import(join(WEB, "pages", "connections", "index.js"));
  const data = fixture("GET_v1_connections.json");
  const ctx = await makeCtx({ api: { listConnections: async () => data }, path: "/connections", query: {} });
  const out = page.render(ctx);
  mount(out.el || out);
  await tick(8);
  const table = document.querySelector('table[aria-label="Connections"]');
  assert.ok(table, "the list of connections");
  assert.doesNotMatch(textOf(table), /\b0\.00 GB\b/);
  assert.ok(Number(table.dataset.minWidth) <= 999, "fits beside the navigation at 1280 pixels");
  assert.ok(Number(table.dataset.leastWidth) <= 895, "fits at 1000 pixels once the optional column has left");
  const heads = table.querySelectorAll("th").map((th) => textOf(th));
  assert.equal(heads[0], "Name");
  assert.equal(table.querySelectorAll("col")[0].style.getPropertyValue("width"), "");
  const link = table.querySelector("tbody a");
  assert.equal(link.getAttribute("title"), textOf(link), "a long name is whole in the title");
});

test("the wizard's help: one full stop, no API route, the next step by its name", async () => {
  const ui = await import(join(WEB, "pages", "connections", "ui.js"));
  const sources = fixture("GET_v1_sources.json").items;
  let seen = 0;
  for (const source of sources) {
    for (const method of source.methods || []) {
      for (const field of method.fields || []) {
        const help = ui.fieldHelp(field);
        if (!help) continue;
        seen += 1;
        assert.doesNotMatch(help, /\.\./, source.id + " " + field.name + ": " + help);
        assert.doesNotMatch(help, /\/v1\//, source.id + " " + field.name + " names an API route: " + help);
        assert.doesNotMatch(help, /`/, "no code marks in help text");
        assert.match(help, /[.!?]$/, help);
      }
    }
  }
  assert.ok(seen > 100, "the catalogue's fields were read");
  assert.equal(
    ui.fieldHelp({ hint: "Only keys under this prefix are read.", where: "AWS console: S3 > the bucket. POST /v1/connections/discover lists the prefixes and what each holds." }),
    "Only keys under this prefix are read. AWS console: S3 > the bucket. Discover, the next step, lists the prefixes and what each holds.",
  );
  assert.equal(ui.fieldHelp({ hint: "Generated by Trailgrep.", where: "Generated by Trailgrep: POST /v1/storage-accounts/link returns it. Do not invent one." }), "Generated by Trailgrep. Generated by Trailgrep. Do not invent one.");
  assert.equal(ui.fieldHelp({ hint: "For example us-east-1", where: "AWS console: S3 > Buckets." }), "For example us-east-1. AWS console: S3 > Buckets.");
  assert.equal(ui.fieldHelp({}), null);
  const sheet = css("pages-connections.css");
  assert.match(rule(sheet, ".conn-step-body .field,\n.conn-step-body .field-secret"), /max-width: 32\.5rem/);
  assert.match(sheet, /\.conn-needs,\n\.conn-assumptions \{[^}]*list-style: disc/);
});

test("the header's health mark leads to Health and says why it is not healthy", async () => {
  const { createShell } = await import(join(WEB, "shell", "shell.js"));
  const { store } = await import(join(WEB, "lib", "state.js"));
  const ctx = await makeCtx({});
  store.set("me", fixture("GET_v1_me.json"));
  store.set("health", null);
  const router = { href: (path) => "#" + path, navigate() {}, current: () => ({ path: "/", query: {} }) };
  const shell = createShell({ router, api: ctx.api, onSignOut() {} });
  mount(shell.el);
  store.set("health", { status: "degraded", summary: "1 source is quiet, 1 alert destination is failing", fix: "Open the source to see when it last delivered." });
  const link = document.querySelector(".health-link");
  assert.equal(link.getAttribute("href"), "#/settings/health");
  assert.equal(textOf(link.querySelector(".health-word")), "Degraded");
  assert.equal(link.dataset.tip, "1 source is quiet, 1 alert destination is failing. Open the source to see when it last delivered.");
  assert.equal(link.getAttribute("aria-label"), "System health: Degraded. 1 source is quiet, 1 alert destination is failing. Open the source to see when it last delivered. Open Health.");
  assert.ok(link.classList.contains("is-trouble"));
  store.set("health", { status: "ok", summary: "All systems normal" });
  assert.equal(document.querySelector(".health-link").dataset.tip, "All systems normal.");
  assert.equal(document.querySelector(".health-link").classList.contains("is-trouble"), false);
  // The tip is shown by CSS on hover and on keyboard focus.
  assert.match(css("layout.css"), /\.health-link\[data-tip\]:hover::after,\n\.health-link\[data-tip\]:focus-visible::after \{\n  content: attr\(data-tip\);/);
  shell.destroy();
  store.set("health", null);
});

test("Home's activity link opens that entry in the audit log", async () => {
  const audit = await import(join(WEB, "pages", "settings", "audit.js"));
  const entry = { id: "aud_7", at: "2026-12-24T10:00:00Z", actor: "ann@example.com", actor_kind: "user", action: "rule.update", target: "Root login", target_kind: "rule", outcome: "success", summary: "ann@example.com did rule.update on Root login", request_id: "req_7" };
  const asked = [];
  const ctx = await makeCtx({ api: { getAudit: async (query) => (asked.push(query), { items: [entry, Object.assign({}, entry, { id: "aud_8" })], truncated: false }) }, path: "/settings/audit", query: { entry: "aud_7", action: "rule.update", actor: "ann@example.com" } });
  const out = audit.render(ctx);
  mount(out.el || out);
  await tick(8);
  assert.equal(asked[0].action, "rule.update");
  assert.equal(asked[0].actor, "ann@example.com");
  assert.equal(asked[0].entry, undefined, "the entry is the page's own business, not a filter of the route");
  const drawer = document.getElementById("overlays").querySelector(".drawer");
  assert.ok(drawer, "the entry's detail opens");
  assert.match(textOf(drawer), /ann@example\.com did rule\.update on Root login/);
  assert.equal(findByText(drawer, "req_7") !== null, true);
  assert.deepEqual(a11yProblems(document), []);
});

// --- Alignment rules: boxes in a row end on one line, numbers in a row stand on one
// line, a filter bar starts its labels on one line, and card grids share one gutter.

test("cards in one row share a height, the tiles of a card share their rows, card grids one gutter", () => {
  const pages = css("pages.css");
  // Two cards side by side end on one line.
  assert.match(rule(pages, ".home-grid"), /align-items: stretch/);
  // The tiles of a card borrow one set of rows, so a label that needs two lines moves
  // every number down with it, and the last row is the one that grows.
  const start = pages.indexOf("@supports (grid-template-rows: subgrid)");
  assert.ok(start > 0, "the tiles' shared rows are behind a check for subgrid");
  const shared = pages.slice(start, pages.indexOf("\n}\n", start));
  assert.match(shared, /\.home-tiles \{[^}]*grid-template-rows: auto auto 1fr/);
  assert.match(shared, /\.home-tiles > \.stat \{[^}]*grid-row: span 3;[^}]*grid-template-rows: subgrid/);
  assert.match(shared, /\.home-tiles > \.stat > \.stat-label \{[^}]*align-self: end/);
  // One gutter for every grid of cards.
  assert.match(rule(pages, ".home-grid"), /gap: var\(--s-4\)/);
  assert.match(rule(css("pages-settings.css"), ".settings-cards,\n.settings-gallery"), /gap: var\(--s-4\)/);
  assert.match(rule(css("pages-reports.css"), ".compliance-packs"), /gap: var\(--s-4\)/);
  // Blocks of the Account page are parted like the blocks of every other page.
  assert.match(rule(pages, ".account-page .alerts-kit-section + .alerts-kit-section"), /margin-top: 0/);
});

test("a filter bar starts every label and every input on one line", () => {
  const entities = css("pages-entities.css");
  // Help under the first input does not push the other fields down: the row is laid
  // from the top, and a control without a label drops by one label.
  assert.match(rule(entities, ".entities-search"), /align-items: flex-start/);
  assert.match(rule(entities, ".entities-search"), /--label-drop: calc\(var\(--fs-sm\) \* 1\.45 \+ var\(--s-1\)\)/);
  assert.match(rule(entities, ".entities-search > .btn"), /margin-top: var\(--label-drop\)/);
  assert.match(rule(entities, ".entities-search > .field:has(> .check:first-child)"), /margin-top: calc\(var\(--label-drop\) \+ /);
  // A bar with nothing in it takes no room, so the list is not pushed down by a gap.
  assert.match(rule(entities, ".entities-notes-bar:empty"), /display: none/);
  // Alerts: the status switch has its own line, so no filter is left alone under it.
  assert.match(rule(css("pages-alerts.css"), ".alerts-filter-status"), /flex: 0 0 100%/);
  // The page starts at one distance under a row of tabs on every page.
  assert.doesNotMatch(rule(css("pages-library.css"), ".library-nav"), /margin-bottom: var\(/);
});

test("words are not cut where there is room: the query example, headings of a list, pills", () => {
  const data = css("data.css");
  // The example in the empty query box stays on its one line.
  assert.match(rule(data, ".qe-input::placeholder"), /white-space: nowrap;\n  overflow: hidden;\n  text-overflow: ellipsis/);
  // A pill stays in its cell, and a narrow first column keeps the inset of every table.
  assert.match(rule(data, ".table td > .badge"), /max-width: 100%;\n  overflow: hidden/);
  assert.match(rule(data, ".table .table-narrow:first-child:not(:has(input))"), /padding-left: var\(--s-4\)/);
  // A fixed column is at least as wide as its heading: 8px a letter is generous for
  // the headings, and a cell spends 24px on its two insets.
  const source = readFileSync(join(WEB, "pages", "library", "queries.js"), "utf8");
  const fixed = [...source.matchAll(/label: "([^"]+)", (?:optional: \d, )?width: (\d+)/g)];
  assert.ok(fixed.length >= 6, "the saved queries list declares its fixed columns");
  for (const [, label, width] of fixed) assert.ok(Number(width) >= label.length * 8 + 24, label + " is cut in a column of " + width + "px");
});

test("the sign-in art follows the theme and the tab icon has the dark colours of the mark", () => {
  const tokens = css("tokens.css");
  assert.match(tokens, /--art-filter: none;\n  --art-blend: normal;\n  --art-opacity: 1;/);
  assert.equal((tokens.match(/--art-filter: invert\(1\) hue-rotate\(180deg\) brightness\(0\.9\);\n\s+--art-blend: screen;\n\s+--art-opacity: 0\.8;/g) || []).length, 2, "both copies of the dark theme");
  const art = css("pages.css").split(".auth-brand::before {", 2)[1].split("}", 1)[0];
  assert.match(art, /filter: var\(--art-filter\);\n  mix-blend-mode: var\(--art-blend\);\n  opacity: var\(--art-opacity\);/);
  const favicon = readFileSync(join(WEB, "favicon.svg"), "utf8");
  const dark = favicon.split("@media (prefers-color-scheme: dark)", 2)[1] || "";
  for (const part of ["logo-wing", "logo-body", "logo-eye"]) assert.match(dark.split("</style>", 1)[0], new RegExp("\\." + part + " \\{ fill: #[0-9a-f]{6} \\}"));
});
