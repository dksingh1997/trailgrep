// pages/search: the event detail drawer and its pivots, the table and JSON views, the
// column choices, and the Actions menu (save, share, export, create rule, add to
// dashboard) for each role.

import test from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, tick, fire, type, findByText } from "./fakedom.mjs";
import { join } from "node:path";
import { WEB, fixture, a11yProblems } from "./helpers.mjs";
import { EVENTS, backend, matchEvents, openSearch } from "./searchkit.mjs";

const { document, clipboard } = installDom();
const ME = fixture("_me.json");
const drawer = (s) => s.overlays().querySelector(".drawer");
const menu = (s) => {
  findByText(s.el, "Actions", "button").click();
  return s.overlays().querySelectorAll('[role="menuitem"]');
};
const choose = (s, label) => menu(s).find((item) => textOf(item) === label).click();

test("a row opens the detail drawer; pivots load surrounding events and open them in search", async () => {
  const s = await openSearch(document);
  await tick(10);
  const first = EVENTS[0];
  s.rows()[0].click();
  const panel = drawer(s);
  assert.equal(textOf(panel.querySelector("h2")), "AssumeRole by alice from 198.51.100.14");
  assert.equal(s.lastPatch().patch.event, first._id, "the open event is in the URL");
  assert.equal(s.lastPatch().push, false);
  assert.match(textOf(panel), /Source type\s*aws:cloudtrail/);
  assert.match(textOf(panel), /Event ID\s*3244f58d4a176445/);
  assert.deepEqual(panel.querySelectorAll('[role="tab"]').map((t) => textOf(t)), ["Fields", "JSON", "Raw"]);
  const fieldNames = panel.querySelectorAll(".search-detail-field").map((th) => textOf(th));
  assert.ok(fieldNames.includes("userIdentity.userName") && fieldNames.includes("ecs.source.ip"), "nested fields are listed by path");
  assert.deepEqual(a11yProblems(document), []);

  // Pivots: only the identities this event has.
  const pivots = panel.querySelectorAll(".search-pivots button").map((b) => textOf(b));
  assert.deepEqual(pivots, ["Around this user: alice", "Around this IP address: 198.51.100.14", "Around this access key: AKIAEXAMPLEA216D8EBA"]);
  findByText(panel, "Around this user: alice", "button").click();
  assert.ok(panel.querySelector('[aria-label="Loading surrounding events"]'));
  await tick(10);
  // An event carries no index (the server finds the event by its id), so none is sent.
  assert.equal(first._index, undefined);
  assert.deepEqual(s.lastCall("getQueryContext").args, [{ event_id: first._id, before: "300s", after: "300s", fields: "ecs.user.name" }, { cancelKey: "search-context" }]);
  const around = fixture("GET_v1_query_context.json");
  assert.ok(around.events.length >= 2 && around.truncated === false);
  assert.ok(textOf(panel.querySelector(".search-context-slot")).includes(around.events.length + " events in the window"));
  assert.equal(panel.querySelectorAll(".search-context-row").length, around.events.length);
  assert.doesNotMatch(textOf(panel), /Index\s*main/, "no Index row for an event that names none");

  // A wider window asks again for the same pivot.
  const windowSelect = panel.querySelector('select[name="window"]');
  windowSelect.value = "3600";
  fire(windowSelect, "change");
  await tick(10);
  assert.equal(s.lastCall("getQueryContext").args[0].before, "3600s");
  assert.equal(s.callsTo("getQueryContext").length, 2);

  // "Open these in search": the query becomes the pivot, the range the window.
  const runs = s.callsTo("runQuery").length;
  findByText(panel, "Open these in search", "button").click();
  assert.equal(drawer(s), null, "the drawer closed");
  assert.equal(s.area.value, "ecs.user.name=alice");
  assert.deepEqual(s.ctx.store.get("timeRange"), { start: "2026-12-24T10:41:48.661Z", end: "2026-12-24T12:41:48.661Z" });
  await tick(10);
  assert.equal(s.callsTo("runQuery").length, runs + 1, "one run for the new query and range together");
  assert.deepEqual(s.lastCall("runQuery").args[0], { limit: 200, query: "ecs.user.name=alice", start: "2026-12-24T10:41:48.661Z", end: "2026-12-24T12:41:48.661Z" });
  assert.equal(s.lastPatch().patch.event, null, "closing the drawer takes the event out of the URL");
  s.page.destroy();
});

test("the drawer's include and exclude close it and edit the query; a URL with an event reopens it", async () => {
  const target = EVENTS[3];
  const s = await openSearch(document, { query: { event: target._id } });
  await tick(10);
  const panel = drawer(s);
  assert.ok(panel, "the event named in the URL is opened once the result is in");
  assert.equal(textOf(panel.querySelector('[role="tabpanel"] caption')), "Fields of this event");
  assert.ok(s.el.querySelector("tr.is-selected") || s.rows().length > 0);

  const include = panel.querySelector('button[aria-label^="Include eventSource = "]');
  const value = include.getAttribute("aria-label").replace("Include eventSource = ", "");
  include.click();
  assert.equal(drawer(s), null);
  assert.equal(s.area.value, "eventSource=" + value);
  await tick(10);
  assert.equal(s.lastCall("runQuery").args[0].query, "eventSource=" + value);

  // Exclude from the JSON tab's sibling, the Fields table of another event.
  s.rows()[0].click();
  const again = drawer(s);
  again.querySelector('button[aria-label^="Exclude awsRegion = "]').click();
  assert.match(s.area.value, /^eventSource=\S+ awsRegion!=\S+$/);
  await tick(10);

  // The column button in the drawer adds the field as a column and stays open.
  s.rows()[0].click();
  const third = drawer(s);
  const column = third.querySelector('button[aria-label="Add column eventName"]');
  assert.equal(column.getAttribute("aria-pressed"), "false");
  column.click();
  assert.equal(column.getAttribute("aria-pressed"), "true");
  assert.ok(drawer(s), "choosing a column keeps the drawer open");
  assert.ok(s.el.querySelectorAll("thead th").map((th) => textOf(th)).includes("eventName"));
  assert.equal(s.lastPatch().patch.cols, "_time,_type,ecs.event.action,ecs.user.name,ecs.source.ip,ecs.event.outcome,eventName");

  // Raw and JSON tabs.
  const shownPanel = () => third.querySelectorAll('[role="tabpanel"]').filter((p) => !p.hidden);
  findByText(third, "Raw", "button").click();
  assert.equal(shownPanel().length, 1);
  assert.match(textOf(shownPanel()[0]), /"_id": "/);
  findByText(third, "JSON", "button").click();
  assert.ok(shownPanel()[0].querySelector('[role="tree"]'));
  assert.match(textOf(shownPanel()[0]), /Select a value to search for it\./);
  third.close();
  assert.equal(s.lastPatch().patch.event, null);

  // An event with nothing to pivot on says so.
  s.page.destroy();
  const bare = await openSearch(document, { api: backend({ runQuery: async () => ({ columns: null, rows: null, events: [{ _time: "2026-12-24T10:00:00Z", _type: "custom:app", _index: "main", _id: "e1", message: "started" }], meta: { exact: true, pushdown: true, matched: 1, scanned: 0, total_ms: 2 } }) }) });
  await tick(10);
  bare.rows()[0].click();
  assert.match(textOf(drawer(bare)), /This event names no user, IP address, host or access key to pivot on\./);
  drawer(bare).close();
  bare.page.destroy();
});

test("a failed surrounding-events call says why and can be retried", async () => {
  let fail = true;
  const s = await openSearch(document, { api: backend({ getQueryContext: async () => { if (fail) throw Object.assign(new Error("The index is busy."), { code: "timeout", status: 504 }); return { events: [EVENTS[0]] }; } }) });
  await tick(10);
  s.rows()[0].click();
  const panel = drawer(s);
  findByText(panel, "Around this IP address: 198.51.100.14", "button").click();
  await tick(10);
  const error = panel.querySelector(".error-panel");
  assert.match(textOf(error), /Could not load surrounding events.*The index is busy\. \(timeout, HTTP 504\).*Narrow the time range/);
  fail = false;
  findByText(error, "Retry", "button").click();
  await tick(10);
  assert.equal(panel.querySelector(".error-panel"), null);
  assert.match(textOf(panel.querySelector(".search-context-slot")), /No other events share this value in that window\. Try a wider window\./);
  assert.equal(s.lastCall("getQueryContext").args[0].fields, "ecs.source.ip");
  panel.close();
  s.page.destroy();
});

test("History lists the server's record of your queries; choosing one runs it over its range", async () => {
  const { historyFacts } = await import(join(WEB, "pages", "search", "history.js"));
  const NOW = Date.parse("2026-12-24T12:00:00Z");
  assert.equal(historyFacts({ range: { start: "-24h", end: "now" }, runs: 3, how: "export", matched: 435, ranAt: null }), "Last 24 hours \u00b7 run 3 times \u00b7 exported \u00b7 435 events");
  assert.equal(historyFacts({ range: null, runs: 1, how: "query", matched: null, ranAt: null }), "");
  assert.equal(historyFacts({ range: null, runs: 1, how: "job", matched: 1, ranAt: null }), "run as a job \u00b7 1 event");

  const items = [
    { id: "h1", query: "eventName=GetObject", start: "-7d", end: "now", ran_at: new Date(NOW - 300000).toISOString(), runs: 2, matched: 48, how: "query" },
    { id: "h2", query: "*", start: "-24h", end: "now", ran_at: new Date(NOW - 900000).toISOString(), runs: 1, matched: 200, how: "query" },
    { id: "h3", query: '<img src=x onerror="alert(1)">', start: "-24h", end: "now", runs: 1, matched: 0, how: "query" },
  ];
  let reply = async () => { throw Object.assign(new Error("The store is busy."), { code: "timeout", status: 504 }); };
  const s = await openSearch(document, { api: backend({ getQueryHistory: (...args) => reply(...args) }) });
  await tick(10);
  const open = () => { findByText(s.el, "History", "button").click(); return s.overlays().querySelector(".modal"); };

  // A failure says why and can be retried; an empty history says so.
  let dialog = open();
  await tick(10);
  assert.deepEqual(s.lastCall("getQueryHistory").args, [{ limit: 100 }, { cancelKey: "search-history" }]);
  assert.match(textOf(dialog.querySelector(".error-panel")), /Could not load your query history.*The store is busy\. \(timeout, HTTP 504\)/);
  reply = async () => ({ items: [], next: null });
  findByText(dialog, "Retry", "button").click();
  await tick(10);
  assert.equal(dialog.querySelector(".error-panel"), null);
  assert.ok(textOf(dialog).includes("No queries yet"));
  dialog.querySelector('button[aria-label="Close"]').click();
  assert.equal(s.overlays().querySelector(".modal"), null);

  // The rows are the server's, as text; the query that matched everything shows as *.
  reply = async () => ({ items, next: null });
  dialog = open();
  await tick(10);
  const picks = dialog.querySelectorAll(".search-history-pick");
  assert.deepEqual(picks.map((p) => textOf(p)), ["eventName=GetObject", "*", '<img src=x onerror="alert(1)">']);
  assert.equal(dialog.querySelector("img"), null, "query text is never markup");
  assert.ok(textOf(dialog.querySelectorAll(".search-history-facts")[0]).startsWith("Last 7 days \u00b7 run 2 times \u00b7 48 events"));
  assert.deepEqual(a11yProblems(document), []);

  // Same range as now: the query runs at once. Another range: the range changes and
  // the page's own listener runs it.
  const before = s.callsTo("runQuery").length;
  picks[1].click();
  await tick(10);
  assert.equal(s.overlays().querySelector(".modal"), null, "choosing closes the dialog");
  assert.equal(s.area.value, "", "* goes back as an empty editor");
  assert.equal(s.callsTo("runQuery").length, before + 1);
  assert.deepEqual([s.lastCall("runQuery").args[0].query, s.lastCall("runQuery").args[0].start], ["*", "-24h"]);

  dialog = open();
  await tick(10);
  dialog.querySelectorAll(".search-history-pick")[0].click();
  await tick(10);
  assert.equal(s.area.value, "eventName=GetObject");
  assert.deepEqual(s.ctx.store.get("timeRange"), { start: "-7d", end: "now" });
  s.page.destroy();
});

test("table and JSON views, sorting, and the column choices", async () => {
  const s = await openSearch(document, { query: { q: "eventName=GetObject" } });
  await tick(10);
  const total = matchEvents("eventName=GetObject").length;

  const view = s.el.querySelector('.segmented[aria-label="View"]');
  findByText(view, "JSON", "button").click();
  assert.equal(s.lastPatch().patch.view, "json");
  assert.equal(s.el.querySelectorAll(".search-json-event").length, Math.min(25, total), "JSON shows a page at a time");
  assert.equal(s.el.querySelector('.search-results-bar [aria-haspopup="dialog"]'), null, "no column picker in the JSON view");
  findByText(s.el, "Show " + Math.min(25, total - 25) + " more", "button").click();
  assert.equal(s.el.querySelectorAll(".search-json-event").length, Math.min(50, total));
  // A value in the tree is an include click.
  const leaf = s.el.querySelectorAll(".search-json-event button.json-value").find((b) => textOf(b) === '"aws:cloudtrail"');
  leaf.click();
  assert.equal(s.area.value, "eventName=GetObject _type=aws:cloudtrail", "clicking a value in the tree added it to the query");
  await tick(10);
  assert.ok(s.el.querySelector(".search-json-list"), "the JSON view survives a new result");
  findByText(s.el.querySelector(".search-json-event"), "Details", "button").click();
  assert.ok(drawer(s), "Details opens the drawer from the JSON view");
  drawer(s).close();

  findByText(s.el.querySelector('.segmented[aria-label="View"]'), "Table", "button").click();
  assert.equal(s.lastPatch().patch.view, null, "the default view is left out of the URL");
  assert.ok(s.rows().length > 0);
  assert.ok(s.el.querySelector('.search-results-bar [aria-haspopup="dialog"]'), "the table view has the column picker");

  // Sidebar: add and remove a column.
  findByText(s.field("awsRegion"), "Add as column", "button").click();
  assert.equal(s.el.querySelectorAll("thead th").map((th) => textOf(th)).slice(-1)[0], "awsRegion");
  assert.equal(s.lastPatch().patch.cols.split(",").slice(-1)[0], "awsRegion");
  findByText(s.field("awsRegion"), "Remove column", "button").click();
  assert.equal(s.lastPatch().patch.cols, null, "back to the defaults: nothing in the URL");

  // The picker in the toolbar offers every field seen; removing all falls back to the defaults.
  const picker = s.el.querySelector('.search-results-bar [aria-haspopup="dialog"]');
  picker.click();
  const panel = s.overlays().querySelector(".colpicker");
  const boxes = () => panel.querySelectorAll('input[type="checkbox"]');
  assert.ok(boxes().length > 20);
  assert.equal(boxes().filter((b) => b.checked).length, 6);
  for (const box of boxes().filter((b) => b.checked)) {
    box.checked = false;
    fire(box, "change");
  }
  assert.equal(s.el.querySelectorAll("thead th").length, 6, "a table with no columns is not offered");
  fire(panel, "keydown", { key: "Escape" });

  // Sorting a column reorders the loaded rows without asking the server.
  const runs = s.callsTo("runQuery").length;
  const header = s.el.querySelector("thead th button, thead th[aria-sort]");
  (header.localName === "button" ? header : header.querySelector("button") || header).click();
  assert.equal(s.callsTo("runQuery").length, runs);
  assert.deepEqual(a11yProblems(document), []);
  s.page.destroy();
});

test("Actions: save, share, export, create rule and add to dashboard", async () => {
  const s = await openSearch(document, { query: { q: "eventName=GetObject" } });
  await tick(10);
  assert.deepEqual(menu(s).map((item) => textOf(item)), ["Save query", "Share link", "Export as CSV", "Export as JSON lines", "Create rule from this query", "Add to dashboard"]);
  fire(document.body, "pointerdown");

  // Save: the name is required; the request carries the query and the range.
  choose(s, "Save query");
  let dialog = s.overlays().querySelector('[role="dialog"]');
  assert.match(textOf(dialog), /Save this query/);
  assert.match(textOf(dialog.querySelector("pre, code, .code")), /eventName=GetObject/);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(dialog), /This is required\.|Give the query a name\./);
  assert.equal(s.callsTo("createSavedQuery").length, 0);
  type(dialog.querySelector('input[name="name"]'), "  S3 reads  ");
  type(dialog.querySelector('textarea[name="description"]'), "Who reads objects");
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.deepEqual(s.lastCall("createSavedQuery").args, [{ name: "S3 reads", description: "Who reads objects", query: "eventName=GetObject", start: "-24h", end: "now", shared: true, tags: [] }]);
  assert.equal(s.overlays().querySelector('[role="dialog"]'), null, "the dialog closes when saved");
  assert.deepEqual(s.toasts(), ["Saved \u201cS3 reads\u201d"]);
  findByText(document.getElementById("toasts"), "Open Library", "button").click();
  assert.deepEqual(s.ctx.navigations.slice(-1)[0], { kind: "navigate", path: "/library", query: { tab: "queries" } });

  // Share: the link is this search; freezing pins the range; copy goes to the clipboard.
  choose(s, "Share link");
  dialog = s.overlays().querySelector('[role="dialog"]');
  const link = dialog.querySelector('input[name="link"]');
  assert.equal(link.value, "http://127.0.0.1:8290/#/search?q=eventName%3DGetObject&start=-24h&end=now");
  assert.equal(link.readOnly, true);
  const freeze = dialog.querySelector('input[name="freeze"]');
  freeze.checked = true;
  fire(freeze, "change");
  assert.match(link.value, /start=20\d\d-\d\d-\d\dT[\d%A.]+Z&end=20\d\d-/, "a frozen link carries absolute times");
  findByText(dialog, "Copy link", "button").click();
  await tick(5);
  assert.equal(clipboard.text, link.value);
  assert.ok(s.toasts().includes("Link copied"));
  findByText(dialog, "Close", "button").click();

  // Export: the server makes the file; CSV carries the chosen columns.
  choose(s, "Export as CSV");
  await tick(10);
  assert.deepEqual(s.lastCall("exportQuery").args, [{ query: "eventName=GetObject", start: "-24h", end: "now", format: "csv", columns: ["_time", "_type", "ecs.event.action", "ecs.user.name", "ecs.source.ip", "ecs.event.outcome"] }, { raw: "response", cancelKey: "search-export" }]);
  assert.ok(s.toasts().includes("Export downloaded"));
  choose(s, "Export as JSON lines");
  await tick(10);
  assert.deepEqual(s.lastCall("exportQuery").args[0], { query: "eventName=GetObject", start: "-24h", end: "now", format: "jsonl" });

  // Create rule: the rule editor opens with this query and range.
  choose(s, "Create rule from this query");
  assert.deepEqual(s.ctx.navigations.slice(-1)[0], { kind: "navigate", path: "/detections/new", query: { query: "eventName=GetObject", start: "-24h", end: "now", from: "search" } });

  // Add to dashboard: an existing one gets the panel appended below the others.
  choose(s, "Add to dashboard");
  dialog = s.overlays().querySelector('[role="dialog"]');
  assert.ok(dialog.querySelector('[aria-label="Loading dashboards"]'));
  await tick(10);
  // The list and the dashboard are what the server answered (GET /v1/dashboards and
  // GET /v1/dashboards/{id}); the whole dashboard goes back with one more panel.
  const listed = fixture("GET_v1_dashboards.json").items;
  const stored = fixture("GET_v1_dashboards_ID.json");
  assert.equal(listed[0].id, stored.id);
  assert.deepEqual(dialog.querySelectorAll('select[name="dashboard"] option').map((o) => textOf(o)), listed.map((d) => d.name).concat(["New dashboard\u2026"]));
  assert.equal(dialog.querySelector('input[name="title"]').value, "eventName=GetObject");
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.deepEqual(s.lastCall("getDashboard").args, [stored.id]);
  const [id, sent] = s.lastCall("updateDashboard").args;
  assert.equal(id, stored.id);
  assert.equal(sent.panels.length, stored.panels.length + 1);
  assert.equal(sent.panel_count, stored.panels.length + 1);
  assert.deepEqual(sent.panels.slice(0, -1), stored.panels, "the panels that were there are sent back unchanged");
  const below = Math.max(...stored.panels.map((p) => p.y + p.h));
  assert.deepEqual(sent.panels[sent.panels.length - 1], { title: "eventName=GetObject", query: "eventName=GetObject", chart: "table", x: 0, y: below, w: 6, h: 4, range: null });
  assert.equal(sent.name, stored.name);
  assert.ok(s.toasts().includes("Added to \u201c" + listed[0].name + "\u201d"));
  findByText(document.getElementById("toasts"), "Open dashboard", "button").click();
  assert.deepEqual(s.ctx.navigations.slice(-1)[0], { kind: "navigate", path: "/dashboards/" + stored.id, query: {} });

  // A new dashboard needs a name.
  choose(s, "Add to dashboard");
  await tick(10);
  dialog = s.overlays().querySelector('[role="dialog"]');
  const pick = dialog.querySelector('select[name="dashboard"]');
  pick.value = "__new__";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(dialog), /Name the new dashboard\./);
  type(dialog.querySelector('input[name="new_name"]'), "S3");
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.deepEqual(s.lastCall("createDashboard").args[0].name, "S3");
  assert.equal(s.lastCall("createDashboard").args[0].panels.length, 1);
  s.page.destroy();
});

test("an export says when the file is cut, and a download that broke off saves no file", async () => {
  const saved = [];
  const makeUrl = URL.createObjectURL;
  URL.createObjectURL = (blob) => {
    saved.push(blob);
    return "blob:test-" + saved.length;
  };
  try {
    const answers = [];
    const s = await openSearch(document, { api: backend({ exportQuery: async () => answers.shift()() }) });
    await tick(10);
    const file = "_time,eventName\r\n2026-12-24T11:41:48.661Z,AssumeRole\r\n2026-12-24T11:41:49.002Z,GetObject\r\n";
    const reply = (headers) => () => ({ text: file, header: (name) => (name in headers ? headers[name] : null) });
    const last = () => s.toasts().slice(-1)[0];

    // The server said the file holds every match.
    answers.push(reply({ "X-Trailgrep-More": "false", "X-Trailgrep-Row-Cap": "100000" }));
    choose(s, "Export as CSV");
    await tick(10);
    assert.equal(last(), "Export downloaded");
    assert.equal(saved.length, 1);

    // It said the file is cut: the file is saved, and the message says what it is.
    answers.push(reply({ "X-Trailgrep-More": "true", "X-Trailgrep-Row-Cap": "2", "X-Trailgrep-Note": "Only the first 2 events are in the file; narrow the time range or add a filter." }));
    choose(s, "Export as CSV");
    await tick(10);
    assert.equal(last(), "Export downloaded, but the file does not hold every matching row. Only the first 2 events are in the file; narrow the time range or add a filter.");
    assert.equal(saved.length, 2);

    // It could not tell: the file is whole exactly when it holds fewer rows than the cap.
    answers.push(reply({ "X-Trailgrep-More": "unknown", "X-Trailgrep-Row-Cap": "2", "X-Trailgrep-Note": "The file holds at most 2 events. If it has that many, more may match; narrow the time range or add a filter." }));
    choose(s, "Export as CSV");
    await tick(10);
    assert.match(last(), /^Export downloaded with 2 rows, the most an export holds, so more rows may match\. The file holds at most 2 events\./);
    answers.push(reply({ "X-Trailgrep-More": "unknown", "X-Trailgrep-Row-Cap": "3" }));
    choose(s, "Export as CSV");
    await tick(10);
    assert.equal(last(), "Export downloaded");
    assert.equal(saved.length, 4);

    // The download broke off: no file, and the message does not blame the network.
    answers.push(() => {
      throw Object.assign(new Error("The response ended before it was whole, so none of it is kept. Try again."), { code: "incomplete_response", status: 200 });
    });
    choose(s, "Export as JSON lines");
    await tick(10);
    assert.match(last(), /^Could not export: the download broke off before the file was whole, so no file was saved\. The server could not read every matching event\. Narrow the time range or add a filter, then export again\.$/);
    assert.equal(saved.length, 4, "nothing was handed to the browser");
    assert.ok(!s.toasts().some((text) => /Preparing the export/.test(text)), "the waiting message is gone");
    s.page.destroy();
  } finally {
    URL.createObjectURL = makeUrl;
  }
});

test("failures in the Actions dialogs say what failed and keep the dialog open", async () => {
  const s = await openSearch(document, {
    api: backend({
      createSavedQuery: async () => { throw Object.assign(new Error("A saved query with this name exists."), { code: "conflict", status: 409, details: { field: "name" } }); },
      exportQuery: async () => { throw Object.assign(new Error("The result is larger than an export allows."), { code: "too_large", status: 413 }); },
      listDashboards: async () => { throw Object.assign(new Error("The metadata store is not reachable."), { code: "server_error", status: 503 }); },
    }),
  });
  await tick(10);
  choose(s, "Save query");
  const dialog = s.overlays().querySelector('[role="dialog"]');
  type(dialog.querySelector('input[name="name"]'), "Dup");
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.match(textOf(dialog.querySelector(".field-error:not([hidden])") || dialog), /A saved query with this name exists\./);
  assert.ok(s.overlays().querySelector('[role="dialog"]'), "the dialog stays open so the name can be changed");
  findByText(dialog, "Cancel", "button").click();

  choose(s, "Export as CSV");
  await tick(10);
  assert.ok(s.toasts().includes("Could not export: The result is larger than an export allows."));

  choose(s, "Add to dashboard");
  await tick(10);
  const board = s.overlays().querySelector('[role="dialog"]');
  assert.match(textOf(board.querySelector(".error-panel")), /Could not load dashboards.*The metadata store is not reachable\./);
  assert.ok(findByText(board, "Retry", "button"));
  s.page.destroy();
});

test("the Actions menu offers only what the role can do", async () => {
  const reader = await openSearch(document, { me: ME.reader });
  await tick(10);
  assert.deepEqual(menu(reader).map((item) => textOf(item)), ["Share link", "Export as CSV", "Export as JSON lines"]);
  fire(document.body, "pointerdown");
  reader.page.destroy();

  const analyst = await openSearch(document, { me: ME.analyst });
  await tick(10);
  assert.deepEqual(menu(analyst).map((item) => textOf(item)), ["Save query", "Share link", "Export as CSV", "Export as JSON lines", "Add to dashboard"], "an analyst cannot write rules");
  fire(document.body, "pointerdown");
  analyst.page.destroy();

  // Before any result: exports and add-to-dashboard are disabled, not hidden.
  const early = await openSearch(document, { api: backend({ runQuery: () => new Promise(() => {}) }) });
  const items = menu(early);
  assert.deepEqual(items.filter((item) => item.getAttribute("aria-disabled") === "true" || item.disabled).map((item) => textOf(item)), ["Export as CSV", "Export as JSON lines", "Add to dashboard"]);
  fire(document.body, "pointerdown");
  early.page.destroy();
});
