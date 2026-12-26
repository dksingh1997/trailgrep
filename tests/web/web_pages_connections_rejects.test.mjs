// Skipped events (pages/connections/rejects.js): what a connection could not use, on its
// page and in the list of connections. The summary, each entry with its reason, where it
// was, its first bytes and when, the filter by reason, paging, and Clear with a typed
// confirmation. Over the server's own answers (payloads/connections/capture_intake.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, fieldNamed, payload, rejects, resetPage } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const detail = await import(join(WEB, "pages", "connections", "detail.js"));
const list = await import(join(WEB, "pages", "connections", "index.js"));
const im = await import(join(WEB, "pages", "connections", "intake_model.js"));
const overlays = () => document.getElementById("overlays");
const toasts = () => textOf(document.getElementById("toasts"));

const CONNECTION = payload("rejects_connection");
// GET /v1/connections/{id}/rejects as the server answers each query.
const listed = (id, query) => Promise.resolve(payload(query && query.reason ? "rejects_reason" : "rejects"));

async function open(api, options) {
  resetPage(document);
  const o = options || {};
  const ctx = await makeCtx({
    api: Object.assign({ getConnection: () => Promise.resolve(CONNECTION), getConnectionHealth: answers("health_push_waiting"), listConnectionRejects: listed }, api),
    me: o.me || ME.admin,
    query: Object.assign({ tab: "skipped" }, o.query),
    params: { id: CONNECTION.id },
    path: "/connections/x",
  });
  const view = detail.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(10);
  return { ctx, view, el: view.el, panel: view.el.querySelector(".conn-skipped"), calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

test("where a skipped record was and what its text status means, in words", () => {
  assert.equal(im.rejectOrigin({ object: "audit/2026-12-20.jsonl", line: 3 }), "Line 3 of audit/2026-12-20.jsonl");
  assert.equal(im.rejectOrigin({ receiver: "http", record: 2 }), "Item 2 of a request to the JSON push endpoint");
  assert.equal(im.refusedBy({ refused_by: "format:jsonl" }), "The jsonl format reader");
  assert.equal(im.refusedBy({ refused_by: "receiver:http" }), "The push endpoint");
  for (const status of ["masked", "withheld", "off", "hidden", "none"]) assert.ok(im.textStatusWords(status).length > 20, status);
  assert.equal(im.textStatusWords("stored"), null);
  assert.equal(im.plainAdvice("Read it again: start a backfill of it (POST /v1/backfills). Use `key_regex`."), "Read it again: start a backfill of it. Use key_regex.");
  assert.deepEqual(im.rejectSummary(CONNECTION), { count: 4, lastAt: CONNECTION.rejects.last_at, reasons: CONNECTION.rejects.top_reasons });
  assert.deepEqual(im.rejectSummary({}), { count: 0, lastAt: null, reasons: [] });
});

test("the panel: a summary, then each skipped record with its reason, where it was, its text and when", async () => {
  const t = await open({});
  const tabs = t.el.querySelectorAll('[role="tab"]');
  assert.equal(textOf(tabs.find((b) => textOf(b).startsWith("Skipped events"))), "Skipped events4", "the tab carries the count");
  assert.deepEqual(t.calls("listConnectionRejects")[0].args.slice(0, 2), [CONNECTION.id, { limit: 50 }]);
  assert.ok(textOf(t.panel.querySelector(".conn-skipped-summary")).startsWith("4 records were skipped in the last 24 hours"));
  assert.deepEqual(t.panel.querySelectorAll(".conn-reject-reasons button").map((b) => textOf(b)), ["3: The record is not valid JSON.", "1: The record is valid JSON but not an object, so it has no fields."]);
  const entries = t.panel.querySelectorAll("li[data-reject]");
  assert.equal(entries.length, 4);
  const first = textOf(entries[0]);
  assert.ok(first.includes("The record is not valid JSON."), "the reason");
  assert.ok(first.includes("Where: Item 1 of a request to the JSON push endpoint"), "where");
  assert.ok(first.includes("Refused by: the push endpoint."));
  assert.ok(first.includes("not json at all"), "the start of its text");
  assert.ok(/ago|just now/.test(first), "when");
  assert.equal(entries[2].dataset.reason, "not_an_object");
  assert.ok(textOf(t.panel).includes("Showing 4 of 4 entries, the newest first."));
  assert.ok(textOf(t.panel).includes("The last 500 skipped records of a connection are kept for 7 days, with at most the first 4 KB of each."), "the limits");
  // The server offers no replay of one record, so the page offers its advice and no button.
  assert.ok(textOf(t.panel).includes("Getting the data in after a fix"));
  assert.ok(textOf(t.panel).includes("Single records cannot be replayed."));
  assert.equal(buttonNamed(t.panel, "Replay"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("text that is not kept says why: masked, withheld, turned off, hidden from this role", async () => {
  const base = payload("rejects").items[0];
  const items = ["masked", "withheld", "off", "hidden"].map((status, i) => Object.assign({}, base, { id: String(10 + i), text: status === "masked" ? '{"user": "[REDACTED]"' : null, text_status: status }));
  const t = await open({ getConnection: () => Promise.resolve(Object.assign({}, CONNECTION, { keep_rejects: false })), listConnectionRejects: () => Promise.resolve({ items, next: null, total: 4 }) });
  const text = textOf(t.panel);
  assert.ok(text.includes("The connection's redact patterns were applied to this text."));
  assert.ok(text.includes("No text is kept, because this connection hides whole fields."));
  assert.ok(text.includes("No text is kept, because keeping the text of skipped events is turned off for this connection."));
  assert.ok(text.includes("The text is kept, but your role may not read all of this connection's index."));
  assert.ok(text.includes("This connection does not keep the text of skipped events."));
  assert.equal(t.panel.querySelectorAll("li[data-reject] .code-pre").length, 1, "only the masked text is shown");
  assert.deepEqual(a11yProblems(document), []);
});

test("filter by reason: the request, the URL, and a reason the server does not know under the filter", async () => {
  const t = await open({});
  const reason = fieldNamed(t.panel, "reason");
  assert.deepEqual(reason.querySelectorAll("option").map((o) => o.value), ["", "invalid_json", "not_an_object"]);
  reason.value = "not_an_object";
  fire(reason, "change");
  await tick(8);
  assert.deepEqual(t.calls("listConnectionRejects").at(-1).args.slice(0, 2), [CONNECTION.id, { limit: 50, reason: "not_an_object" }]);
  assert.deepEqual(t.ctx.navigations.at(-1).patch, { reason: "not_an_object" });
  assert.equal(t.panel.querySelectorAll("li[data-reject]").length, 1);
  assert.deepEqual(a11yProblems(document), []);

  // A top reason is a one-click filter.
  fire(t.panel.querySelector(".conn-reject-reasons button"), "click");
  await tick(8);
  assert.equal(t.calls("listConnectionRejects").at(-1).args[1].reason, "invalid_json");

  // A link with a reason that does not exist: the server's refusal, by the filter.
  const bad = await open({ listConnectionRejects: rejects("error_rejects_reason") }, { query: { reason: "no_such_reason" } });
  assert.equal(bad.calls("listConnectionRejects")[0].args[1].reason, "no_such_reason");
  const field = fieldNamed(bad.panel, "reason").closest(".field");
  assert.ok(textOf(field.querySelector(".field-error")).includes("`reason` must be one of csv_error"));
  assert.equal(bad.panel.querySelector(".error-panel"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("more entries are fetched from where the last page ended", async () => {
  const pages = [];
  const t = await open({
    listConnectionRejects: (id, query) => {
      pages.push(query);
      return Promise.resolve(query.cursor ? Object.assign({}, payload("rejects"), { items: payload("rejects").items.slice(2) }) : payload("rejects_page"));
    },
  });
  assert.ok(textOf(t.panel).includes("Showing 2 of 4 entries"));
  fire(buttonNamed(t.panel, "Show more"), "click");
  await tick(8);
  assert.deepEqual(pages[1], { limit: 50, cursor: payload("rejects_page").next });
  assert.equal(t.panel.querySelectorAll("li[data-reject]").length, 4);
  assert.equal(buttonNamed(t.panel, "Show more"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("Clear asks for the connection's name, sends it, and says how many entries went", async () => {
  let cleared = false;
  const t = await open({ listConnectionRejects: (id, query) => (cleared ? Promise.resolve(payload("rejects_none")) : listed(id, query)), clearConnectionRejects: () => ((cleared = true), Promise.resolve(payload("rejects_clear"))) });
  fire(buttonNamed(t.panel, "Clear the skipped events"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  assert.ok(textOf(dialog).includes("It cannot be undone."));
  assert.ok(textOf(dialog).includes("Events that were stored are not touched"));
  const confirm = buttonNamed(dialog, "Clear");
  assert.equal(confirm.disabled, true, "nothing is cleared before the name is typed");
  assert.deepEqual(a11yProblems(document), []);
  type(dialog.querySelector("input"), "App logs");
  assert.equal(confirm.disabled, false);
  fire(dialog.querySelector("form"), "submit");
  await tick(10);
  assert.deepEqual(t.calls("clearConnectionRejects")[0].args, [CONNECTION.id, null, { body: { name: "App logs" } }]);
  assert.ok(toasts().includes("Cleared 4 skipped entries of App logs"));
  assert.equal(overlays().querySelector('[role="dialog"]'), null);
  assert.equal(t.calls("getConnection").length, 2, "the page reads the connection again");
});

test("Clear: a refusal stays in the dialog; a role without connections:write has no Clear", async () => {
  const t = await open({ clearConnectionRejects: rejects("error_rejects_clear_wrong_name") });
  fire(buttonNamed(t.panel, "Clear the skipped events"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  type(dialog.querySelector("input"), "App logs");
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.ok(textOf(dialog).includes("Nothing was cleared"));
  assert.equal(t.panel.querySelectorAll("li[data-reject]").length, 4);

  const analyst = await open({}, { me: ME.analyst });
  assert.equal(analyst.panel.querySelectorAll("li[data-reject]").length, 4, "reading needs connections:read only");
  assert.equal(buttonNamed(analyst.panel, "Clear the skipped events"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("nothing skipped, loading and a failure each say so", async () => {
  const none = await open({ getConnection: answers("intake_connection_syslog"), listConnectionRejects: answers("rejects_none") });
  assert.ok(textOf(none.panel).includes("Nothing was skipped in the last 24 hours"));
  assert.ok(textOf(none.panel.querySelector(".empty")).includes("Nothing was skipped"));
  assert.deepEqual(a11yProblems(document), []);
  none.view.destroy();

  let fail = true;
  const broken = await open({ listConnectionRejects: (id, query) => (fail ? Promise.reject(Object.assign(new Error("The store is not reachable."), { status: 503, code: "unavailable" })) : listed(id, query)) });
  assert.ok(textOf(broken.panel.querySelector(".error-panel")).includes("Could not load the skipped events"));
  assert.deepEqual(a11yProblems(document), []);
  fail = false;
  fire(buttonNamed(broken.panel, "Retry"), "click");
  await tick(8);
  assert.equal(broken.panel.querySelectorAll("li[data-reject]").length, 4);
});

test("the list of connections: delay, skipped events and the rules of each source", async () => {
  resetPage(document);
  const data = payload("rejects_connections");
  const ctx = await makeCtx({ api: { listConnections: () => Promise.resolve(data) }, me: ME.admin, query: {}, path: "/connections" });
  const view = list.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(8);
  const table = view.el.querySelector('table[aria-label="Connections"]');
  assert.deepEqual(table.querySelectorAll("th").map((th) => textOf(th)), ["Name", "Status", "Last event", "Events, 24 h", "Volume, 24 h", "Delay", "Skipped", "Rules", "Index"]);
  assert.ok(Number(table.dataset.minWidth) <= 999 && Number(table.dataset.leastWidth) <= 895, "the columns fit");
  const row = (name) => table.querySelectorAll("tbody tr").find((tr) => textOf(tr).includes(name));
  const app = row("App logs");
  const cells = app.querySelectorAll("td").map((td) => textOf(td));
  assert.ok(cells[0].includes("Custom JSON logs"), "the source is under the name");
  assert.equal(cells[3], "2");
  assert.equal(cells[4], "138 B", "a small volume is in bytes, not 0.00 GB");
  assert.equal(cells[5], "under 1s");
  assert.ok(app.querySelectorAll("td")[5].querySelector("span").getAttribute("title").includes("95% of events could be searched within under 1s"));
  const skipped = app.querySelectorAll("td")[6].querySelector("a");
  assert.equal(textOf(skipped), "4");
  assert.equal(skipped.getAttribute("href"), "#/connections/" + CONNECTION.id + "?tab=skipped");
  assert.ok(skipped.getAttribute("title").includes("3: The record is not valid JSON."));
  assert.equal(cells[7], "\u2013", "no rules ship for a custom source");
  const syslog = row("Firewall syslog");
  const cell = syslog.querySelectorAll("td");
  assert.equal(textOf(cell[5]), "\u2013", "no delay is measured before anything arrived");
  assert.equal(textOf(cell[6]), "0");
  assert.equal(textOf(cell[7]), "3 to turn on");
  assert.equal(cell[7].querySelector("a").getAttribute("href"), "#/connections/" + payload("intake_connection_syslog").id);
  assert.deepEqual(a11yProblems(document), []);

  // The words for a pack that is on, partly on or in staging, and a sustained delay.
  resetPage(document);
  const items = ["active", "partly_active", "staging"].map((state, i) =>
    Object.assign({}, data.items[0], { id: "con_" + i, name: "Syslog " + state, rules: Object.assign({}, data.items[0].rules, { packs: [Object.assign({}, data.items[0].rules.packs[0], { state })] }), health: Object.assign({}, data.items[0].health, { delay: { p50: 1200, p95: 4000, measured_events: 10, sustained: true } }) }),
  );
  const again = list.render(await makeCtx({ api: { listConnections: () => Promise.resolve({ items, next: null }) }, me: ME.analyst, query: {}, path: "/connections" }));
  document.getElementById("app").appendChild(again.el);
  await tick(8);
  const words = again.el.querySelectorAll("tbody tr").map((tr) => textOf(tr.querySelectorAll("td")[7]));
  assert.deepEqual(words.sort(), ["In staging", "On", "Partly on"]);
  assert.equal(textOf(again.el.querySelector("tbody tr").querySelectorAll("td")[5]), "1h 6m, late");
  assert.deepEqual(a11yProblems(document), []);
});
