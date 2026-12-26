// pages/home: every panel, every empty state of docs/spec/product.md section 4, loading,
// failure, refresh, and what each role sees. GET_v1_home.json is what the real server
// answered over the demo data (web/mock/README.md), so what is asserted about it is
// read from the fixture, not written down twice; shapes the demo does not produce (a
// panel the server could not fill, an unpriced month) are written here as
// src/trailgrep/server/home.py sends them.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText } from "./fakedom.mjs";
import { WEB, fixture, makeCtx, a11yProblems } from "./helpers.mjs";

const { document } = installDom();
const home = await import(join(WEB, "pages", "home", "index.js"));
const panels = await import(join(WEB, "pages", "home", "panels.js"));
const activity = await import(join(WEB, "pages", "home", "activity.js"));
const words = Object.assign({}, activity, await import(join(WEB, "lib", "format.js")));

const HOME = () => fixture("GET_v1_home.json");
const ME = fixture("_me.json");

function reset() {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
}

async function open(getHome, options) {
  reset();
  const ctx = await makeCtx(Object.assign({ api: { getHome } }, options || {}));
  const page = home.render(ctx);
  document.getElementById("app").appendChild(page.el);
  return { ctx, page, panel: (name) => page.el.querySelector('section[data-panel="' + name + '"]'), names: () => page.el.querySelectorAll("section[data-panel]").map((s) => s.dataset.panel) };
}

const number = (value) => value.toLocaleString("en-US");
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

test("Home draws every panel of the response from one request", async () => {
  let answer;
  const data = HOME();
  const { ctx, page, panel, names } = await open(() => new Promise((resolve) => { answer = resolve; }));
  assert.equal(page.el.querySelectorAll('section[aria-busy="true"]').length, 5, "skeleton cards show while the request is out");
  assert.ok(page.el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), [], "the loading state is accessible too");
  answer(data);
  await tick(10);
  assert.deepEqual(data.panels, ["needs_attention", "getting_started", "ingest", "alerts", "top_entities", "coverage", "month", "recent_activity"], "what the server lists for an administrator");
  assert.deepEqual(data.reasons, {}, "the demo server could fill every panel");
  // Getting started is finished in the demo, and a finished list is not drawn.
  assert.equal(data.getting_started.done, data.getting_started.total);
  assert.deepEqual(names(), data.panels.filter((name) => name !== "getting_started"));
  assert.deepEqual(ctx.calls.map((c) => c.name), ["getHome"], "one request, GET /v1/home");
  assert.equal(page.el.querySelectorAll('section[aria-busy="true"]').length, 0);
  assert.match(textOf(page.el.querySelector(".home-updated")), /^Updated \d\d:\d\d$/);

  // Needs attention: each item says what, since when, and has its action.
  const attention = panel("needs_attention");
  const items = data.needs_attention.items;
  assert.ok(items.length >= 1);
  assert.equal(attention.querySelectorAll(".home-attention-row").length, items.length);
  assert.ok(textOf(attention).includes(items[0].title) && textOf(attention).includes(items[0].detail));
  const review = findByText(attention, items[0].action, "a");
  assert.equal(review.getAttribute("href"), "#/alerts?status=open&severity=critical%2Chigh");
  assert.match(textOf(attention.querySelector(".home-attention-row")), /^(Critical|High|Warning|Notice)/, "the severity is a word, not only a colour");

  // Ingest: tiles, a stacked chart with a legend and a table twin, GB and events. The
  // demo is far below a gigabyte a day, so the chart starts on events and sizes are MB.
  const ingest = panel("ingest");
  assert.match(textOf(ingest), /Today so far/);
  assert.match(textOf(ingest), /7-day daily average/);
  assert.ok(textOf(ingest).includes(number(data.ingest.today.events) + " events"));
  // The server sends GB to three places and, beside it, the bytes. A day of the demo is
  // under a megabyte: with the bytes it is shown in KB, and without them its GB comes
  // as 0, which is said as it is and never as "0.00 GB" or "0 B".
  assert.ok(data.ingest.today.events > 0 && data.ingest.today.gb < 0.01);
  const sent = data.ingest.today.gb > 0 || data.ingest.today.bytes > 0;
  assert.match(textOf(ingest), sent ? /Today so far\s*[\d.]+ (KB|MB)/ : /Today so far\s*Under 1 MB/);
  assert.doesNotMatch(textOf(ingest), /\b0 B\b/);
  assert.ok(ingest.querySelector('svg[role="img"]'));
  assert.ok(ingest.querySelectorAll(".chart-legend li").length >= 2, "more than one source: a legend");
  assert.match(textOf(ingest), /Events per day \(UTC days\)/);
  // A volume chart is offered only when the server sent a volume above zero.
  const sized = data.ingest.days.some((day) => Object.keys(day.by_source).some((key) => day.by_source[key].gb > 0 || day.by_source[key].bytes > 0));
  assert.equal(Boolean(findByText(ingest, "Volume", "button")), sized);
  if (sized) assert.equal(findByText(ingest, "Events", "button").getAttribute("aria-pressed") || findByText(ingest, "Events", "button").getAttribute("aria-checked"), "true");
  assert.doesNotMatch(textOf(ingest), /\b0(\.0+)? GB\b/, "a small volume is never printed as 0.00 GB");

  // Alerts: 14 days by severity, time to acknowledge, open counts by severity.
  const alerts = panel("alerts");
  assert.equal(data.alerts.days.length, 14);
  // The tile is the sum of the 14 days charted under it, and the server's `total_14d`
  // is the same number: it counts what its rows count (src/trailgrep/server/home.py `_alerts`).
  const inRows = data.alerts.days.reduce((sum, day) => sum + SEVERITIES.reduce((n, severity) => n + day[severity], 0), 0);
  assert.ok(inRows > 0);
  assert.equal(data.alerts.total_14d, inRows, "the label and the rows agree");
  assert.ok(new RegExp("Alerts in 14 days\\s*" + inRows + "\\s*By UTC day, as charted below").test(textOf(alerts)), textOf(alerts).slice(0, 200));
  const openNow = SEVERITIES.filter((severity) => data.alerts.open[severity] > 0);
  const openLinks = alerts.querySelectorAll(".home-open-link");
  assert.equal(openLinks.length, openNow.length, "one link per severity that has open alerts");
  assert.deepEqual(openLinks.map((a) => a.getAttribute("href")), openNow.map((severity) => "#/alerts?status=open&severity=" + severity));
  assert.ok(openLinks.every((a) => /Critical|High|Medium|Low|Info/.test(textOf(a))), "each count carries its severity as a word");

  // Top entities, coverage, cost, activity.
  const top = panel("top_entities");
  assert.equal(top.querySelectorAll(".home-top-col").length, 2);
  assert.equal(top.querySelector("a[href^='#/entities/user/']").getAttribute("href"), "#/entities/user/" + encodeURIComponent(data.top_entities.users[0].value));
  assert.equal(top.querySelector("a[href^='#/entities/ip/']").getAttribute("href"), "#/entities/ip/" + data.top_entities.ips[0].value);
  const coverage = panel("coverage");
  assert.ok(new RegExp("Active rules\\s*" + number(data.coverage.rules.active)).test(textOf(coverage)));
  assert.ok(textOf(coverage).includes("ATT&CK tactics covered" + data.coverage.tactics.covered + " of " + data.coverage.tactics.total));
  // null: the server does not know which sources lack rules, so the page says nothing.
  assert.equal(data.coverage.sources_without_rules, null);
  assert.doesNotMatch(textOf(coverage), /Sources with no active rule|Every connected source/);
  assert.equal(findByText(coverage, "Coverage", "a").getAttribute("href"), "#/detections?tab=coverage");
  const month = panel("month");
  assert.equal(data.month.basis, "hosted_price");
  // The list price: the base fee of the month, whole, plus the GB ingested so far.
  assert.equal(data.month.base_amount, 20);
  assert.equal(data.month.amount, data.month.base_amount + data.month.usage_amount);
  assert.match(
    textOf(month),
    /Amount so far\s*\$20\.00\s*Hosted list price: \$20\.00 base fee plus \$0\.00 for the GB/);
  assert.equal(data.month.free_gb_per_month, 0, "the list price has no free allowance");
  assert.ok(!textOf(month).includes("are free"));
  assert.ok(textOf(month).includes(data.month.note), "the server's own words about the amount");
  assert.equal(month.querySelector(".home-formula"), null, "no second explanation beside the server's");
  assert.deepEqual(
    month.querySelectorAll("thead th").map((th) => textOf(th)),
    ["Index", "Profile", "Ingested", "Rate per GB", "Amount"]);
  assert.deepEqual(month.querySelectorAll("tbody tr").map((tr) => textOf(tr.querySelector("th"))), data.month.lines.map((line) => line.index));
  assert.match(
    textOf(month.querySelector("tbody tr")),
    /^demo-cloud\s*Full\s*[\d.]+ (KB|MB)\s*× \$0\.100\s*\$0\.00$/);
  // The base fee is its own row above the total, so the rows add up to the total.
  assert.match(
    textOf(month.querySelector("tfoot")),
    /^Base fee of the month\s*\$20\.00\s*Total so far\s*[\d.]+ (KB|MB)\s*\$20\.00$/);
  assert.equal(findByText(month, "Usage", "a").getAttribute("href"), "#/settings/usage");
  const activity = panel("recent_activity");
  // One row per thing done (a request's second record is not a second row), in words,
  // each opening its own entry in the audit log.
  const told = words.withoutEchoes(data.recent_activity.items).slice(0, 10);
  const rows = activity.querySelectorAll(".home-activity-row");
  assert.equal(rows.length, told.length);
  assert.ok(told.length <= data.recent_activity.items.length);
  rows.forEach((row, i) => {
    const link = row.querySelector("a");
    assert.ok(link.getAttribute("href").startsWith("#/settings/audit?"), "every row opens the audit log");
    assert.ok(link.getAttribute("href").includes("entry=" + encodeURIComponent(told[i].id)));
    assert.doesNotMatch(textOf(link), /\busr_[0-9a-f]+/, "a person is never shown as an id");
  });
  assert.equal(findByText(activity, "Audit log", "a").getAttribute("href"), "#/settings/audit");

  assert.deepEqual(a11yProblems(document), []);
  page.destroy();
});

test("a panel the server could not fill says why instead of drawing an empty chart", async () => {
  // src/trailgrep/server/home.py: the panel is null and `reasons` holds the sentence.
  const data = HOME();
  data.panels = data.panels.filter((name) => name !== "ingest" && name !== "month");
  data.ingest = null;
  data.month = null;
  data.reasons = { ingest: "The usage counters could not be read: the metadata store is busy.", month: "Usage is not recorded on this server.", connections: "No connection service is running.", from_the_future: "x" };
  const { page, panel, names } = await open(async () => data);
  await tick(10);
  assert.deepEqual(names().slice(-2), ["ingest", "month"], "after the panels that were filled");
  assert.equal(panel("ingest").dataset.unavailable, "true");
  assert.match(textOf(panel("ingest")), /^Ingest\s*Not available\s*The usage counters could not be read: the metadata store is busy\.$/);
  assert.match(textOf(panel("month")), /^This month\s*Not available\s*Usage is not recorded on this server\.$/);
  assert.equal(panel("ingest").querySelector("svg[role='img']"), null);
  assert.equal(panel("connections"), null, "connection health stands in only when nothing else is shown");
  assert.equal(panel("from_the_future"), null);
  assert.deepEqual(a11yProblems(document), []);
  page.destroy();

  // A caller with no panel at all: the fallback's reason is the one thing to show.
  const none = await open(async () => ({ generated_at: "2026-12-24T12:00:00Z", panels: [], reasons: { connections: "No connection service is running." }, connections: null }));
  await tick(10);
  assert.deepEqual(none.names(), ["connections"]);
  assert.match(textOf(none.panel("connections")), /Not available\s*No connection service is running\./);
  none.page.destroy();

  assert.deepEqual(Object.keys(panels.PANEL_TITLES).sort(), Object.keys(panels.PANELS).sort(), "every panel has a title for its unavailable card");
});

test("the month panel shows what the server priced, and says so when it priced nothing", async () => {
  const ctx = await makeCtx({});
  // No price table: no amount anywhere, the server's note, GB still counted.
  const unpriced = panels.month({ month: "2026-12", basis: "unpriced", currency: null, gb_ingested: 3.5, amount: null, projected_gb: 4.2, projected_amount: null, complete: false, note: "No price table is set, so there is no amount.", lines: [{ index: "main", retention_days: null, gb: 3.5, rate_per_gb: null, amount: null, reason: "no price table" }] }, ctx);
  assert.match(textOf(unpriced), /Ingested\s*3\.50 GB/);
  assert.match(textOf(unpriced), /Amount so far\s*\u2013\s*No price table is set/);
  assert.match(textOf(unpriced), /Projected for the month\s*4\.2 GB\s*At this pace/);
  assert.match(textOf(unpriced), /No price table is set, so there is no amount\./);
  assert.deepEqual(unpriced.querySelectorAll("thead th").map((th) => textOf(th)), ["Index", "Retention", "Ingested", "Rate per GB", "Amount"]);
  assert.match(textOf(unpriced.querySelector("tbody tr")), /^main\s*no price table\s*Not set\s*3\.50 GB\s*\u2013\s*\u2013$/);
  assert.doesNotMatch(textOf(unpriced), /\$/);

  // The workspace's own price table, by retention; one index has no rate.
  const priced = panels.month({ month: "2026-12", basis: "price_table", currency: "USD", gb_ingested: 143.02, amount: 13.06, projected_gb: 180, projected_amount: 16.4, complete: false, lines: [{ index: "main", retention_days: 90, gb: 40.39, rate_per_gb: 0.12, amount: 4.85 }, { index: "archive", retention_days: null, gb: 2, rate_per_gb: null, amount: null, reason: "no rate for this retention" }] }, ctx);
  assert.match(textOf(priced), /Amount so far\s*\$13\.06\s*From this workspace's price table/);
  assert.match(textOf(priced.querySelector("tbody tr")), /^main\s*90 days\s*40\.39 GB\s*× \$0\.120\s*\$4\.85$/);
  assert.match(textOf(priced), /Some indexes have no rate, so the total leaves them out\./);
  assert.match(textOf(priced), /Amount = the base fee of the price table, when it has one, \+ GB ingested × the rate for the index's retention/);
  assert.match(textOf(priced), /Total so far\s*143\.02 GB\s*\$13\.06/);
  assert.equal(priced.querySelector(".home-bill-base"), null,
    "a table without a base fee has no such row");

  // A price table of the workspace with a base fee and a free allowance: the base fee is
  // a row of its own, and the part of each index that is charged has a column.
  const both = panels.month(
    {
      month: "2026-12", basis: "price_table", currency: "USD",
      gb_ingested: 150, free_gb_per_month: 100,
      base_amount: 20, usage_amount: 5, amount: 25,
      projected_gb: 200, projected_amount: 30, complete: true,
      lines: [{
        index: "main", profile: "lean", gb: 150,
        free_bytes: 100e9, billable_bytes: 50e9, rate_per_gb: 0.1, amount: 5,
      }],
    },
    ctx,
  );
  assert.match(textOf(both), /Ingested\s*150\.00 GB\s*The first 100 GB of a month are free/);
  assert.match(textOf(both),
    /Amount so far\s*\$25\.00\s*\$20\.00 base fee plus \$5\.00 for the GB/);
  assert.deepEqual(
    both.querySelectorAll("thead th").map((th) => textOf(th)),
    ["Index", "Profile", "Ingested", "Charged", "Rate per GB", "Amount"]);
  assert.match(
    textOf(both.querySelector("tbody tr")),
    /^main\s*Lean\s*150\.00 GB\s*50\.00 GB\s*× \$0\.100\s*\$5\.00$/);
  assert.match(
    textOf(both.querySelector("tfoot")),
    /^Base fee of the month\s*\$20\.00\s*Total so far\s*150\.00 GB\s*50\.00 GB\s*\$25\.00$/);
  // Every row of the table has as many cells as the head.
  for (const row of both.querySelectorAll("tr")) {
    const cells = row.querySelectorAll("th, td").reduce(
      (n, cell) => n + Number(cell.getAttribute("colspan") || 1), 0);
    assert.equal(cells, 6, textOf(row));
  }
});

test("each empty state says what to do next (product.md section 4)", async () => {
  const empty = HOME();
  empty.panels = empty.panels.concat(["connections"]);
  empty.needs_attention = { checked_at: "2026-12-24T11:59:40Z", items: [] };
  empty.getting_started.steps.forEach((step) => { step.done = true; });
  empty.ingest = { sources: [], days: [], today: { gb: 0, events: 0 }, average_7d: { gb: 0, events: 0 } };
  empty.alerts = { days: empty.alerts.days.map((d) => ({ day: d.day })), open: {}, median_ack_seconds: null, total_14d: 0 };
  empty.top_entities = { users: [], ips: [] };
  empty.coverage = { rules: { active: 0, staging: 0, paused: 0 }, tactics: { covered: 0, total: 14 }, sources_without_rules: [], recommended_rules: 9 };
  // A month with no ingest still has the base fee of the hosted list price.
  empty.month = {
    month: "2026-12", basis: "hosted_price", currency: "USD", gb_ingested: 0,
    lines: [], base_amount: 20, usage_amount: 0, amount: 20,
    projected_gb: 0, projected_amount: 20 };
  empty.recent_activity = { items: [] };
  empty.connections = { items: [] };
  const { page, panel, names } = await open(async () => empty);
  await tick(10);

  assert.deepEqual(names(), ["needs_attention", "ingest", "alerts", "coverage", "month", "connections"], "Getting started, Top entities and Recent activity are hidden when empty");
  assert.match(textOf(panel("needs_attention")), /Nothing needs attention\s*Last checked at \d\d:\d\d\./);
  assert.match(textOf(panel("ingest")), /No data yet/);
  assert.equal(findByText(panel("ingest"), "Connect a source", "a").getAttribute("href"), "#/connections");
  assert.match(textOf(panel("alerts")), /No alerts in 14 days/);
  assert.equal(findByText(panel("alerts"), "See detection rules", "a").getAttribute("href"), "#/detections");
  assert.match(textOf(panel("coverage")), /No rules are active.*9 recommended rules/);
  assert.equal(findByText(panel("coverage"), "Enable recommended rules", "a").getAttribute("href"), "#/detections?tab=packs");
  assert.match(textOf(panel("month")), /Ingested\s*0\.00 GB/, "This month is shown at zero, not hidden");
  assert.match(
    textOf(panel("month")),
    /Amount so far\s*\$20\.00\s*Hosted list price: \$20\.00 base fee plus \$0\.00 for the GB/);
  assert.match(textOf(panel("month")), /Projected for the month\s*\$20\.00/);
  assert.equal(panel("month").querySelector("table"), null, "no line items, no table");
  assert.match(textOf(panel("connections")), /No connections yet/);
  for (const el of page.el.querySelectorAll(".empty")) {
    assert.ok(el.querySelector(".empty-actions a, .empty-actions button") || el.querySelector(".empty-note"), "an empty state has a next action or says why not: " + textOf(el));
  }
  assert.deepEqual(a11yProblems(document), []);
  page.destroy();
});

test("panel functions tolerate missing data and odd values", async () => {
  const ctx = await makeCtx({});
  assert.equal(panels.gettingStarted(undefined, ctx), null);
  assert.equal(panels.gettingStarted({ steps: [] }, ctx), null);
  assert.equal(panels.topEntities(undefined, ctx), null);
  assert.equal(panels.recentActivity(undefined, ctx), null);
  assert.match(textOf(panels.needsAttention(undefined, ctx)), /Last checked a moment ago/);
  assert.match(textOf(panels.ingest(undefined, ctx)), /No data yet/);
  assert.match(textOf(panels.alerts(undefined, ctx)), /No alerts in 14 days/);
  assert.match(textOf(panels.coverage(undefined, ctx)), /Enable a rule pack to start detecting/);
  assert.match(textOf(panels.month(undefined, ctx)), /Estimated infrastructure cost/, "without a basis the amount is called an estimate");
  assert.match(textOf(panels.connections(undefined, ctx)), /Connect a source/);
  // Odd numbers from the server are not dressed up: an acknowledgement before the
  // alert (the demo's replayed alerts) has no median to show, and a day with nothing
  // before it has nothing to be compared with.
  assert.match(textOf(panels.alerts(Object.assign(HOME().alerts, { median_ack_seconds: -40 }), ctx)), /Median time to acknowledge\s*\u2013/);
  assert.match(textOf(panels.alerts(Object.assign(HOME().alerts, { median_ack_seconds: null }), ctx)), /Median time to acknowledge\s*\u2013/);
  assert.match(textOf(panels.alerts(Object.assign(HOME().alerts, { median_ack_seconds: 1380 }), ctx)), /Median time to acknowledge\s*23m/);
  assert.match(textOf(panels.ingest(Object.assign(HOME().ingest, { average_7d: { gb: 0, events: 0 } }), ctx)), /Today against the average\s*\u2013\s*No earlier days to compare with/);
  const busy = HOME().ingest;
  busy.today = { gb: 30, events: 9000 };
  busy.average_7d = { gb: 12, events: 4000 };
  assert.match(textOf(panels.ingest(busy, ctx)), /Today so far\s*30\.0 GB.*7-day daily average\s*12\.0 GB.*Today against the average\s*250%\s*Well above a normal day/);
  // With volumes above zero the chart can be switched to them, in units that fit.
  for (const day of busy.days) for (const key of Object.keys(day.by_source)) day.by_source[key].gb = 0.0004;
  const sizedPanel = panels.ingest(busy, ctx);
  findByText(sizedPanel, "Volume", "button").click();
  assert.match(textOf(sizedPanel), /Volume per day \(UTC days\)/);
  assert.doesNotMatch(textOf(sizedPanel), /\b0(\.0+)? GB\b/);

  // A step that is not done and names no page is text, not a link without a target.
  const started = panels.gettingStarted({ steps: [{ id: "a", label: "First", done: false }, { id: "b", label: "Second", done: true }] }, ctx);
  assert.equal(started.querySelectorAll("a").length, 0);
  assert.match(textOf(started), /First \(to do\)/);

  // An attention item without a link has no button; one in the future says "in".
  const soon = new Date(Date.now() + 3 * 86400000).toISOString();
  const attention = panels.needsAttention({ checked_at: "bad date", items: [{ severity: "info", title: "Key expires", since: soon }, { severity: "nonsense", title: "Odd" }] }, ctx);
  assert.equal(attention.querySelectorAll("a").length, 0);
  assert.match(textOf(attention), /Notice\s*Key expires\s*in 3 days/);
  assert.match(textOf(attention), /Notice\s*Odd/);

  // Only one of the two entity lists has entries.
  const top = panels.topEntities({ users: [{ value: "dana@example.com", alerts: 4 }], ips: [] }, ctx);
  assert.match(textOf(top), /None with alerts\./);
  assert.equal(top.querySelector("a[href^='#/entities/user/']").getAttribute("href"), "#/entities/user/dana%40example.com");

  // The audit outcomes are success, failure and denied; the last two are marked in words.
  const activity = panels.recentActivity({ items: [{ at: "2026-12-24T10:00:00Z", summary: "sam@example.com tried to delete a rule", outcome: "denied" }, { at: "2026-12-24T09:00:00Z", summary: "sam@example.com did auth.login", outcome: "failure" }, { at: "2026-12-24T08:00:00Z", summary: "sam@example.com did rule.update", outcome: "success" }] }, ctx);
  assert.match(textOf(activity), /tried to delete a rule\s*Denied/);
  assert.match(textOf(activity), /did auth\.login\s*Failed/);
  assert.doesNotMatch(textOf(activity), /rule\.update\s*(Success|Succeeded)/, "success is the normal case and gets no mark");
  assert.equal(activity.querySelectorAll("a").length, 1, "no link on the item; only the audit link");
  assert.equal(panels.outcomeBadge("success"), null);
  assert.equal(panels.outcomeBadge(undefined), null);
  assert.equal(textOf(panels.outcomeBadge("denied")).trim(), "Denied");

  assert.equal(panels.dayLabel("2026-12-24T00:00:00Z"), "Thu 24");
  assert.equal(panels.dayLabel("2026-12-24T00:00:00Z", true), "24 Dec");
  assert.equal(panels.dayLabel("nope"), "nope");
  assert.equal(panels.timeOfDay("nope"), "");
  assert.equal(panels.linkHref(ctx, null), null);
  assert.equal(panels.linkHref(ctx, { path: "/alerts", query: { status: "open" } }), "#/alerts?status=open");
});

test("volume is drawn from bytes when the server sends them, and from its rounded GB when it does not", async () => {
  const ctx = await makeCtx({ me: ME.admin });
  assert.equal(panels.gbOf({ gb: 0, bytes: 2500000 }), 0.0025);
  assert.equal(panels.gbOf({ gb: 1.5 }), 1.5);
  assert.equal(panels.gbOf(undefined), 0);
  // Today: GB rounded to 0 by the server. With bytes the tile has a real figure and the
  // Volume chart is offered; without them the tile says it is small and the chart is events only.
  const small = HOME().ingest;
  for (const day of small.days) for (const type of Object.keys(day.by_source)) day.by_source[type] = { gb: 0, events: day.by_source[type].events };
  small.today = { gb: 0, events: 162 };
  small.average_7d = { gb: 0, events: 150 };
  const rounded = panels.ingest(small, ctx);
  assert.match(textOf(rounded), /Today so far\s*Under 1 MB/);
  assert.equal(Boolean(findByText(rounded, "Volume", "button")), false);
  const exact = HOME().ingest;
  for (const day of exact.days) for (const type of Object.keys(day.by_source)) day.by_source[type] = { gb: 0, bytes: 40000 * day.by_source[type].events, events: day.by_source[type].events };
  exact.today = { gb: 0, bytes: 6480000, events: 162 };
  exact.average_7d = { gb: 0, bytes: 3240000, events: 150 };
  const sized = panels.ingest(exact, ctx);
  assert.match(textOf(sized), /Today so far\s*6\.48 MB.*7-day daily average\s*3\.24 MB.*Today against the average\s*200%/);
  assert.equal(Boolean(findByText(sized, "Volume", "button")), true);
  assert.doesNotMatch(textOf(sized), /\b0(\.0+)? GB\b/);
});

test("the median tile becomes the last 7 days from the response times, and keeps Home's figure when that read fails", async () => {
  const METRICS = fixture("GET_v1_alerts_metrics.json");
  const asked = [];
  const withMetrics = await makeCtx({ me: ME.admin, api: { getAlertMetrics: async (query) => (asked.push(query), METRICS) } });
  const card = panels.alerts(Object.assign(HOME().alerts, { median_ack_seconds: 1380 }), withMetrics);
  assert.match(textOf(card), /Median time to acknowledge\s*23m/, "Home's own figure until the answer is in");
  await tick(5);
  assert.deepEqual(asked, [{ start: "-7d" }]);
  const took = METRICS.totals.time_to_acknowledge;
  assert.ok(textOf(card).includes("Median time to acknowledge (7 days)" + words.formatDuration(took.median_seconds * 1000) + took.count + " acknowledged, " + Math.round(METRICS.totals.sla.acknowledge.met_percent) + "% within target"), textOf(card).slice(0, 300));
  const failing = await makeCtx({ me: ME.admin, api: { getAlertMetrics: () => Promise.reject(new Error("down")) } });
  const kept = panels.alerts(Object.assign(HOME().alerts, { median_ack_seconds: 1380 }), failing);
  await tick(5);
  assert.match(textOf(kept), /Median time to acknowledge\s*23m 0s\s*From alert to first acknowledgement/);
  // A role that may not read alerts is not asked for them.
  const reader = await makeCtx({ me: Object.assign({}, ME.ingest), api: { getAlertMetrics: async () => { throw new Error("must not be called"); } } });
  assert.match(textOf(panels.alerts(Object.assign(HOME().alerts, { median_ack_seconds: 1380 }), reader)), /Median time to acknowledge\s*23m/);
});

test("a failed first load shows what failed and Retry; a failed refresh keeps the panels", async () => {
  let mode = "fail";
  let calls = 0;
  const { page, names } = await open(async () => {
    calls += 1;
    if (mode === "fail") throw Object.assign(new Error("The metadata store is not reachable."), { code: "server_error", status: 503 });
    return HOME();
  });
  await tick(10);
  const panel = page.el.querySelector(".error-panel");
  assert.match(textOf(panel), /Could not load Home/);
  assert.match(textOf(panel), /The metadata store is not reachable\. \(server_error, HTTP 503\)/);
  assert.match(textOf(panel), /Fix\s*Retry\./);
  assert.equal(names().length, 0);

  mode = "ok";
  findByText(panel, "Retry", "button").click();
  await tick(10);
  const shown = names().length;
  assert.ok(shown >= 6, "Retry loads the page");
  assert.equal(calls, 2);

  // Refresh: the old panels stay while the request is out, and stay if it fails.
  mode = "fail";
  const grid = page.el.querySelector(".home-grid");
  page.el.querySelector('button[aria-label="Refresh"]').click();
  assert.ok(grid.classList.contains("is-stale"));
  assert.equal(names().length, shown, "the previous panels are still on screen");
  await tick(10);
  assert.ok(!grid.classList.contains("is-stale"));
  assert.equal(names().length, shown);
  assert.equal(textOf(page.el.querySelector(".home-updated")), "Could not refresh; showing the last result");
  page.destroy();
});

test("a cancelled load changes nothing, and leaving the page cancels the request", async () => {
  const cancelled = [];
  reset();
  const api = { getHome: () => Promise.reject(Object.assign(new Error("cancelled"), { cancelled: true, code: "cancelled" })), cancel: (key) => cancelled.push(key) };
  const ctx = await makeCtx({ api });
  const page = home.render(ctx);
  await tick(10);
  assert.equal(page.el.querySelector(".error-panel"), null, "a superseded request is not an error");
  assert.equal(page.el.querySelectorAll('section[aria-busy="true"]').length, 5);
  assert.deepEqual(ctx.calls[0].args[1], { cancelKey: "home" });
  page.destroy();
  assert.deepEqual(cancelled.slice().sort(), ["home", "home-demo"], "the Home request and the read of the demo state");
});

test("Home shows what the caller's role may see", async () => {
  // The server decides the panel list per role; the page draws what it is given and
  // hides the links to pages the role cannot open. _me.json is GET /v1/me as the real
  // server answered it for each role's demo user.
  const analyst = ME.analyst;
  const data = HOME();
  data.panels = ["needs_attention", "alerts", "ingest", "top_entities", "coverage", "recent_activity"];
  const first = await open(async () => data, { me: analyst });
  await tick(10);
  assert.deepEqual(first.names(), data.panels, "the order is the server's: alerts before ingest for a triage role");
  assert.equal(first.panel("month"), null, "no cost panel without usage:read");
  assert.equal(findByText(first.panel("recent_activity"), "Audit log", "a"), null, "no audit link without audit:read");
  first.page.destroy();

  // The ingest role may read connection health and nothing else: no link leads to a page it cannot open.
  assert.deepEqual(ME.ingest.permissions.slice().sort(), ["health:read", "ingest:write"]);
  const ingestOnly = HOME();
  ingestOnly.panels = ["connections"];
  const second = await open(async () => ingestOnly, { me: ME.ingest });
  await tick(10);
  assert.deepEqual(second.names(), ["connections"]);
  assert.match(textOf(second.panel("connections")), /Connection health/);
  const listed = ingestOnly.connections.items.length;
  assert.ok(listed >= 3);
  assert.equal(second.panel("connections").querySelectorAll(".home-connection").length, listed);
  assert.ok(second.panel("connections").querySelectorAll(".home-connection .status-dot, .home-connection [class*='status']").length >= listed);
  assert.equal(second.panel("connections").querySelectorAll("a").length, 0);
  second.page.destroy();

  // The same panel for someone who may open Connections has the links.
  const third = await open(async () => ingestOnly, { me: ME.admin });
  await tick(10);
  assert.equal(third.panel("connections").querySelectorAll("a[href^='#/connections/']").length, listed);
  assert.equal(findByText(third.panel("connections"), "Connections", "a").getAttribute("href"), "#/connections");
  third.page.destroy();

  // No connections yet: the action for those who may connect one, the reason for the rest.
  const admin = await makeCtx({ me: ME.admin });
  const ingestCtx = await makeCtx({ me: ME.ingest });
  assert.equal(findByText(panels.connections({ items: [] }, admin), "Connect a source", "a").getAttribute("href"), "#/connections");
  assert.equal(panels.connections({ items: [] }, ingestCtx).querySelector("a"), null);
  assert.match(textOf(panels.connections({ items: [] }, ingestCtx)), /Connecting a source needs connections:write\. Ask an administrator\./);
  assert.equal(panels.ingest(undefined, ingestCtx).querySelector("a"), null);

  // Getting started: a step this role may not do is text that says what it needs.
  const steps = { steps: [{ id: "a", label: "Connect a source", done: false, link: { path: "/connections", query: {} }, permission: "connections:write", allowed: false }, { id: "b", label: "See events", done: false, link: { path: "/search", query: {} }, permission: "query:run", allowed: true }] };
  const started = panels.gettingStarted(steps, await makeCtx({ me: analyst }));
  assert.deepEqual(started.querySelectorAll("a").map((a) => a.getAttribute("href")), ["#/search"]);
  assert.match(textOf(started), /Connect a source\s*Needs connections:write: ask an administrator\./);

  // A panel name this version does not know is skipped; no panels at all is explained.
  const unknown = await open(async () => ({ generated_at: "2026-12-24T12:00:00Z", panels: ["from_the_future"] }), {});
  await tick(10);
  assert.deepEqual(unknown.names(), []);
  assert.match(textOf(unknown.page.el), /Your role has no Home panels/);
  unknown.page.destroy();

  // The month panel without usage:read has no Usage link.
  const ctx = await makeCtx({ me: analyst });
  assert.equal(findByText(panels.month(HOME().month, ctx), "Usage", "a"), null);
});

test("buildPanels follows the response order and ignores unknown names", async () => {
  const ctx = await makeCtx({});
  const data = HOME();
  data.panels = ["month", "nope", "alerts"];
  assert.deepEqual(home.buildPanels(data, ctx).map((n) => n.dataset.panel), ["month", "alerts"]);
  assert.deepEqual(home.buildPanels({}, ctx), []);
});

test("recent activity is told in sentences, by name, and falls back to the server's words", async () => {
  const say = words.activitySentence;
  const names = { usr_0001: "Dana Admin" };
  const by = (more) => Object.assign({ actor: "admin@example.com", actor_id: "usr_0001", actor_kind: "user", outcome: "success" }, more);
  assert.equal(say(by({ action: "auth.login" }), names), "Dana Admin signed in");
  assert.equal(say(by({ action: "auth.login", outcome: "failure" }), names), "Dana Admin could not sign in");
  assert.equal(say({ actor: "demo", actor_id: "usr_0002", action: "saved_query.create", target_kind: "saved_queries", target: "Demo: large S3 downloads", target_id: "sq_0001" }, names), "demo created the saved query \u2018Demo: large S3 downloads\u2019");
  assert.equal(say(by({ action: "setting.update", target_kind: "settings", target: "demo", target_id: "demo" }), names), "Dana Admin changed the setting demo");
  assert.equal(say(by({ action: "playbook.delete", target: "pb_0001", target_id: "pb_0001" }), names), "Dana Admin deleted a playbook", "an id is not a name");
  assert.equal(say(by({ action: "rule.update", outcome: "denied", target_kind: "rule", target: "Root login", target_id: "rule_0001" }), names), "Dana Admin was not allowed to change the rule \u2018Root login\u2019");
  assert.equal(say(by({ action: "user.update", target_kind: "users", target: "usr_0009", target_id: "usr_0009" }), Object.assign({ usr_0009: "Ann Lee" }, names)), "Dana Admin changed the user \u2018Ann Lee\u2019");
  // Unknown action: the server's summary, with the name in place of the id.
  assert.equal(say({ actor: "usr_0001", actor_id: "usr_0001", action: "thing.frobnicate", summary: "usr_0001 did thing.frobnicate on x" }, names), "Dana Admin did thing.frobnicate on x");
  assert.equal(say({ actor: "key-ci", action: "thing.frobnicate", summary: "key-ci did thing.frobnicate" }, names), "key-ci did thing.frobnicate");
  // Two records of one request are one row: the one that names the target.
  const twice = [{ id: "a1", request_id: "r1", action: "playbook.create", target_kind: null }, { id: "a2", request_id: "r1", action: "playbook.create", target_kind: "playbooks", target: "Scratch" }, { id: "a3", request_id: "r2", action: "playbook.create" }];
  assert.deepEqual(words.withoutEchoes(twice).map((item) => item.id), ["a2", "a3"]);

  // A person known by id alone is looked up once, for a caller who may list users.
  reset();
  const asked = [];
  const ctx = await makeCtx({ api: { listUsers: (query) => (asked.push(query), Promise.resolve({ items: [{ id: "usr_0042", username: "ann@example.com", name: "Ann Lee" }] })) } });
  const card = panels.recentActivity({ items: [{ id: "aud_1", at: "2026-12-24T10:00:00Z", actor: "usr_0042", actor_id: "usr_0042", action: "auth.login", outcome: "success", summary: "usr_0042 did auth.login" }] }, ctx);
  document.getElementById("app").appendChild(card);
  await tick();
  await tick();
  assert.equal(asked.length, 1);
  assert.match(textOf(card), /Ann Lee signed in/);
  assert.equal(card.querySelector(".home-activity-row a").getAttribute("href"), "#/settings/audit?entry=aud_1&action=auth.login&actor=usr_0042");
  assert.deepEqual(a11yProblems(document), []);
});
