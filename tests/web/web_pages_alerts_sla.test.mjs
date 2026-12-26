// Alert response times: the badge on a row and on the alert page, the `sla` filter, and
// the strip above the queue. The answers are the real server's (web/mock).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { me, mount } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const list = await import(join(WEB, "pages", "alerts", "list.js"));
const detail = await import(join(WEB, "pages", "alerts", "detail.js"));
const model = await import(join(WEB, "pages", "alerts", "model.js"));
const sla = await import(join(WEB, "pages", "alerts", "sla.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));
const { formatDuration } = await import(join(WEB, "lib", "format.js"));

const ALERTS = fixture("GET_v1_alerts.json");
const METRICS = fixture("GET_v1_alerts_metrics.json");
const ALERT = fixture("GET_v1_alerts_ID.json");
const rowsOf = (el) => el.querySelectorAll('table[aria-label="Alerts"] tbody tr[data-index]');
const NOW = Date.parse("2026-12-24T12:00:00Z");
const at = (minutes) => new Date(NOW + minutes * 60000).toISOString();

async function open(api, options) {
  const base = { listAlerts: async () => ALERTS, getAlertMetrics: async () => METRICS };
  const out = await mount(document, list, Object.assign({ path: "/alerts", role: "analyst" }, options || {}, { api: Object.assign(base, api || {}) }));
  await tick(8);
  return out;
}

test("one badge says where an alert stands against its target", () => {
  assert.deepEqual([30, 754, 7300, 100000, 200000].map(sla.shortSpan), ["under 1 m", "12 m", "2 h", "27 h", "2 d"]);
  const none = { sla: { breached: false, at_risk: false, acknowledge_due_at: null, resolve_due_at: null, acknowledge_breached: false, resolve_breached: false, acknowledge_seconds: null, resolve_seconds: null } };
  assert.equal(sla.slaInfo(none, NOW), null, "a severity without a target gets no badge");
  assert.equal(sla.slaInfo({}, NOW), null);
  const waiting = { sla: Object.assign({}, none.sla, { acknowledge_due_at: at(12.5), resolve_due_at: at(200) }) };
  assert.deepEqual([sla.slaInfo(waiting, NOW).label, sla.slaInfo(waiting, NOW).state, sla.slaInfo(waiting, NOW).tone], ["Due in 12 m", "due", "neutral"]);
  const close = { sla: Object.assign({}, waiting.sla, { at_risk: true }) };
  assert.deepEqual([sla.slaInfo(close, NOW).state, sla.slaInfo(close, NOW).tone], ["at_risk", "warn"]);
  assert.match(sla.slaInfo(close, NOW).title, /^Acknowledge by .*Most of the time allowed has passed\.$/);
  // Acknowledged in time: the next thing due is the resolution.
  const acked = { sla: Object.assign({}, waiting.sla, { acknowledge_seconds: 300 }) };
  assert.equal(sla.slaInfo(acked, NOW).label, "Due in 3 h");
  assert.match(sla.slaInfo(acked, NOW).title, /^Resolve by /);
  const late = { sla: Object.assign({}, waiting.sla, { breached: true, acknowledge_breached: true, acknowledge_due_at: at(-30) }) };
  assert.deepEqual([sla.slaInfo(late, NOW).label, sla.slaInfo(late, NOW).tone], ["SLA breached", "danger"]);
  assert.match(sla.slaInfo(late, NOW).title, /missed its target: acknowledge by /);
  const done = { sla: Object.assign({}, waiting.sla, { acknowledge_seconds: 300, resolve_seconds: 4000 }) };
  assert.equal(sla.slaInfo(done, NOW).label, "Within target");
  assert.equal(sla.slaBadge(done, { quiet: true, now: NOW }), null, "a queue does not badge what went well");
  assert.equal(textOf(sla.slaBadge(done, { now: NOW })), "Within target");
  // The facts of the alert page: each target and how the alert did.
  const facts = sla.slaFacts({ sla: Object.assign({}, late.sla, { acknowledge_seconds: 3000, resolve_due_at: at(200) }) });
  assert.deepEqual(facts.map((row) => row.key), ["Acknowledge by", "Resolve by"]);
  assert.match(facts[0].value, /: acknowledged after 50m 0s, after the target$/);
  assert.match(facts[1].value, /: not yet$/);
  assert.deepEqual(sla.slaFacts(none), []);
});

test("the sla filter is read from the URL, sent to the server and shown as a chip", () => {
  const who = me("analyst");
  assert.equal(model.apiParams(model.filtersFromQuery({ sla: "breached" }), who).sla, "breached");
  assert.equal(model.apiParams(model.filtersFromQuery({ sla: "at_risk" }), who).sla, "at_risk");
  assert.equal("sla" in model.apiParams(model.filtersFromQuery({ sla: "late" }), who), false, "only the two values the server takes");
  assert.deepEqual(model.filterChips(model.filtersFromQuery({ sla: "breached" })).map((chip) => chip.label), ["Missed a response target"]);
  assert.deepEqual(model.filterChips(model.filtersFromQuery({ sla: "at_risk" }))[0].patch, { sla: null });
});

test("the queue badges what is late or due, and the filter asks the server for it", async () => {
  const { el, ctx, calls } = await open();
  const rows = rowsOf(el);
  assert.equal(rows.length, ALERTS.items.length);
  ALERTS.items.forEach((alert, index) => {
    const cell = rows[index].querySelector(".alerts-sla");
    const found = alert.sla || {};
    if (found.breached) assert.equal(textOf(cell), "SLA breached", alert.id);
    else if (found.at_risk) {
      assert.match(textOf(cell), /^Due (in .+|now)$/, alert.id);
      assert.ok(cell.classList.contains("alerts-sla-at_risk"));
    } else if (!found.acknowledge_due_at && !found.resolve_due_at) assert.equal(Boolean(cell), false, "no target, no badge: " + alert.id);
  });
  assert.ok(ALERTS.items.some((alert) => alert.sla.breached) && ALERTS.items.some((alert) => !alert.sla.acknowledge_due_at), "the fixture has both kinds");
  assert.deepEqual(a11yProblems(document), []);

  const pick = el.querySelector('select[name="sla"]');
  pick.value = "breached";
  fire(pick, "change");
  await tick(8);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { sla: "breached" }, push: true });
  assert.equal(calls("listAlerts").at(-1).args[0].sla, "breached");
  assert.ok(findByText(el.querySelector(".alerts-chips"), "Missed a response target"));
  // The table still fits a narrow page: the badge column is one that may leave.
  const wrap = el.querySelector(".alerts-list .table-wrap");
  for (const width of [1100, 895]) assert.ok(wrap.fit(width) <= width, "fits " + width + " (needs " + wrap.fit(width) + ")");
  wrap.fit(0);
});

test("the strip above the queue prints the server's response times, in total and by severity", async () => {
  const { el, calls } = await open();
  assert.deepEqual(calls("getAlertMetrics")[0].args[0], { group_by: "severity" });
  const strip = el.querySelector(".alerts-metrics");
  const totals = METRICS.totals;
  const tiles = strip.querySelectorAll(".stat").map((tile) => [textOf(tile.querySelector(".stat-label")), textOf(tile.querySelector(".stat-value"))]);
  assert.deepEqual(tiles, [
    ["Median time to acknowledge", formatDuration(totals.time_to_acknowledge.median_seconds * 1000)],
    ["Median time to resolve", formatDuration(totals.time_to_resolve.median_seconds * 1000)],
    ["Acknowledged within target", Math.round(totals.sla.acknowledge.met_percent) + "%"],
    ["Resolved within target", Math.round(totals.sla.resolve.met_percent) + "%"],
  ]);
  const judged = totals.sla.acknowledge.met + totals.sla.acknowledge.breached;
  assert.ok(textOf(strip).includes(totals.sla.acknowledge.met + " of " + judged + " with a target"));
  assert.ok(textOf(strip).includes(totals.open + " open, by age"));
  assert.deepEqual(strip.querySelectorAll(".alerts-ages li").map((li) => textOf(li)), [
    totals.open_by_age.under_1h + " Under 1 hour", totals.open_by_age["1h_to_4h"] + " 1 to 4 hours", totals.open_by_age["4h_to_1d"] + " 4 hours to 1 day",
    totals.open_by_age["1d_to_7d"] + " 1 to 7 days", totals.open_by_age.over_7d + " Over 7 days",
  ]);
  assert.equal(findByText(strip, "Show the alerts that missed a target", "a").getAttribute("href"), "#/alerts?status=all&sla=breached");
  const groups = strip.querySelectorAll('table[aria-label="Response times by severity"] tbody tr[data-index]');
  assert.equal(groups.length, METRICS.groups.filter((group) => group.opened).length);
  const critical = METRICS.groups.find((group) => group.key === "critical");
  assert.ok(textOf(groups[0]).startsWith("Critical" + critical.opened + formatDuration(critical.time_to_acknowledge.median_seconds * 1000)), textOf(groups[0]));
  // A severity with nothing resolved shows a dash, not a zero.
  const unresolved = METRICS.groups.find((group) => group.opened && group.time_to_resolve.median_seconds === null);
  if (unresolved) assert.ok(textOf(groups[METRICS.groups.filter((group) => group.opened).indexOf(unresolved)]).includes("\u2013"));
  assert.deepEqual(a11yProblems(document), []);
});

test("the strip fails by itself: the queue still shows, and the read can be retried", async () => {
  let fail = true;
  const { el } = await open({ getAlertMetrics: async () => { if (fail) throw errorFromResponse(503, { error: { code: "service_unavailable", message: "The metadata store is not reachable." } }, "GET", "/v1/alerts/metrics"); return Object.assign({}, METRICS, { totals: Object.assign({}, METRICS.totals, { opened: 0 }) }); } });
  const strip = el.querySelector(".alerts-metrics");
  assert.match(textOf(strip), /Could not read the response times: The metadata store is not reachable\./);
  assert.equal(rowsOf(el).length, ALERTS.items.length);
  fail = false;
  fire(findByText(strip, "Retry", "button"), "click");
  await tick(8);
  assert.match(textOf(strip), /No alert was opened in the last 30 days, so there is nothing to measure yet\./);
  assert.deepEqual(a11yProblems(document), []);
});

test("the alert page shows the badge and how the alert did against each target", async () => {
  assert.equal(ALERT.sla.breached, true, "the fixture alert missed a target");
  const out = await mount(document, detail, { path: "/alerts/" + ALERT.id, params: { id: ALERT.id }, role: "analyst", api: { getAlert: async () => ALERT } });
  await tick(8);
  assert.equal(textOf(out.el.querySelector(".alerts-state .alerts-sla")), "SLA breached");
  const details = out.el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === "Details");
  assert.match(textOf(details), new RegExp("Acknowledge by.*: acknowledged after " + formatDuration(ALERT.sla.acknowledge_seconds * 1000).replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ", " + (ALERT.sla.acknowledge_breached ? "after" : "within") + " the target"));
  assert.match(textOf(details), /Resolve by.*: not yet, and the target has passed/);
  assert.deepEqual(a11yProblems(document), []);
});
