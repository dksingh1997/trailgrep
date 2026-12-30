// pages/home: the open alerts of a caller whose role reads some indexes only are counted
// alert by alert. A count that stopped before the last open alert (`alerts.open_truncated`,
// and `at_least` on the "needs attention" item) is a lower bound, and the page says so
// beside the numbers, also when the count found none.
//
// Run from the tree: node --test tests/web/web_pages_home_open_cut.test.mjs

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf } from "./fakedom.mjs";
import { WEB, makeCtx } from "./helpers.mjs";
import { me } from "./payloads/alerts/pagekit.mjs";

installDom();
const panels = await import(join(WEB, "pages", "home", "panels.js"));

const DAYS = [{ day: "2026-12-20T00:00:00Z", critical: 1, high: 0, medium: 0, low: 0, info: 0 }];
const alertsOf = (open, cut) => ({ days: DAYS, open: Object.assign({ critical: 0, high: 0, medium: 0, low: 0, info: 0 }, open), open_truncated: cut, median_ack_seconds: null, total_14d: 1, truncated: false });

test("open counts that stopped early are shown as lower bounds", async () => {
  const ctx = await makeCtx({ path: "/", me: me("admin"), api: {} });
  const cut = panels.alerts(alertsOf({ critical: 2 }, true), ctx);
  assert.equal(textOf(cut.querySelector("[data-cut]")), "At least: only the newest open alerts were counted");
  assert.equal(cut.querySelectorAll(".home-open-link").length, 1);
});

test("a cut count that found none does not say that none are open", async () => {
  const ctx = await makeCtx({ path: "/", me: me("admin"), api: {} });
  const none = panels.alerts(alertsOf({}, true), ctx);
  assert.match(textOf(none), /None among the newest/);
  assert.doesNotMatch(textOf(none), /None open/);
  assert.ok(none.querySelector("[data-cut]"));
});

test("a whole count says nothing more", async () => {
  const ctx = await makeCtx({ path: "/", me: me("admin"), api: {} });
  const whole = panels.alerts(alertsOf({}, false), ctx);
  assert.match(textOf(whole), /None open/);
  assert.equal(whole.querySelector("[data-cut]"), null);
  // an answer of a server that does not send the key is read as whole
  const older = alertsOf({ high: 4 }, false);
  delete older.open_truncated;
  assert.equal(panels.alerts(older, ctx).querySelector("[data-cut]"), null);
});

test("the item of a cut count is drawn with the server's words, also at none", async () => {
  const ctx = await makeCtx({ path: "/", me: me("admin"), api: {} });
  const item = { kind: "alerts", severity: "high", title: "Open critical and high alerts were not all counted", detail: "0 critical, 0 high among the newest 100,000 open alerts. Older open alerts were not counted: open the alert list to see them all.", count: 0, at_least: true, since: null, link: { path: "/alerts", query: { status: "open", severity: "critical,high" } }, action: "Review alerts" };
  const card = panels.needsAttention({ checked_at: "2026-12-24T12:00:00Z", items: [item] }, ctx);
  assert.match(textOf(card), /Open critical and high alerts were not all counted/);
  assert.match(textOf(card), /among the newest 100,000 open alerts/);
  assert.doesNotMatch(textOf(card), /Nothing needs attention/);
  assert.equal(findLink(card).getAttribute("href"), "#/alerts?status=open&severity=critical%2Chigh");
});

function findLink(card) {
  return card.querySelectorAll("a").find((a) => /Review alerts/.test(textOf(a)));
}
