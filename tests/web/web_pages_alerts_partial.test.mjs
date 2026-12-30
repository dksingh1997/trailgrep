// pages/alerts: an alert that was raised from a part of its window says so. Its count is
// a lower bound (`partial: true` in the answer of the API): the queue shows the sign for "at least" and the
// alert page "At least 4". An alert without the mark reads as it always did.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB } from "./helpers.mjs";
import { payload, mount } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const list = await import(join(WEB, "pages", "alerts", "list.js"));
const detail = await import(join(WEB, "pages", "alerts", "detail.js"));

const P = (name) => payload("alerts", name);
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

function part(alert) {
  const out = Object.assign({}, alert, { partial: true, count: 4 });
  if (alert.why) out.why = Object.assign({}, alert.why, { count: 4, text: "At least 4 matching events in 5m." });
  return out;
}

test("the queue marks the count of an alert that was raised from a part of its window", async () => {
  const answer = P("alerts");
  answer.items[0] = part(answer.items[0]);
  const { el } = await mount(document, list, { path: "/alerts", api: { listAlerts: async () => answer }, role: "analyst" });
  await tick(5);
  const rows = rowsOf(el);
  assert.equal(rows.length, answer.items.length);
  const marked = rows[0].querySelector("span[title^=\"At least this many\"]");
  assert.ok(marked, "the first row says that its count is a lower bound");
  assert.equal(textOf(marked).replace(/\u00a0/g, " "), "\u2265 4");
  for (const row of rows.slice(1)) assert.equal(row.querySelector("span[title^=\"At least this many\"]"), null, "a whole count has no mark");
});

test("the alert page says at least, and a whole count reads as it did", async () => {
  const base = { getAgentStatus: async () => P("agent_status_off"), listAllPlaybookRuns: async () => ({ items: [], total: 0, next: null }) };
  const alert = P("alert");
  const open = async (shown) => {
    const out = await mount(document, detail, { path: "/alerts/" + alert.id, params: { id: alert.id }, api: Object.assign({ getAlert: async () => shown }, base) });
    await tick(5);
    return out.el;
  };
  let el = await open(part(alert));
  assert.match(textOf(sectionOf(el, "Why it fired")), /At least 4 matching events in 5m\./);
  assert.match(textOf(sectionOf(el, "Why it fired")), /Matching events\s*At least 4/);
  assert.match(textOf(sectionOf(el, "Matching events")), /Showing 1 of at least 4/);
  el = await open(alert);
  assert.doesNotMatch(textOf(sectionOf(el, "Why it fired")), /[Aa]t least/);
  assert.match(textOf(sectionOf(el, "Matching events")), /Showing 1 of 1/);
});
