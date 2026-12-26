// A number, table or chart that is not the whole truth says so on screen: "Partial" with
// the server's note, "More results exist", "Approximate". Checked on the shared marker,
// a dashboard panel, the search results, Home's top entities and the entity page, which
// also says when an entity was last seen before an empty window.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture, makeCtx } from "./helpers.mjs";
import { me, mount, payload, reset } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const components = await import(join(WEB, "components", "index.js"));
const panels = await import(join(WEB, "pages", "dashboards", "panels.js"));
const results = await import(join(WEB, "pages", "search", "results.js"));
const home = await import(join(WEB, "pages", "home", "panels.js"));
const entityParts = await import(join(WEB, "pages", "entities", "parts.js"));
const entityPage = await import(join(WEB, "pages", "entities", "detail.js"));

const RUN = fixture("POST_v1_dashboards_ID_run.json");
const QUERY = fixture("POST_v1_query.json");
const HOME = fixture("GET_v1_home.json");
const copy = (value) => JSON.parse(JSON.stringify(value));
const NOTE = "The scan stopped at 2,000,000 events; counts are a lower bound.";

function place(node) {
  reset(document);
  document.getElementById("app").appendChild(node);
  return node;
}

test("the marker: nothing for a whole answer, words for each way an answer falls short", () => {
  assert.equal(components.truthMarks({ partial: false, more: false, exact: true, notes: [] }), null);
  assert.equal(components.truthMarks(null), null);
  const partial = place(components.truthMarks({ partial: true, notes: [NOTE] }));
  assert.equal(textOf(partial.querySelector(".truth-mark")), "Partial");
  assert.ok(textOf(partial).includes(NOTE));
  const bare = place(components.truthMarks({ partial: true, notes: [] }));
  assert.match(textOf(bare), /Partial.*a lower bound/);
  const more = place(components.truthMarks({ more: true, approximate: true }));
  assert.deepEqual(more.querySelectorAll(".truth-mark").map((n) => textOf(n)), ["More results exist", "Approximate"]);
  assert.equal(components.truthMarks({ partial: false, notes: [NOTE] }, { notes: false }), null, "a page that prints the notes itself");
  assert.deepEqual(a11yProblems(document), []);
});

test("a dashboard panel read from a capped scan says Partial with the server's note", async () => {
  const ctx = await makeCtx({ path: "/dashboards/d1", me: me("admin"), api: {} });
  const whole = place(panels.panelCard(ctx, RUN.panels[0], { place: false }));
  assert.equal(whole.querySelector(".truth"), null, "a whole answer carries no marker");
  const capped = copy(RUN.panels[0]);
  capped.meta.partial = true;
  capped.meta.notes = [NOTE];
  const card = place(panels.panelCard(ctx, capped, { place: false }));
  assert.equal(textOf(card.querySelector(".truth-mark")), "Partial");
  assert.ok(textOf(card.querySelector(".truth")).includes(NOTE));
  const more = copy(RUN.panels[0]);
  more.meta.more = true;
  assert.equal(textOf(place(panels.panelCard(ctx, more, { place: false })).querySelector(".truth-mark")), "More results exist");
  const cut = copy(RUN.panels[0]);
  cut.data.truncated = true;
  assert.equal(textOf(place(panels.panelCard(ctx, cut, { place: false })).querySelector(".truth-mark")), "More results exist", "a chart cut short by the server");
  assert.deepEqual(a11yProblems(document), []);
});

test("search results: Partial and More results exist stand above the events", async () => {
  const view = results.resultsView({});
  place(view);
  const result = copy(QUERY);
  result.meta.partial = true;
  result.meta.more = true;
  result.meta.notes = [NOTE];
  view.show({ result, view: "table", columns: [], sort: null, text: "*", range: {} });
  await tick(2);
  assert.deepEqual(view.querySelectorAll(".truth-mark").map((n) => textOf(n)), ["Partial", "More results exist"]);
  assert.ok(textOf(view).includes(NOTE), "the note is printed once, as a notice");
  assert.equal(view.querySelectorAll(".truth-note").length, 0);
  view.show({ result: copy(QUERY), view: "table", columns: [], sort: null, text: "*", range: {} });
  assert.equal(view.querySelector(".truth"), null);
});

test("Home's top entities say when only the newest alerts were counted", async () => {
  const ctx = await makeCtx({ path: "/", me: me("admin"), api: {} });
  const data = copy(HOME.top_entities);
  assert.equal(place(home.topEntities(data, ctx)).querySelector(".truth"), null);
  data.truncated = true;
  const card = place(home.topEntities(data, ctx));
  assert.match(textOf(card.querySelector(".truth")), /Partial.*Only the newest alerts were counted/);
  assert.deepEqual(a11yProblems(document), []);
});

test("an entity with nothing in the window says when it was last seen and offers that period", async () => {
  const entity = Object.assign(copy(payload("entities", "entity")), { events: 0, window: { start: "2026-12-17T12:00:00Z", end: "2026-12-24T12:00:00Z" }, last_seen_before_window: "2021-03-04T09:15:20Z" });
  assert.deepEqual(entityParts.beforeWindow(entity), { at: "2021-03-04T09:15:20Z", start: "2021-02-25T09:16:00.000Z", end: "2021-03-04T09:16:00.000Z" });
  assert.equal(entityParts.beforeWindow(Object.assign({}, entity, { events: 3 })), null, "only when the window is empty");
  assert.equal(entityParts.beforeWindow(Object.assign({}, entity, { last_seen_before_window: null })), null);
  assert.equal(entityParts.beforeWindow(Object.assign({}, entity, { last_seen_before_window: { at: "2021-03-04T09:15:20Z" } })).end, "2021-03-04T09:16:00.000Z");
  const { el } = await mount(document, entityPage, { path: "/entities/user/alice", params: { kind: "user", value: "alice" }, role: "analyst", api: { getEntity: async () => entity, getEntityTimeline: async () => ({ items: [], next: null, total: 0 }) } });
  await tick(8);
  assert.match(textOf(el), /No activity in this period\. Last seen .*2021/);
  const link = findByText(el, "Show that period", "a");
  assert.equal(link.getAttribute("href"), "#/entities/user/alice?start=2021-02-25T09%3A16%3A00.000Z&end=2021-03-04T09%3A16%3A00.000Z");
  assert.deepEqual(a11yProblems(document), []);
});
