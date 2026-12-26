// Entities: the risk score. The column and its order and filter on the list, the badge
// with its reasons on the page, and the watch list. The answers are the real server's
// (web/mock/_entity_risk.json, written by web/mockgen/capture.py `_entity_risk`).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { me, mount } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "entities", "index.js"));
const detail = await import(join(WEB, "pages", "entities", "detail.js"));
const risk = await import(join(WEB, "pages", "entities", "risk.js"));

const RISK = fixture("_entity_risk.json");
const LIST = RISK.list;
const PAGE = RISK.page;
const rowsOf = (el) => el.querySelectorAll('table[aria-label="Entities"] tbody tr[data-index]');
const headers = (el) => el.querySelectorAll('table[aria-label="Entities"] thead th').map((th) => textOf(th));
const LEVEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

async function openSearch(api, options) {
  const out = await mount(document, index, Object.assign({ path: "/entities", role: "analyst" }, options || {}, { api: Object.assign({ searchEntities: async () => LIST }, api || {}) }));
  await tick(8);
  return out;
}

test("the risk order and the least risk are read from the URL and sent to the server", () => {
  assert.equal(index.entityFilters({ sort: "risk" }).sort, "risk");
  assert.equal(index.entityFilters({ min_risk: "50" }).minRisk, 50);
  for (const bad of ["0", "101", "high", "12.5", "-3", ""]) assert.equal(index.entityFilters({ min_risk: bad }).minRisk, 0, bad);
  assert.deepEqual(index.entityParams(index.entityFilters({ sort: "risk", min_risk: "25", kind: "user" }), "cur"), { limit: 100, sort: "risk", cursor: "cur", min_risk: 25, kind: "user" });
  // The watch list is answered whole: neither the order nor the filter is sent.
  assert.deepEqual(index.entityParams(index.entityFilters({ sort: "risk", min_risk: "25", watched: "1" })), { limit: 100, watched: "true" });
  assert.deepEqual(risk.RISK_STEPS.map((step) => step.value), [1, 25, 50, 75], "the steps are where the server's levels begin");
});

test("the list shows each score with its level in words, and a row with no events", async () => {
  assert.ok(LIST.items.length >= 5 && LIST.items[0].risk.score >= LIST.items.at(-1).risk.score, "captured in the risk order");
  const { el, calls, ctx } = await openSearch({}, { query: { sort: "risk" } });
  assert.equal(calls("searchEntities")[0].args[0].sort, "risk");
  assert.ok(headers(el).includes("Risk"));
  const rows = rowsOf(el);
  LIST.items.forEach((item, i) => {
    const cell = rows[i].querySelector(".entities-risk-cell");
    assert.equal(textOf(cell), item.risk.score + " " + LEVEL[item.risk.level], item.value);
    // The tooltip is the server's first reason, in its words.
    assert.equal(cell.querySelector(".badge").getAttribute("title"), item.risk.reasons[0].text);
  });
  assert.equal(el.querySelector('select[name="sort"]').value, "risk");
  assert.deepEqual(a11yProblems(document), []);

  // An entity an alert names can have no event in the period: 0, not a dash.
  const quiet = Object.assign({}, LIST, { items: [Object.assign({}, LIST.items[0], { events: 0, events_7d: 0, sources: [], first_seen_at: null, last_seen_at: null })], total: 1, next: null });
  const none = await openSearch({ searchEntities: async () => quiet }, { query: { sort: "risk" } });
  const cells = rowsOf(none.el)[0].querySelectorAll("td").map((td) => textOf(td));
  assert.equal(cells[headers(none.el).indexOf("Events")], "0");
  // A score that may be too low says so.
  const partial = Object.assign({}, LIST, { items: [Object.assign({}, LIST.items[0], { risk: Object.assign({}, LIST.items[0].risk, { score: 40, level: "medium", partial: true }) })], capped: [{ what: "risk", kind: null, field: null, limit: 2000 }], notes: ["The risk scores are made from the newest 2,000 alerts of the last 7 days; there are more, so a score may be too low."], partial: true });
  const low = await openSearch({ searchEntities: async () => partial });
  assert.equal(textOf(rowsOf(low.el)[0].querySelector(".entities-risk-cell")), "\u2265 40 Medium");
  assert.match(textOf(low.el.querySelector(".entities-notes-bar")), /a score may be too low/);

  // Choosing a least risk writes the URL and asks the server.
  const pick = el.querySelector('select[name="min_risk"]');
  pick.value = "50";
  fire(pick, "change");
  await tick(8);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { min_risk: "50" }, push: true });
  assert.equal(calls("searchEntities").at(-1).args[0].min_risk, 50);
});

test("without a risk from the server there is no Risk column, and no risk controls for a role without alerts", async () => {
  const who = me("ingest");
  const blind = Object.assign({}, who, { permissions: ["entities:read"] });
  const noRisk = Object.assign({}, LIST, { items: LIST.items.map((item) => Object.assign({}, item, { risk: null, alerts_7d: null })) });
  const { el } = await openSearch({ searchEntities: async () => noRisk }, { me: blind });
  assert.equal(headers(el).includes("Risk"), false);
  assert.equal(Boolean(el.querySelector('select[name="min_risk"]')), false);
  assert.equal(Boolean(el.querySelector('select[name="sort"]')), false);
  assert.deepEqual(a11yProblems(document), []);
  // A least risk from the URL that is not one of the steps is still shown as chosen.
  const odd = await openSearch({}, { query: { min_risk: "40" } });
  assert.equal(odd.el.querySelector('select[name="min_risk"]').value, "40");
  assert.equal(odd.calls("searchEntities")[0].args[0].min_risk, 40);
  // Nothing scores that high: the empty state says who can have a score at all.
  const empty = await openSearch({ searchEntities: async () => Object.assign({}, LIST, { items: [], total: 0, next: null }), getIndexes: async () => ({ items: [] }) }, { query: { min_risk: "75" } });
  assert.match(textOf(empty.el), /Only entities named by an alert of the last 7 days, or on the watch list, have a risk score\./);
});

test("the search box says how the server matches words", async () => {
  const { el } = await openSearch();
  const box = el.querySelector('input[name="q"]');
  assert.equal(box.getAttribute("placeholder"), "alice, 198.51, build-01");
  assert.match(textOf(el.querySelector(".entities-search")), /Whole words; the last one may be the beginning of a word: ali finds alice, 198\.51 finds 198\.51\.100\.7\./);
});

test("the entity page: the badge opens the reasons, which add up to the score", async () => {
  const params = { kind: PAGE.kind, value: PAGE.value };
  const open = async (entity, options) => {
    const out = await mount(document, detail, Object.assign({ path: "/entities/" + params.kind + "/" + params.value, params, role: "admin", api: { getEntity: async () => entity, getEntityTimeline: async () => ({ items: [], total: 0, next: null }) } }, options || {}));
    await tick(8);
    return out;
  };
  const { el } = await open(PAGE);
  const badge = el.querySelector(".entities-risk");
  assert.equal(textOf(badge.querySelector("summary")), "Risk " + PAGE.risk.score + " \u00b7 " + LEVEL[PAGE.risk.level]);
  assert.equal(badge.querySelector("summary").getAttribute("aria-label"), "Risk " + PAGE.risk.score + " of 100, " + PAGE.risk.level + ". Show why.");
  const lines = badge.querySelectorAll(".entities-risk-reason");
  assert.equal(lines.length, PAGE.risk.reasons.length);
  const shown = lines.map((li) => Number(textOf(li.querySelector(".entities-risk-points")).replace("+", "")));
  assert.deepEqual(shown, PAGE.risk.reasons.map((reason) => reason.points));
  assert.equal(shown.reduce((sum, n) => sum + n, 0), PAGE.risk.score, "the points shown add up to the score shown");
  // A rule line names the rule, links to it, and prints the server's sentence.
  const first = PAGE.risk.reasons.find((reason) => reason.what === "rule");
  const line = lines[PAGE.risk.reasons.indexOf(first)];
  assert.equal(findByText(line, first.rule_name, "a").getAttribute("href"), "#/detections/" + encodeURIComponent(first.rule_id));
  assert.ok(textOf(line).includes("(" + first.alerts + (first.alerts === 1 ? " alert" : " alerts")));
  assert.ok(textOf(line).includes(first.text));
  for (const other of PAGE.risk.reasons.filter((reason) => reason.what !== "rule")) assert.ok(textOf(badge).includes(other.text), other.what);
  assert.match(textOf(badge.querySelector(".entities-risk-foot")), new RegExp("^Made of " + PAGE.risk.alerts + " alerts? from .* to .*\\. The points above add up to the score\\."));
  assert.equal(Boolean(badge.querySelector(".entities-risk-partial")), false);
  assert.deepEqual(a11yProblems(document), []);

  // On the watchlist: the server adds a line, and the page prints it.
  const watched = await open(RISK.watched_page);
  assert.ok(textOf(watched.el.querySelector(".entities-risk")).includes("It is on the watchlist."));
  assert.ok(RISK.watched_page.risk.reasons.some((reason) => reason.what === "watchlist"));
  // A score that may be too low: the server's own sentence from partial_notes.
  const note = "The risk score is made from the newest 2,000 alerts of the last 7 days; there are more, so it may be too low.";
  const cut = await open(Object.assign({}, PAGE, { risk: Object.assign({}, PAGE.risk, { partial: true }), partial: true, partial_notes: Object.assign({}, PAGE.partial_notes, { risk: note }) }));
  assert.equal(textOf(cut.el.querySelector(".entities-risk-partial")), note);
  assert.match(textOf(cut.el.querySelector(".entities-risk summary")), /^Risk \u2265 /);
  // No risk from the server (a role without alerts:read): no badge.
  const none = await open(Object.assign({}, PAGE, { risk: null }));
  assert.equal(Boolean(none.el.querySelector(".entities-risk")), false);
});

test("watching an entity asks the server for the score again", async () => {
  const params = { kind: PAGE.kind, value: PAGE.value };
  let watched = false;
  const out = await mount(document, detail, { path: "/entities/" + params.kind + "/" + params.value, params, role: "admin", api: {
    getEntity: async () => (watched ? RISK.watched_page : PAGE),
    getEntityTimeline: async () => ({ items: [], total: 0, next: null }),
    updateEntity: async () => { watched = true; return { kind: PAGE.kind, value: PAGE.value, watched: true, tags: [], notes: [], updated_at: "2026-12-24T12:00:00Z" }; },
  } });
  await tick(8);
  assert.equal(textOf(out.el.querySelector(".entities-risk")).includes("It is on the watchlist."), false);
  fire(findByText(out.el, "Watch", "button"), "click");
  await tick(10);
  assert.equal(out.calls("getEntity").length, 2);
  assert.ok(textOf(out.el.querySelector(".entities-risk")).includes("It is on the watchlist."));
  // The watch list itself carries the risk of each row.
  const list = await openSearch({ searchEntities: async () => RISK.watchlist }, { query: { watched: "1" } });
  const row = rowsOf(list.el)[0];
  const item = RISK.watchlist.items[0];
  assert.equal(textOf(row.querySelector(".entities-risk-cell")), item.risk.score + " " + LEVEL[item.risk.level]);
});
