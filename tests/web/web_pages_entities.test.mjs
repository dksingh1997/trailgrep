// pages/entities: the entity search and the entity page (summary, activity, timeline,
// related entities, alerts, cases, enrichment, notes, tags, watch list) in every state
// and for each role, over payloads captured from the server
// (tests/web/payloads/entities/capture.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { payload, apiError, rejects, me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "entities", "index.js"));
const detail = await import(join(WEB, "pages", "entities", "detail.js"));
const parts = await import(join(WEB, "pages", "entities", "parts.js"));

const P = (name) => payload("entities", name);
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

async function openSearch(api, options) {
  const out = await mount(document, index, Object.assign({ path: "/entities", api, role: "analyst" }, options || {}));
  await tick(5);
  return out;
}

async function openEntity(api, options) {
  const o = options || {};
  const params = o.params || { kind: "user", value: "alice" };
  const base = { getEntity: async () => P("entity"), getEntityTimeline: async () => P("timeline") };
  const out = await mount(document, detail, Object.assign({ path: "/entities/" + params.kind + "/" + params.value, params, role: "analyst", api: Object.assign(base, api || {}) }, o));
  await tick(5);
  return out;
}

test("entity search: the filters come from the URL and become the request", () => {
  assert.deepEqual(index.entityFilters({}), { q: "", kind: "", watched: false, sort: "", minRisk: 0, start: "", end: "" });
  assert.deepEqual(index.entityFilters({ q: " alice ", kind: "user", watched: "1" }), { q: "alice", kind: "user", watched: true, sort: "", minRisk: 0, start: "", end: "" });
  // The server ranks by events (its default, not sent) or by alerts; a page after the
  // first is asked for with the cursor the server gave. The watch list takes neither.
  assert.equal(index.entityFilters({ sort: "alerts" }).sort, "alerts");
  assert.equal(index.entityFilters({ sort: "name" }).sort, "");
  assert.deepEqual(index.entityParams(index.entityFilters({ sort: "alerts", kind: "resource" }), "abc"), { limit: 100, sort: "alerts", cursor: "abc", kind: "resource" });
  assert.deepEqual(index.entityParams(index.entityFilters({ sort: "alerts", watched: "1" }), "abc"), { limit: 100, watched: "true" });
  // A period in the URL replaces the server's last 7 days; "all" goes out as a time.
  assert.deepEqual(index.entityParams(index.entityFilters({ start: "2018-08-01T00:00:00Z", end: "2018-09-01T00:00:00Z" })), { limit: 100, start: "2018-08-01T00:00:00Z", end: "2018-09-01T00:00:00Z" });
  assert.deepEqual(index.entityParams(index.entityFilters({ start: "all" })), { limit: 100, start: "1970-01-01T00:00:00Z", end: "now" });
  assert.deepEqual(index.entityParams(index.entityFilters({ start: "yesterday-ish" })), { limit: 100 }, "an unusable period is not sent");
  assert.equal(index.entityFilters({ kind: "planet" }).kind, "");
  assert.deepEqual(index.entityParams(index.entityFilters({})), { limit: 100 });
  assert.deepEqual(index.entityParams(index.entityFilters({ q: "198.51.100.7", kind: "ip", watched: "true" })), { limit: 100, q: "198.51.100.7", kind: "ip", watched: "true" });
});

test("the search lists entities with kind, sources, counts and a link to each page", async () => {
  let answer;
  const { el, ctx } = await openSearch({ searchEntities: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(P("search"));
  await tick(5);
  assert.deepEqual(ctx.calls[0].args[0], { limit: 100 });
  const rows = rowsOf(el);
  assert.equal(rows.length, 6);
  assert.match(textOf(rows[0]), /User\s*alice\s*aws:cloudtrail, okta:system\s*24\s*1/);
  assert.equal(rows[0].querySelector("a").getAttribute("href"), "#/entities/user/alice");
  const mail = rows.find((r) => /alice@example\.com/.test(textOf(r)));
  assert.equal(mail.querySelector("a").getAttribute("href"), "#/entities/user/alice%40example.com", "the value is encoded into the path");
  assert.match(textOf(el.querySelector(".entities-summary")), /6 entities shown/);
  fire(rows[2], "click");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/entities/ip/198.51.100.7", query: {} });
  assert.deepEqual(a11yProblems(document), []);
});

test("searching and choosing a kind change the URL and the request; the page ignores its own echo", async () => {
  const { el, ctx, calls, page } = await openSearch({ searchEntities: async (q) => (q.kind === "ip" ? P("search_ip") : q.q === "nobody" ? P("search_none") : q.q ? P("search_users") : P("search")) });
  el.querySelector('input[name="q"]').value = "alice";
  fire(el.querySelector("form.entities-search"), "submit");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { q: "alice" }, push: true });
  assert.deepEqual(calls("searchEntities").at(-1).args[0], { limit: 100, q: "alice" });
  assert.equal(rowsOf(el).length, 3);
  const n = calls("searchEntities").length;
  page.update(Object.assign({}, ctx, { query: { q: "alice" } }));
  await tick(5);
  assert.equal(calls("searchEntities").length, n, "the router's echo of the same query loads nothing");

  const kind = el.querySelector('select[name="kind"]');
  kind.value = "ip";
  fire(kind, "change");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { kind: "ip" }, push: true });
  assert.equal(calls("searchEntities").at(-1).args[0].kind, "ip");
  assert.equal(rowsOf(el).length, 1);

  // Back and forward: the app hands the page the new query.
  page.update(Object.assign({}, ctx, { query: { q: "nobody", kind: "user" } }));
  await tick(5);
  assert.equal(el.querySelector('input[name="q"]').value, "nobody");
  assert.match(textOf(el), /No entity matches/);
  assert.equal(findByText(el, "Open nobody anyway", "a").getAttribute("href"), "#/entities/user/nobody");
  fire(findByText(el, "Clear the search", "button"), "click");
  await tick(5);
  assert.deepEqual(calls("searchEntities").at(-1).args[0], { limit: 100 });
  assert.deepEqual(a11yProblems(document), []);
});

test("the search says what to do when there is nothing, when it fails and when the role lacks it", async () => {
  const empty = await openSearch({ searchEntities: async () => P("search_none") });
  assert.match(textOf(empty.el), /No entities seen yet/);
  assert.equal(findByText(empty.el, "Open connections", "a").getAttribute("href"), "#/connections");
  assert.deepEqual(a11yProblems(document), []);

  let fail = true;
  const broken = await openSearch({ searchEntities: async () => { if (fail) throw apiError("entities", "search_invalid"); return P("search"); } }, { query: { q: "x" } });
  assert.match(textOf(broken.el.querySelector(".error-panel")), /Could not search entities.*kind must be one of/);
  fail = false;
  fire(findByText(broken.el, "Retry", "button"), "click");
  await tick(5);
  assert.equal(rowsOf(broken.el).length, 6);

  const refused = await openSearch({ searchEntities: rejects("entities", "search_forbidden") });
  assert.match(textOf(refused.el), /Your role cannot open entity pages.*entities:read/);
  const none = await openSearch({ searchEntities: async () => P("search") }, { role: "ingest" });
  assert.deepEqual(none.names(), [], "nothing is asked for without entities:read");
  assert.match(textOf(none.el), /needs the permission entities:read/);
  assert.deepEqual(a11yProblems(document), []);

  const sampled = await openSearch({ searchEntities: async () => Object.assign({}, P("search"), { partial: true, total: 240, notes: ["Only the newest 5,000 events were read."] }) });
  assert.match(textOf(sampled.el), /6 entities shown of 240/);
  // One banner, in the server's words; nothing of the page's own beside it.
  const banners = sampled.el.querySelectorAll(".entities-notes-bar .notice");
  assert.equal(banners.length, 1);
  assert.match(textOf(banners[0]), /Only the newest 5,000 events were read\./);
  assert.doesNotMatch(textOf(sampled.el), /sample of recent events/);
  // A partial answer that came without words gets none of the page's own either.
  const bare = await openSearch({ searchEntities: async () => Object.assign({}, P("search"), { partial: true, notes: [] }) });
  assert.equal(textOf(bare.el.querySelector(".entities-notes-bar")), "");
  assert.deepEqual(a11yProblems(document), []);
});

test("the list is the server's ranking: order, more pages by cursor, and figures that are bounds", async () => {
  // What the real server answers over the demo data (web/mock/GET_v1_entities.json):
  // one page of the ranking, the cursor of the next, nothing cut short.
  const first = fixture("GET_v1_entities.json");
  assert.equal(first.partial, false);
  assert.deepEqual(first.capped, []);
  assert.equal(typeof first.next, "string");
  assert.ok(first.items.some((item) => item.kind === "resource"), "the demo data has resources");
  const second = { items: [{ kind: "resource", value: "arn:aws:s3:::example-archive", sources: ["aws:cloudtrail"], events: 12400, events_7d: 12400, events_exact: false, alerts_7d: 3, first_seen_at: first.items[0].first_seen_at, last_seen_at: first.items[0].last_seen_at, watched: false, tags: [], notes: 0 }], total: first.total, next: null, sort: "events", partial: true, capped: [{ what: "events", kind: null, field: null, limit: 20 }, { what: "alerts_7d", kind: null, field: null, limit: 1000 }, { what: "values", kind: "ip", field: "ecs.source.ip", limit: 1000 }], notes: ["For 1 of the entities on this page, events is an upper bound: the value is in more than one field of the same source and the events were not counted again. Open the entity for its exact figures.", "alerts_7d counts the newest 1,000 alerts of the week only; the week holds more."] };
  const { el, ctx, calls } = await openSearch({ searchEntities: async (q) => (q.cursor ? second : first) });
  assert.deepEqual(ctx.calls[0].args[0], { limit: 100 });
  assert.equal(rowsOf(el).length, first.items.length);
  assert.equal(textOf(el.querySelector(".entities-notes-bar")), "", "the server said nothing, so no banner");
  assert.match(textOf(el.querySelector(".entities-summary")), new RegExp(first.items.length + " entities shown of " + first.total.toLocaleString("en-US") + "\\."));
  assert.match(textOf(el.querySelector(".entities-summary")), /Events are counted over the last 7 days\./);
  // A resource has a label and a page like every other kind.
  const resource = rowsOf(el).find((row) => /^Resource/.test(textOf(row)));
  assert.match(resource.querySelector("a").getAttribute("href"), /^#\/entities\/resource\//);
  // The exact figures are printed bare.
  assert.equal(el.querySelectorAll(".entities-bound").length, 0);

  // The next page is asked for with the server's cursor and added below.
  fire(findByText(el, "Load more", "button"), "click");
  await tick(5);
  assert.deepEqual(calls("searchEntities").at(-1).args[0], { limit: 100, cursor: first.next });
  const rows = rowsOf(el);
  assert.equal(rows.length, first.items.length + 1);
  const last = rows.at(-1);
  // An upper bound and a lower bound are printed as such, with the reason on hover.
  assert.match(textOf(last), /\u2264 12,400\s*\u2265 3/);
  assert.match(last.querySelector(".entities-bound").getAttribute("title"), /^At most 12,400: /);
  assert.equal(Boolean(findByText(el, "Load more", "button")), false, "the last page has no cursor");
  // What was cut short is said once, in the server's words, and the total is a floor.
  const banners = el.querySelectorAll(".entities-notes-bar .notice");
  assert.equal(banners.length, 1);
  assert.match(textOf(banners[0]), /events is an upper bound.*alerts_7d counts the newest 1,000 alerts/);
  assert.match(textOf(el.querySelector(".entities-summary")), /entities shown of at least /);
  assert.deepEqual(a11yProblems(document), []);

  // Ordering by alerts goes into the URL and the request.
  const order = el.querySelector('select[name="sort"]');
  order.value = "alerts";
  fire(order, "change");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { sort: "alerts" }, push: true });
  assert.deepEqual(calls("searchEntities").at(-1).args[0], { limit: 100, sort: "alerts" });
  // A role that cannot read alerts is not offered an order by them.
  const analyst = me("analyst");
  const reader = await openSearch({ searchEntities: async () => first }, { me: Object.assign({}, analyst, { permissions: analyst.permissions.filter((p) => !p.startsWith("alerts:")) }) });
  assert.equal(Boolean(reader.el.querySelector('select[name="sort"]')), false);

  assert.deepEqual([...index.cappedSet({ capped: [{ what: "sample" }, { what: "field" }, null, {}] })], ["sample", "field"]);
  assert.deepEqual([...index.cappedSet(null)], []);
});

test("the watch list is its own request and shows dashes where it has no counts", async () => {
  const { el, ctx, calls } = await openSearch({ searchEntities: async () => P("watchlist") }, { query: { watched: "1" } });
  assert.deepEqual(ctx.calls[0].args[0], { limit: 100, watched: "true" });
  assert.equal(el.querySelector('input[name="watched"]').checked, true);
  const rows = rowsOf(el);
  assert.equal(rows.length, 1);
  assert.match(textOf(rows[0]), /User\s*alice.*Watched/);
  assert.doesNotMatch(textOf(rows[0]), /null|undefined/);
  const box = el.querySelector('input[name="watched"]');
  box.checked = false;
  fire(box, "change");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { watched: null }, push: true });
  assert.deepEqual(calls("searchEntities").at(-1).args[0], { limit: 100 });

  const nothing = await openSearch({ searchEntities: async () => ({ items: [], total: 0, next: null }) }, { query: { watched: "1" } });
  assert.match(textOf(nothing.el), /Nothing is on the watch list/);
  const refused = await openSearch({ searchEntities: rejects("entities", "watchlist_forbidden") }, { query: { watched: "1" } });
  assert.match(textOf(refused.el), /Your role cannot see the watch list/);
  assert.deepEqual(a11yProblems(document), []);
});

test("activity is stacked by source, one bar per day", () => {
  const data = parts.activityData(P("entity"));
  assert.equal(data.categories.length, 31);
  assert.equal(data.categories.at(-2), "20 Dec");
  assert.deepEqual(data.series.map((s) => s.name), ["aws:cloudtrail", "okta:system"]);
  assert.equal(data.series[0].values.reduce((a, b) => a + b, 0), 18);
  assert.equal(data.series[1].values.at(-1), 6);
  assert.deepEqual(parts.activityData(P("entity_unseen")).series, []);
});

test("the entity page shows the summary, activity, sources, timeline, relations, alerts and cases", async () => {
  let answer;
  const { el, ctx } = await openEntity({ getEntity: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(P("entity"));
  await tick(5);
  assert.deepEqual(ctx.calls[0].args.slice(0, 3), ["user", "alice", {}]);
  assert.deepEqual(ctx.calls[1].args.slice(0, 3), ["user", "alice", { limit: 50 }]);
  assert.equal(textOf(el.querySelector("h1")), "alice");
  assert.equal(findByText(el.querySelector(".alerts-kit-crumbs"), "User", "a").getAttribute("href"), "#/entities?kind=user");

  const entity = P("entity");
  const open = findByText(el.querySelector(".page-actions"), "Open in Search", "a");
  const href = decodeURIComponent(open.getAttribute("href"));
  assert.ok(href.startsWith("#/search?"));
  assert.ok(href.includes('ecs.user.name="alice"'), "the exact query the server searched with");
  assert.ok(href.includes("start=" + entity.window.start) && href.includes("end=" + entity.window.end), "and the same window");

  assert.match(textOf(sectionOf(el, "Summary")), /Events in the window\s*24.*Alerts, last 7 days\s*1.*Sources\s*2/);
  assert.match(textOf(sectionOf(el, "Summary")), /First seen.*Last seen.*Window/);
  assert.match(textOf(sectionOf(el, "Activity")), /Events by source/);
  assert.equal(rowsOf(sectionOf(el, "Sources")).length, 2);

  const timeline = sectionOf(el, "Timeline");
  assert.equal(timeline.querySelectorAll("li.entities-event").length, 10);
  assert.match(textOf(timeline), /Showing 10 of 24, newest first/);
  assert.match(textOf(timeline.querySelector("li.entities-event")), /okta:system\s*Success\s*as actor\s*user\.session\.start by alice/);
  assert.equal(timeline.querySelector("li.entities-event a").getAttribute("href"), "#/entities/ip/198.51.100.7");

  const related = sectionOf(el, "Related entities");
  assert.equal(rowsOf(related).length, 4);
  assert.equal(findByText(related, "build-01", "a").getAttribute("href"), "#/entities/host/build-01");
  const alert = entity.alerts[0];
  assert.equal(findByText(sectionOf(el, "Related alerts"), alert.title, "a").getAttribute("href"), "#/alerts/" + alert.id);
  assert.equal(findByText(sectionOf(el, "Related alerts"), "In a case", "a").getAttribute("href"), "#/alerts/cases/" + alert.case_id);
  assert.equal(findByText(sectionOf(el, "Related cases"), entity.cases[0].title, "a").getAttribute("href"), "#/alerts/cases/" + entity.cases[0].id);
  assert.match(textOf(sectionOf(el, "Related cases")), /1 linked alert about it/);
  assert.match(textOf(sectionOf(el, "Notes and tags")), /finance.*analyst-user.*Works in finance; travels often\./);
  assert.match(textOf(sectionOf(el, "Enrichment")), /Lookup tables are not available/);
  assert.deepEqual(a11yProblems(document), []);
});

test("the timeline loads older events with the server's cursor; a window in the URL is passed on", async () => {
  const seen = [];
  const { el, calls } = await openEntity({ getEntityTimeline: async (kind, value, q) => { seen.push(q); return q.cursor ? P("timeline_page2") : P("timeline"); } }, { query: { start: "-7d", end: "now" } });
  assert.deepEqual(calls("getEntity")[0].args[2], { start: "-7d", end: "now" });
  assert.deepEqual(seen[0], { limit: 50, start: "-7d", end: "now" });
  const timeline = sectionOf(el, "Timeline");
  fire(findByText(timeline, "Load older events", "button"), "click");
  await tick(5);
  assert.equal(seen[1].cursor, P("timeline").next);
  assert.equal(timeline.querySelectorAll("li.entities-event").length, 20);
  assert.match(textOf(timeline), /Showing 20 of 24/);
  assert.equal(findByText(timeline, "Load older events", "button").hidden, false, "page two has a cursor too");

  let fail = true;
  const broken = await openEntity({ getEntityTimeline: async () => { if (fail) throw Object.assign(new Error("The index is busy."), { status: 503, code: "unavailable" }); return P("timeline"); } });
  const section = sectionOf(broken.el, "Timeline");
  assert.match(textOf(section.querySelector(".error-panel")), /Could not load the timeline.*The index is busy\./);
  assert.ok(sectionOf(broken.el, "Summary"), "the rest of the page is still there");
  fail = false;
  fire(findByText(section, "Retry", "button"), "click");
  await tick(5);
  assert.equal(section.querySelectorAll("li.entities-event").length, 10);
});

test("an analyst watches, tags and annotates an entity; the server's refusal sits beside the field", async () => {
  const sent = [];
  let refuseNote = true;
  const api = {
    // PATCH answers the stored view: the notes it already has, and the change.
    updateEntity: async (kind, value, body) => { sent.push(["update", kind, value, body]); return Object.assign({}, P("entity_updated"), { notes: P("entity").notes }, body); },
    addEntityNote: async (kind, value, body) => { sent.push(["note", kind, value, body]); if (refuseNote) throw apiError("entities", "note_invalid"); return Object.assign({}, P("note_added"), { id: "note_new", text: body.text }); },
    deleteEntityNote: async (kind, value, id) => { sent.push(["delete", kind, value, id]); return { deleted: true, id }; },
  };
  const { el } = await openEntity(api);
  assert.match(textOf(el.querySelector(".page-actions")), /On the watch list/);
  fire(findByText(el, "Stop watching", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0], ["update", "user", "alice", { watched: false }]);
  assert.ok(findByText(el, "Watch", "button"), "the button now offers the opposite");
  assert.doesNotMatch(textOf(el.querySelector(".page-actions")), /On the watch list/);
  assert.match(textOf(toasts(document)), /Removed from the watch list/);

  let notes = sectionOf(el, "Notes and tags");
  const tagForm = notes.querySelector("form.entities-inline-form");
  fire(tagForm, "submit");
  await tick(5);
  assert.match(textOf(tagForm.querySelector(".field-error")), /Type a tag/);
  tagForm.querySelector('input[name="tag"]').value = "finance";
  fire(tagForm, "submit");
  await tick(5);
  assert.match(textOf(tagForm.querySelector(".field-error")), /already has this tag/);
  assert.equal(sent.length, 1);
  tagForm.querySelector('input[name="tag"]').value = " vip ";
  fire(tagForm, "submit");
  await tick(5);
  assert.deepEqual(sent[1], ["update", "user", "alice", { tags: ["finance", "vip"] }]);
  notes = sectionOf(el, "Notes and tags");
  assert.equal(notes.querySelectorAll(".entities-tags .chip").length, 2);
  fire(notes.querySelector('button[aria-label="Remove finance"]'), "click");
  await tick(5);
  assert.deepEqual(sent[2], ["update", "user", "alice", { tags: ["vip"] }]);

  notes = sectionOf(el, "Notes and tags");
  const noteForm = notes.querySelectorAll("form").find((f) => f.querySelector("textarea"));
  noteForm.querySelector("textarea").value = "  ";
  fire(noteForm, "submit");
  await tick(5);
  assert.deepEqual(sent[3], ["note", "user", "alice", { text: "  " }]);
  assert.match(textOf(noteForm.querySelector(".field-error")), /text is required/);
  refuseNote = false;
  noteForm.querySelector("textarea").value = "Confirmed with their manager.";
  fire(noteForm, "submit");
  await tick(5);
  notes = sectionOf(el, "Notes and tags");
  assert.equal(notes.querySelectorAll(".entities-notes > li").length, 2);
  assert.match(textOf(notes), /Confirmed with their manager\./);

  fire(notes.querySelector('button[aria-label^="Delete the note by analyst-user"]'), "click");
  const dialog = overlays(document).querySelector('[role="alertdialog"], [role="dialog"]');
  assert.match(textOf(dialog), /Delete this note\?/);
  assert.deepEqual(a11yProblems(document), []);
  fire(findByText(dialog, "Delete the note", "button"), "click");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["delete", "user", "alice", P("entity").notes[0].id]);
  assert.equal(sectionOf(el, "Notes and tags").querySelectorAll(".entities-notes > li").length, 1);
  assert.deepEqual(a11yProblems(document), []);
});

test("a reader sees notes and tags but cannot change them; hidden parts say which permission is missing", async () => {
  const { el } = await openEntity({ getEntity: async () => P("entity_as_reader") }, { role: "reader" });
  const notes = sectionOf(el, "Notes and tags");
  assert.match(textOf(notes), /finance.*Works in finance/);
  assert.equal(notes.querySelector("form"), null);
  assert.equal(notes.querySelector("button"), null);
  assert.equal(findByText(el, "Stop watching", "button"), null);
  assert.match(textOf(el.querySelector(".page-actions")), /On the watch list/);
  assert.ok(findByText(el.querySelector(".page-actions"), "Open in Search", "a"));

  // What the server answers a role with entities:read only (EntityService.summary).
  const bare = Object.assign({}, P("entity"), { alerts: null, alerts_7d: 0, cases: null, notes: null, tags: null, watched: null, updated_at: null, hidden: ["alerts", "cases", "notes"], _handwritten: true });
  const who = { user: { name: "Entity viewer" }, roles: ["entity_viewer"], permissions: ["entities:read"] };
  const limited = await openEntity({ getEntity: async () => bare }, { me: who });
  assert.match(textOf(sectionOf(limited.el, "Related alerts")), /cannot see alerts.*alerts:read/);
  assert.match(textOf(sectionOf(limited.el, "Related cases")), /cannot see cases.*cases:read/);
  assert.match(textOf(sectionOf(limited.el, "Notes and tags")), /cannot see notes.*cases:read/);
  assert.doesNotMatch(textOf(sectionOf(limited.el, "Summary")), /Alerts, last 7 days/);
  assert.equal(findByText(limited.el.querySelector(".page-actions"), "Open in Search", "a"), null, "no query:run, no way into Search");
  assert.deepEqual(a11yProblems(document), []);

  const refused = await openEntity({ updateEntity: rejects("entities", "update_forbidden") });
  fire(findByText(refused.el, "Stop watching", "button"), "click");
  await tick(5);
  assert.match(textOf(toasts(document)), /Could not stop watching this entity.*cases:write/);
  assert.ok(findByText(refused.el, "Stop watching", "button"), "nothing changed on the page");
});

test("an address shows what is known about it; an entity nobody has seen says so", async () => {
  const ip = await openEntity({ getEntity: async () => P("entity_ip") }, { params: { kind: "ip", value: "198.51.100.7" } });
  assert.deepEqual(ip.calls("getEntity")[0].args.slice(0, 2), ["ip", "198.51.100.7"]);
  assert.match(textOf(sectionOf(ip.el, "Enrichment")), /An address reserved for documentation.*Routable on the internet\s*No/);
  assert.match(textOf(sectionOf(ip.el, "Related cases")), /No case involves it/);
  assert.ok(findByText(ip.el, "Watch", "button"));

  const listed = Object.assign({}, P("entity_ip"), {
    _handwritten: true,
    enrichment: Object.assign({}, P("entity_ip").enrichment, { notes: [], tables_checked: ["geoip_demo", "intel_demo"] }),
    lookups: { geoip: { country_iso_code: "ZZ", country_name: "Exampleland", city: "Sample City", asn: 64500, as_org: "Example Net", table: "geoip_demo" }, intel: [{ feed: "intel_demo", match: "198.51.100.7", first_listed_at: "2026-12-01", confidence: 80, source: "example", type: "scanner" }] },
  });
  const hit = await openEntity({ getEntity: async () => listed }, { params: { kind: "ip", value: "198.51.100.7" } });
  const enrichment = sectionOf(hit.el, "Enrichment");
  assert.match(textOf(enrichment), /1 threat intelligence match/);
  assert.match(textOf(enrichment), /Exampleland, ZZ.*Sample City.*AS64500 Example Net/);
  assert.equal(findByText(enrichment, "intel_demo", "a").getAttribute("href"), "#/library?tab=lookups&table=intel_demo");
  assert.match(textOf(enrichment), /scanner, example, confidence 80, listed 2026-12-01/);

  const unseen = await openEntity({ getEntity: async () => P("entity_unseen"), getEntityTimeline: async () => P("timeline_empty") }, { params: { kind: "user", value: "nobody" } });
  assert.match(textOf(unseen.el), /No event in this window names this user/);
  assert.match(textOf(sectionOf(unseen.el, "Activity")), /No activity in this window/);
  assert.match(textOf(sectionOf(unseen.el, "Timeline")), /No events in this window/);
  assert.match(textOf(sectionOf(unseen.el, "Related entities")), /Nothing else appears with it/);
  assert.match(textOf(sectionOf(unseen.el, "Related alerts")), /No alert names it/);
  assert.equal(sectionOf(unseen.el, "Sources"), null);
  assert.match(textOf(sectionOf(unseen.el, "Summary")), /Not seen in this window/);
  assert.deepEqual(a11yProblems(document), []);
});

test("the entity page explains a failed load, a refusal, an unknown kind and a missing permission", async () => {
  let fail = true;
  const broken = await openEntity({ getEntity: async () => { if (fail) throw apiError("entities", "entity_invalid"); return P("entity"); } });
  assert.match(textOf(broken.el.querySelector(".error-panel")), /Could not load this entity.*kind must be one of/);
  assert.equal(broken.calls("getEntityTimeline").length, 0);
  fail = false;
  fire(findByText(broken.el, "Retry", "button"), "click");
  await tick(5);
  assert.ok(sectionOf(broken.el, "Summary"));

  const refused = await openEntity({ getEntity: rejects("entities", "search_forbidden") });
  assert.match(textOf(refused.el), /Your role cannot open entity pages.*entities:read/);
  assert.equal(findByText(refused.el, "Search entities", "a").getAttribute("href"), "#/entities");

  const odd = await openEntity({}, { params: { kind: "planet", value: "mars" } });
  assert.deepEqual(odd.names(), []);
  assert.match(textOf(odd.el), /There is no entity kind called planet/);
  assert.equal(findByText(odd.el, "Search entities", "a").getAttribute("href"), "#/entities?q=mars");

  const none = await openEntity({}, { role: "ingest" });
  assert.deepEqual(none.names(), []);
  assert.match(textOf(none.el), /needs the permission entities:read/);
  assert.deepEqual(a11yProblems(document), []);
});

test("entities: an empty week offers the period that holds the events, and says which period is shown", async () => {
  const old = { items: [{ name: "bots", builtin: false, events: 900, earliest_at: "2018-08-10T00:00:00Z", latest_at: "2018-08-31T23:59:10Z" }] };
  const asked = [];
  const api = {
    searchEntities: async (query) => { asked.push(query); return query.start ? P("search") : { items: [], total: 0, next: null }; },
    listIndexes: async () => old,
  };
  const { el, ctx } = await openSearch(api, { role: "admin" });
  await tick(5);
  const offer = el.querySelector(".jump-offer");
  assert.match(textOf(offer), /No entity was seen in the last 7 days\. The index bots holds events from /);
  findByText(offer, "Show that period", "button").click();
  await tick(5);
  assert.deepEqual(asked.at(-1), { limit: 100, start: "2018-08-10T00:00:00Z", end: "2018-09-01T00:00:00Z" });
  assert.deepEqual(ctx.navigations.at(-1).patch, { start: "2018-08-10T00:00:00Z", end: "2018-09-01T00:00:00Z" });
  assert.match(textOf(el.querySelector(".entities-summary")), /Period: /);
  assert.equal(el.querySelector(".jump-offer"), null);
  findByText(el.querySelector(".entities-summary"), "Show the last 7 days", "button").click();
  await tick(5);
  assert.deepEqual(asked.at(-1), { limit: 100 });
  assert.deepEqual(a11yProblems(document), []);

  // A kind this version does not know is shown, not linked.
  const odd = await openSearch({ searchEntities: async () => ({ items: [{ kind: "planet", value: "mars", sources: [], events_7d: 1 }], total: 1, next: null }) });
  assert.equal(odd.el.querySelector("tbody a"), null);
  assert.match(textOf(odd.el.querySelector("tbody")), /mars/);
  assert.deepEqual(a11yProblems(document), []);
});
