// pages/search/model.js: the Search page's logic with no DOM in it.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { WEB, fixture } from "./helpers.mjs";

const m = await import(join(WEB, "pages", "search", "model.js"));
const EVENTS = fixture("_events.json");
const STAGE = fixture("POST_v1_query.json");

function fakeStorage(initial) {
  const map = new Map(Object.entries(initial || {}));
  return { getItem: (k) => (map.has(k) ? map.get(k) : null), setItem: (k, v) => map.set(k, String(v)), map };
}

test("the URL is read with fallbacks, so a hand-edited link still opens", () => {
  assert.deepEqual(m.readUrl({}), { text: "", view: "table", display: "chart", columns: null, eventId: null });
  assert.deepEqual(m.readUrl(undefined), { text: "", view: "table", display: "chart", columns: null, eventId: null });
  assert.deepEqual(m.readUrl({ q: "eventName=ConsoleLogin", view: "json", display: "table", cols: "_time, eventName,,ecs.user.name ", event: "abc" }), {
    text: "eventName=ConsoleLogin",
    view: "json",
    display: "table",
    columns: ["_time", "eventName", "ecs.user.name"],
    eventId: "abc",
  });
  assert.deepEqual(m.readUrl({ view: "<script>", display: "pie", cols: "", event: "" }), { text: "", view: "table", display: "chart", columns: null, eventId: null });
});

test("the URL patch leaves defaults out and round-trips through readUrl", () => {
  const base = { text: "", range: { start: "-24h", end: "now" }, view: "table", display: "chart", columns: m.DEFAULT_COLUMNS.slice(), eventId: null };
  assert.deepEqual(m.urlPatch(base), { q: null, start: "-24h", end: "now", view: null, display: null, cols: null, event: null });
  const custom = { text: 'user="a b" | stats count()', range: { start: "2026-12-24T00:00:00Z", end: "2026-12-24T06:00:00Z" }, view: "json", display: "table", columns: ["_time", "eventName"], eventId: "e1" };
  const patch = m.urlPatch(custom);
  assert.deepEqual(patch, { q: 'user="a b" | stats count()', start: "2026-12-24T00:00:00Z", end: "2026-12-24T06:00:00Z", view: "json", display: "table", cols: "_time,eventName", event: "e1" });
  const back = m.readUrl(patch);
  assert.deepEqual([back.text, back.view, back.display, back.columns, back.eventId], [custom.text, "json", "table", custom.columns, "e1"]);
  assert.equal(m.urlPatch(Object.assign({}, base, { columns: null })).cols, null);
});

test("a result is events or a table", () => {
  assert.equal(m.resultKind(null), "none");
  assert.equal(m.resultKind({ events: [], columns: null, rows: null }), "events");
  assert.equal(m.resultKind(STAGE), "table");
});

test("a table result is charted only when its shape allows", () => {
  // stats ... by: bars, the first all-number column is the measure.
  // STAGE is the server's answer to this query over the demo data.
  assert.deepEqual(m.chartFor(STAGE, "_type=aws:cloudtrail | stats count() as events by eventName | sort -events | head 8"), {
    type: "bars",
    items: STAGE.rows.map(([label, value]) => ({ label, value })),
    measure: "events",
    dimension: "eventName",
    truncated: false,
  });
  // top and rare answer [field, count, percent]: the count is the measure.
  const top = m.chartFor({ columns: ["ecs.user.name", "count", "percent"], rows: [["olivia.brown@example.com", 104, 35.25], ["emma.larsen@example.com", 11, 3.73]] }, "* | top 5 ecs.user.name");
  assert.deepEqual([top.type, top.measure, top.dimension, top.items], ["bars", "count", "ecs.user.name", [{ label: "olivia.brown@example.com", value: 104 }, { label: "emma.larsen@example.com", value: 11 }]]);
  // timechart: one series per numeric column, gaps kept as null.
  const time = m.chartFor({ columns: ["_time", "count", "note"], rows: [["2026-12-24T10:00:00Z", 3, "a"], ["2026-12-24T11:00:00Z", null, "b"]] }, "* | timechart 1h count()");
  assert.deepEqual(time, { type: "time", series: [{ name: "count", points: [[Date.parse("2026-12-24T10:00:00Z"), 3], [Date.parse("2026-12-24T11:00:00Z"), null]] }] });
  assert.equal(m.chartFor({ columns: ["_time", "count"], rows: [["2026-12-24T10:00:00Z", 3]] }, "* | timechart 1h count()"), null, "one point is not a chart");
  assert.equal(m.chartFor({ columns: ["_time", "note"], rows: [["2026-12-24T10:00:00Z", "a"], ["2026-12-24T11:00:00Z", "b"]] }, "* | timechart 1h count()"), null, "no numbers");

  // `timechart ... by field` comes back long: one row per time and group. Each group is
  // a series over every time; a time with no row is zero for a count.
  const T = ["2026-12-23T12:00:00.000Z", "2026-12-23T18:00:00.000Z", "2026-12-24T00:00:00.000Z"].map((t) => [t, Date.parse(t)]);
  const long = m.chartFor({ columns: ["_time", "_type", "count"], rows: [[T[0][0], "aws:cloudtrail", 26], [T[0][0], "okta:system", 15], [T[1][0], "aws:cloudtrail", 31], [T[2][0], "okta:system", 4], [T[2][0], null, 1]] }, "* | timechart span=6h count() by _type");
  assert.deepEqual(long, {
    type: "time",
    series: [
      { name: "aws:cloudtrail", points: [[T[0][1], 26], [T[1][1], 31], [T[2][1], 0]] },
      { name: "okta:system", points: [[T[0][1], 15], [T[1][1], 0], [T[2][1], 4]] },
      { name: "(none)", points: [[T[0][1], 0], [T[1][1], 0], [T[2][1], 1]] },
    ],
    measure: "count",
    truncated: false,
  }, "the busiest group first");
  // An average has no value where there were no events: a gap, not a zero.
  const average = m.chartFor({ columns: ["_time", "host", "avg(bytes)"], rows: [[T[0][0], "a", 10.5], [T[1][0], "b", 3]] }, "* | timechart span=6h avg(bytes) by host");
  assert.deepEqual(average.series, [{ name: "a", points: [[T[0][1], 10.5], [T[1][1], null]] }, { name: "b", points: [[T[0][1], null], [T[1][1], 3]] }]);
  // More groups than can be told apart: the busiest twelve, and the chart says so.
  const wide = m.chartFor({ columns: ["_time", "user", "count"], rows: Array.from({ length: 40 }, (_, i) => [T[i % 2][0], "user" + (i % 20), 40 - i]) }, "* | timechart count() by user");
  assert.equal(wide.series.length, 12);
  assert.equal(wide.truncated, true);
  assert.equal(wide.series[0].name, "user0");
  assert.equal(m.chartFor({ columns: ["_time", "_type", "count"], rows: [[T[0][0], "a", 1], [T[0][0], "b", 2]] }, "* | timechart count() by _type"), null, "one time is not a chart");

  // No "by" column, one row, no rows, or not a table-making stage: table only.
  assert.equal(m.chartFor({ columns: ["count"], rows: [[12]] }, "* | stats count()"), null);
  assert.equal(m.chartFor({ columns: ["user", "count"], rows: [["a", 1]] }, "* | stats count() by user"), null);
  assert.equal(m.chartFor({ columns: ["user", "count"], rows: [] }, "* | stats count() by user"), null);
  assert.equal(m.chartFor({ columns: ["user", "count"], rows: [["a", 1], ["b", 2]] }, "* | fields user, count"), null);
  assert.equal(m.chartFor({ events: [] }, "*"), null);
  assert.equal(m.chartFor({ columns: ["a", "b"], rows: [["x", "y"], ["z", "w"]] }, "* | stats values(b) by a"), null, "no number to draw");

  // Two "by" columns join; a missing value is named; over 20 rows is cut and says so.
  const two = m.chartFor({ columns: ["user", "ip", "n"], rows: [["a", "198.51.100.1", 5], [null, "198.51.100.2", 3]] }, "* | stats count() as n by user, ip");
  assert.deepEqual(two.items.map((i) => i.label), ["a \u00b7 198.51.100.1", "(none) \u00b7 198.51.100.2"]);
  assert.equal(two.dimension, "user, ip");
  const many = m.chartFor({ columns: ["name", "count"], rows: Array.from({ length: 30 }, (_, i) => ["n" + i, 30 - i]) }, "* | top 30 name");
  assert.equal(many.items.length, 20);
  assert.equal(many.truncated, true);
});

test("the facts line says exact or verified, pushed down or scanned, and the time", () => {
  assert.deepEqual(m.factsLine({ events: EVENTS.slice(0, 200), meta: { exact: true, pushdown: true, matched: 435, scanned: 0, engine_ms: 11, total_ms: 14 } }), [
    "Showing the newest 200 of 435 events",
    "Exact: the index answered the filter",
    "Pushed down to the index",
    "14 ms (engine 11 ms)",
  ]);
  assert.deepEqual(m.factsLine({ events: EVENTS.slice(0, 3), meta: { exact: false, pushdown: false, approximate: true, partial: true, matched: 3, scanned: 12000, total_ms: 2300 } }), [
    "3 events",
    "Verified: every event was re-checked against the filter",
    "Scanned 12,000 events in memory",
    "Approximate: distinct counts and percentiles are estimates",
    "Partial: the scan limit stopped this early",
    "2.3 s",
  ]);
  // The captured answer: timings are zeroed in fixtures.
  assert.deepEqual(m.factsLine(STAGE), [STAGE.rows.length + " rows from " + STAGE.meta.matched + " events", "Exact: the index answered the filter", "Pushed down to the index", "0 ms (engine 0 ms)"]);
  // What the server leaves out is left out, not shown as zero or NaN.
  assert.deepEqual(m.factsLine({ columns: ["a"], rows: [[1]], events: null, meta: { exact: true, pushdown: false, matched: null, scanned: null, truncated: true } }), ["1 row", "The table is longer than this; export it for every row", "Exact: the index answered the filter", "Scanned in memory"]);
  assert.deepEqual(m.factsLine({ events: [EVENTS[0], EVENTS[1]], meta: { exact: false, pushdown: false } }), ["2 events", "Verified: every event was re-checked against the filter", "Scanned in memory"]);
  assert.equal(m.factsLine({ events: [EVENTS[0]], meta: { exact: true, pushdown: true, matched: 1, scanned: 0, total_ms: 3 } })[0], "1 event");
  // `more`: others match beyond the ones returned. With a total it is "N of M"; when
  // the events were checked after the index there is no total, only that there are more.
  assert.equal(m.factsLine({ events: EVENTS.slice(0, 5), meta: { exact: true, matched: 40, more: true } })[0], "Showing the newest 5 of 40 events");
  assert.equal(m.factsLine({ events: EVENTS.slice(0, 5), meta: { exact: false, matched: 5, more: true } })[0], "Showing the newest 5 events; more match");
  assert.equal(m.factsLine({ events: EVENTS.slice(0, 5), meta: { exact: false, matched: 5, more: false } })[0], "5 events");
  assert.deepEqual(m.factsLine(null), []);
  assert.deepEqual(m.factsLine({ events: [] }), []);
});

test("pivots come from the first identity field an event has", () => {
  const event = EVENTS[0];
  assert.deepEqual(m.pivotsFor(event), [
    { id: "user", label: "this user", field: "ecs.user.name", value: "alice" },
    { id: "ip", label: "this IP address", field: "ecs.source.ip", value: "198.51.100.14" },
    { id: "key", label: "this access key", field: "userIdentity.accessKeyId", value: "AKIAEXAMPLEA216D8EBA" },
  ]);
  assert.deepEqual(m.pivotsFor({ _time: "2026-12-24T00:00:00Z", sourceIPAddress: "203.0.113.9", hostname: "web-1", actor: "" }), [
    { id: "ip", label: "this IP address", field: "sourceIPAddress", value: "203.0.113.9" },
    { id: "host", label: "this host", field: "hostname", value: "web-1" },
  ]);
  assert.deepEqual(m.pivotsFor({ message: "no identity here" }), []);
  assert.deepEqual(m.pivotSearch(event, m.pivotsFor(event)[0], 60), { text: "ecs.user.name=alice", range: { start: "2026-12-24T11:40:48.661Z", end: "2026-12-24T11:42:48.661Z" } });
  assert.deepEqual(m.pivotSearch(event, { field: "ecs.user.name", value: "a b" }).range, { start: "2026-12-24T11:36:48.661Z", end: "2026-12-24T11:46:48.661Z" }, "five minutes each side by default");
  assert.equal(m.pivotSearch(event, { field: "ecs.user.name", value: "a b" }).text, 'ecs.user.name="a b"');
});

test("an event is summarised in one line", () => {
  assert.equal(m.eventSummary(EVENTS[0]), "AssumeRole by alice from 198.51.100.14");
  assert.equal(m.eventSummary({ eventName: "PutObject" }), "PutObject");
  assert.equal(m.eventSummary({ action: "repo.create", ecs: { user: { name: "dana" } } }), "repo.create by dana");
  assert.equal(m.eventSummary({}), "Event");
});

test("the column choices are the defaults, the chosen, then every field seen, once each", () => {
  const choices = m.columnChoices([{ field: "eventName" }, { field: "_time" }, { field: "awsRegion" }], ["eventName", "custom.field"]);
  assert.deepEqual(choices.map((c) => c.key), m.DEFAULT_COLUMNS.concat(["eventName", "custom.field", "awsRegion"]));
  assert.ok(choices.every((c) => c.label === c.key));
  assert.deepEqual(m.columnChoices(null, null).map((c) => c.key), m.DEFAULT_COLUMNS);
});

test("history is newest first, without repeats, capped, and survives a broken store", () => {
  // The history is one user's (lib/searchhistory.js, web_signout_history.test.mjs).
  const who = "usr_1";
  const storage = fakeStorage();
  assert.deepEqual(m.readHistory(storage, who), []);
  m.pushHistory(storage, "a=1", who);
  m.pushHistory(storage, "  b=2  ", who);
  assert.deepEqual(m.pushHistory(storage, "a=1", who), ["a=1", "b=2"], "running a query again moves it to the front");
  assert.deepEqual(m.pushHistory(storage, "   ", who), ["a=1", "b=2"], "an empty query is not history");
  for (let i = 0; i < 60; i += 1) m.pushHistory(storage, "q" + i, who);
  const all = m.readHistory(storage, who);
  assert.equal(all.length, m.HISTORY_MAX);
  assert.equal(all[0], "q59");
  assert.ok(!all.includes("a=1"), "the oldest fall off");

  const key = m.historyKey(who);
  assert.deepEqual(m.readHistory(fakeStorage({ [key]: "{not json" }), who), []);
  assert.deepEqual(m.readHistory(fakeStorage({ [key]: '{"a":1}' }), who), []);
  assert.deepEqual(m.readHistory(fakeStorage({ [key]: '["ok", 3, "", null, "fine"]' }), who), ["ok", "fine"]);
  assert.deepEqual(m.readHistory(null, who), []);
  const full = { getItem: () => "[]", setItem: () => { throw new Error("quota"); } };
  assert.deepEqual(m.pushHistory(full, "x", who), ["x"], "a full store does not break a search");
  assert.deepEqual(m.pushHistory(null, "x", who), ["x"]);
});

test("an empty editor asks for everything; other text is sent as typed", () => {
  // POST /v1/query refuses an empty query, so "everything" is written out.
  for (const empty of ["", "   ", "\n\t", null, undefined]) assert.equal(m.queryText(empty), "*");
  assert.equal(m.queryText("eventName=GetObject"), "eventName=GetObject");
  assert.equal(m.queryText("  a=1 | stats count()  "), "  a=1 | stats count()  ", "the text is not rewritten");
  assert.equal(m.queryText(0), "0");
});

test("the server's query history becomes rows: one per query and range, newest first", () => {
  const items = fixture("GET_v1_query_history.json").items;
  const rows = m.historyRows(items);
  assert.ok(rows.length >= 2 && rows.length <= items.length);
  assert.deepEqual(rows.map((r) => r.text), Array.from(new Set(items.map((i) => i.query + "\u0000" + i.start + "\u0000" + i.end))).map((k) => k.split("\u0000")[0]), "the server's order is kept");
  const first = items[0];
  // A run that stopped early has no total (`matched` is null): the row then says so, and
  // how many it had found. web_search_history_count.test.mjs has the cases.
  const cut = first.more === true;
  assert.deepEqual(rows[0], { id: first.id, text: first.query, range: { start: first.start, end: first.end }, ranAt: first.ran_at, runs: first.runs, matched: first.matched, cut, atLeast: cut && typeof first.at_least === "number" ? first.at_least : null, how: first.how });

  const odd = m.historyRows([
    { id: "h1", query: "a=1", start: "-1h", end: "now", ran_at: "2026-12-24T11:00:00Z", runs: 4, matched: 12, how: "query" },
    { id: "h2", query: "a=1", start: "-1h", end: "now", ran_at: "2026-12-24T10:00:00Z" },
    { id: "h3", query: "a=1", start: "-7d", end: "now" },
    { id: "h4", query: "b=2", start: "-1h" },
    { query: "c=3" },
    { id: "h6", query: "   " },
    { id: "h7", query: 7 },
    null,
  ]);
  assert.deepEqual(odd.map((r) => r.id), ["h1", "h3", "h4", "c=3\u0000\u0000"], "a repeat, an empty text and a non-text are left out");
  assert.deepEqual(odd[0], { id: "h1", text: "a=1", range: { start: "-1h", end: "now" }, ranAt: "2026-12-24T11:00:00Z", runs: 4, matched: 12, cut: false, atLeast: null, how: "query" });
  assert.deepEqual(odd[2].range, { start: "-1h", end: "now" }, "a missing end means now");
  assert.deepEqual([odd[3].range, odd[3].ranAt, odd[3].runs, odd[3].matched, odd[3].cut, odd[3].atLeast, odd[3].how], [null, null, 1, null, false, null, "query"]);
  assert.deepEqual(m.historyRows(null), []);
});

test("Alt+Up walks this browser's history, then the server's, without repeats", () => {
  const server = [{ query: "b=2" }, { query: "*" }, { query: "  c=3  " }, { query: "" }, null, { query: 5 }, { query: "a=1" }];
  assert.deepEqual(m.mergeHistory(["a=1", "b=2"], server), ["a=1", "b=2", "c=3"]);
  assert.deepEqual(m.mergeHistory([], server), ["b=2", "c=3", "a=1"], "an empty editor's * is not worth recalling");
  assert.deepEqual(m.mergeHistory(null, null), []);
  const many = Array.from({ length: 80 }, (_, i) => ({ query: "q" + i }));
  assert.equal(m.mergeHistory(["mine"], many).length, m.HISTORY_MAX);
  assert.equal(m.mergeHistory(["mine"], many)[0], "mine");
});

test("field statistics from several indexes are added up for the sidebar and completion", () => {
  const one = fixture("GET_v1_indexes_NAME_fields.json");
  const alone = m.knownFields([one]);
  assert.equal(alone.length, one.fields.length);
  assert.ok(alone.every((f, i) => i === 0 || alone[i - 1].count >= f.count), "the commonest field first");
  const type = one.fields.find((f) => f.name === "_type");
  assert.deepEqual(alone.find((f) => f.field === "_type"), { field: "_type", count: type.count, distinct: type.distinct, top: type.top });

  const a = { fields: [{ name: "user", count: 10, distinct: 3, top: [{ value: "dana", count: 6 }, { value: "lee", count: 4 }] }, { name: "only_a", count: 2 }] };
  const b = { fields: [{ name: "user", count: 5, distinct: 4, top: [{ value: "lee", count: 3 }, { value: "sam", count: 2 }] }, { name: 9 }, null] };
  const merged = m.knownFields([a, b, null, {}]);
  assert.deepEqual(merged, [
    { field: "user", count: 15, distinct: 4, top: [{ value: "dana", count: 6 }, { value: "lee", count: 7 }, { value: "sam", count: 2 }] },
    { field: "only_a", count: 2, distinct: 0, top: [] },
  ]);
  assert.equal(a.fields[0].top[1].count, 4, "the server's reply is not changed");
  assert.deepEqual(m.knownFields(null), []);
});

test("a share link carries the search; freezing pins the time range", () => {
  const href = (path, query) => "#" + path + "?" + JSON.stringify(query);
  const state = { text: "a=b", range: { start: "-24h", end: "now" }, view: "json", display: "chart", columns: null, eventId: "x" };
  assert.equal(m.shareHash(href, state, false), '#/search?{"q":"a=b","start":"-24h","end":"now","view":"json"}', "the open event is not part of a share link");
  assert.equal(m.shareHash(href, state, true, Date.UTC(2026, 11, 24, 12)), '#/search?{"q":"a=b","start":"2026-12-23T12:00:00.000Z","end":"2026-12-24T12:00:00.000Z","view":"json"}');
  assert.equal(m.shareHash(href, { text: "", range: { start: "-1h", end: "now" }, view: "table", display: "chart", columns: ["_time"], eventId: null }, false), '#/search?{"start":"-1h","end":"now","cols":"_time"}');
});

test("a dashboard panel takes its chart type from the result's shape", () => {
  const panel = (query, result, existing) => m.dashboardPanel("T", query, result, existing);
  assert.deepEqual(panel("* | top eventName", { columns: ["eventName", "count"], rows: [["a", 2], ["b", 1]] }, [{ y: 0, h: 4 }, { y: 4, h: 3 }]), { title: "T", query: "* | top eventName", chart: "top", x: 0, y: 7, w: 6, h: 4, range: null });
  assert.equal(panel("* | rare eventName", { columns: ["eventName", "count"], rows: [["a", 2], ["b", 1]] }).chart, "top");
  assert.equal(panel("* | stats count() by user", { columns: ["user", "count"], rows: [["a", 2], ["b", 1]] }).chart, "bar");
  assert.equal(panel("* | timechart 1h count()", { columns: ["_time", "count"], rows: [["2026-12-24T10:00:00Z", 3], ["2026-12-24T11:00:00Z", 4]] }).chart, "timechart");
  assert.equal(panel("* | stats count()", { columns: ["count"], rows: [[12]] }).chart, "stat");
  assert.equal(panel("* | fields a, b", { columns: ["a", "b"], rows: [["x", "y"]] }).chart, "table");
  assert.equal(panel("eventName=x", { events: [] }).chart, "table");
  assert.equal(panel("eventName=x", { events: [] }).y, 0, "the first panel starts at the top");
});

test("the rows of an exported file are counted as the server counts them", () => {
  assert.equal(m.exportRows("", "csv"), 0);
  assert.equal(m.exportRows("_time,eventName\r\n", "csv"), 0, "a header alone is no row");
  assert.equal(m.exportRows("_time,eventName\r\n2026-12-24T11:41:48Z,AssumeRole\r\n2026-12-24T11:41:49Z,GetObject\r\n", "csv"), 2);
  assert.equal(m.exportRows("a,b\n1,2\n3,4", "csv"), 2, "a last record without a line end counts");
  // A quoted cell may hold line breaks and doubled quotes; it is still one record.
  assert.equal(m.exportRows('a,b\r\n"line one\r\nline two, ""quoted""\r\n",2\r\n3,4\r\n', "csv"), 2);
  assert.equal(m.exportRows('{"a":1}\n{"a":"x\\ny"}\n{"a":3}\n', "jsonl"), 3);
  assert.equal(m.exportRows('{"a":"say \\"hi\\""}\n\n  \n{"a":2}', "jsonl"), 2, "quotes do not matter in JSON lines, and blank lines are no rows");
  assert.equal(m.exportRows(null, "jsonl"), 0);
});

test("what an export says once it arrived: whole, cut, or as full as an export gets", () => {
  const whole = { cut: false, message: "Export downloaded" };
  assert.deepEqual(m.exportVerdict("false", null, "100000", 12), whole);
  assert.deepEqual(m.exportVerdict("unknown", "The file holds at most 100000 events.", "100000", 99999), whole, "under the cap an unknown file is whole");
  assert.deepEqual(m.exportVerdict(null, null, null, 5), whole, "a server that says nothing is taken at its file");
  assert.deepEqual(m.exportVerdict("true", "Only the first 100000 rows are in the file; narrow the time range.", "100000", 100000), {
    cut: true,
    message: "Export downloaded, but the file does not hold every matching row. Only the first 100000 rows are in the file; narrow the time range.",
  });
  assert.deepEqual(m.exportVerdict("true", null, null, 3), { cut: true, message: "Export downloaded, but the file does not hold every matching row. Narrow the time range or add a filter." });
  const full = m.exportVerdict("unknown", "If it has that many, more may match.", "100000", 100000);
  assert.deepEqual(full, { cut: true, message: "Export downloaded with 100000 rows, the most an export holds, so more rows may match. If it has that many, more may match." });
  // Without a cap to hold the rows against, "unknown" cannot be turned into "whole".
  assert.equal(m.exportVerdict("unknown", null, null, 3).cut, true);
  assert.equal(m.exportVerdict("unknown", null, "many", 3).cut, true);
});

test("the rule draft and the export file name", () => {
  assert.deepEqual(m.ruleDraftQuery("a=b", { start: "-7d", end: "now" }), { query: "a=b", start: "-7d", end: "now", from: "search" });
  assert.equal(m.exportFileName("csv", Date.UTC(2026, 11, 24, 12, 0, 5)), "trailgrep-search-20261224T120005Z.csv");
  assert.equal(m.exportFileName("jsonl", Date.UTC(2026, 11, 24, 12, 0, 5)), "trailgrep-search-20261224T120005Z.jsonl");
  assert.match(m.exportFileName("anything"), /^trailgrep-search-\d{8}T\d{6}Z\.csv$/);
});
