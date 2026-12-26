// lib/time.js, lib/sort.js, lib/scale.js: time ranges, table sorting, chart maths.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { WEB } from "./helpers.mjs";

const time = await import(join(WEB, "lib", "time.js"));
const sort = await import(join(WEB, "lib", "sort.js"));
const scale = await import(join(WEB, "lib", "scale.js"));

const NOW = Date.parse("2026-12-24T12:00:00Z");

test("durations and relative times", () => {
  assert.equal(time.parseDuration("15m"), 900);
  assert.equal(time.parseDuration("24h"), 86400);
  assert.equal(time.parseDuration("1w"), 604800);
  for (const bad of ["", "m", "1.5h", "-5m", "5 m", "5y", "h1"]) assert.ok(Number.isNaN(time.parseDuration(bad)), bad);
  assert.equal(time.isRelative("now"), true);
  assert.equal(time.isRelative("-24h"), true);
  assert.equal(time.isRelative("24h"), false);
  assert.equal(time.isRelative("2026-12-24T09:00:00Z"), false);
  assert.equal(time.resolveTime("now", NOW), NOW);
  assert.equal(time.resolveTime("-15m", NOW), NOW - 900000);
  assert.equal(time.resolveTime(" -7d ", NOW), NOW - 7 * 86400000);
});

test("absolute times must be RFC 3339 with a zone", () => {
  assert.equal(time.resolveTime("2026-12-24T09:00:00Z", NOW), Date.parse("2026-12-24T09:00:00Z"));
  assert.equal(time.resolveTime("2026-12-24T09:00:00.250+05:30", NOW), Date.parse("2026-12-24T03:30:00.250Z"));
  assert.equal(time.resolveTime("2026-12-24T09:00Z", NOW), Date.parse("2026-12-24T09:00:00Z"));
  for (const bad of ["2026-12-24", "2026-12-24T09:00:00", "yesterday", "", null, undefined, "-", "-m", "1798113600", "javascript:alert(1)"]) {
    assert.ok(Number.isNaN(time.resolveTime(bad, NOW)), String(bad));
  }
});

test("a range is refused with a sentence that says what to fix", () => {
  assert.equal(time.validateRange({ start: "-24h", end: "now" }, NOW), null);
  assert.equal(time.validateRange({ start: "2026-12-01T00:00:00Z", end: "-1h" }, NOW), null);
  assert.match(time.validateRange({ start: "soon", end: "now" }, NOW), /start time is not a time/);
  assert.match(time.validateRange({ start: "-1h", end: "later" }, NOW), /end time is not a time/);
  assert.match(time.validateRange({ start: "-1h", end: "-2h" }, NOW), /start must be before the end/);
  assert.match(time.validateRange({ start: "now", end: "now" }, NOW), /before the end/);
  assert.match(time.validateRange(null, NOW), /Choose a time range/);
  assert.deepEqual(time.resolveRange({ start: "-1h", end: "now" }, NOW), { startMs: NOW - 3600000, endMs: NOW });
  assert.throws(() => time.resolveRange({ start: "x", end: "now" }, NOW), RangeError);
});

test("a range in the URL is used only when it is usable", () => {
  const fallback = { start: "-24h", end: "now" };
  assert.deepEqual(time.rangeFromQuery({ start: "-7d" }, fallback, NOW), { start: "-7d", end: "now" });
  assert.deepEqual(time.rangeFromQuery({ start: "2026-12-20T00:00:00Z", end: "2026-12-21T00:00:00Z" }, fallback, NOW), { start: "2026-12-20T00:00:00Z", end: "2026-12-21T00:00:00Z" });
  assert.deepEqual(time.rangeFromQuery({ start: "<script>" }, fallback, NOW), fallback);
  assert.deepEqual(time.rangeFromQuery({ start: "-1h", end: "-2h" }, fallback, NOW), fallback);
  assert.deepEqual(time.rangeFromQuery({ end: "now" }, fallback, NOW), fallback);
  assert.deepEqual(time.rangeFromQuery({}, fallback, NOW), fallback);
  assert.deepEqual(time.rangeFromQuery(undefined, fallback, NOW), fallback);
});

test("labels for the time picker", () => {
  assert.equal(time.rangeLabel({ start: "-24h", end: "now" }), "Last 24 hours");
  assert.equal(time.rangeLabel({ start: "-1h", end: "now" }), "Last hour");
  assert.equal(time.rangeLabel({ start: "-7d", end: "-1d" }), "7 days ago to 1 day ago");
  assert.equal(time.rangeLabel({ start: "2026-12-24T09:05:00Z", end: "2026-12-24T17:00:00Z" }, { utc: true }), "24 Dec 2026, 09:05 UTC to 24 Dec 2026, 17:00 UTC");
  assert.equal(time.formatDateTime(Date.UTC(2026, 11, 24, 9, 5, 7), { utc: true, seconds: true }), "24 Dec 2026, 09:05:07 UTC");
  assert.equal(time.formatDateTime(NaN), "");
  for (const preset of time.PRESETS) {
    assert.equal(time.validateRange(preset, NOW), null);
    assert.equal(time.rangeLabel(preset), preset.label);
  }
});

test("histogram spans keep the bucket count bounded", () => {
  assert.equal(time.chooseSpan(0, 15 * 60000, 60), 30);
  assert.equal(time.chooseSpan(0, 86400000, 60), 1800);
  assert.equal(time.chooseSpan(0, 7 * 86400000, 60), 10800);
  assert.equal(time.chooseSpan(0, 90 * 86400000, 60), 604800);
  assert.equal(time.chooseSpan(0, 400 * 86400000, 60), 604800, "the widest span is the last resort");
  for (const hours of [0.1, 1, 4, 24, 168, 720, 2160]) {
    const span = time.chooseSpan(0, hours * 3600000, 60);
    assert.ok(time.SPANS.includes(span));
    assert.ok((hours * 3600) / span <= 60, hours + "h gives " + span);
  }
  assert.equal(time.spanLabel(30), "30s");
  assert.equal(time.spanLabel(1800), "30m");
  assert.equal(time.spanLabel(10800), "3h");
  assert.equal(time.spanLabel(604800), "7d");
});

test("datetime-local values round-trip and pivots get an absolute window", () => {
  const ms = Date.parse("2026-12-24T09:05:00Z");
  assert.equal(time.fromLocalInputValue(time.toLocalInputValue(ms)), "2026-12-24T09:05:00.000Z");
  assert.equal(time.fromLocalInputValue("24/12/2026"), null);
  assert.equal(time.toLocalInputValue(NaN), "");
  assert.deepEqual(time.rangeAround("2026-12-24T12:00:00Z", 300000, 60000), { start: "2026-12-24T11:55:00.000Z", end: "2026-12-24T12:01:00.000Z" });
  assert.equal(time.rangeAround("not a time", 1, 1), null);
});

test("values compare as people read them", () => {
  assert.ok(sort.compareValues(2, 10) < 0);
  assert.ok(sort.compareValues("host9", "host10") < 0, "embedded numbers sort numerically");
  assert.ok(sort.compareValues("alpha", "Beta") < 0, "case does not decide the order");
  assert.ok(sort.compareValues(99, "1") < 0, "numbers come before text");
  assert.ok(sort.compareValues(false, true) < 0);
  assert.equal(sort.compareValues("same", "same"), 0);
  assert.ok(sort.compareValues("198.51.100.9", "198.51.100.14") < 0);
});

test("sorting is stable, puts missing values last both ways and does not mutate", () => {
  const rows = [
    { id: "a", n: 3, s: "pear" },
    { id: "b", n: null, s: "apple" },
    { id: "c", n: 10, s: "" },
    { id: "d", n: 3, s: "Apple" },
    { id: "e", n: undefined, s: "fig" },
  ];
  const ids = (list) => list.map((r) => r.id).join("");
  assert.equal(ids(sort.sortRows(rows, { key: "n", dir: "asc" })), "adcbe");
  assert.equal(ids(sort.sortRows(rows, { key: "n", dir: "desc" })), "cadbe");
  // "Apple" and "apple" differ only by case: the capital goes first ascending, so the
  // order is fully determined and does not depend on the input order.
  assert.equal(ids(sort.sortRows(rows, { key: "s", dir: "asc" })), "dbeac");
  assert.equal(ids(sort.sortRows(rows, { key: "s", dir: "desc" })), "aebdc");
  assert.equal(ids(sort.sortRows(rows, null)), "abcde");
  assert.equal(ids(rows), "abcde", "the input keeps its order");
  assert.equal(ids(sort.sortRows(rows, { key: "len", dir: "desc" }, (row) => row.s.length)), "bdaec", "an accessor supplies the value; ties keep input order");
});

test("clicking a header cycles the direction", () => {
  assert.deepEqual(sort.nextSort(null, "n"), { key: "n", dir: "asc" });
  assert.deepEqual(sort.nextSort({ key: "n", dir: "asc" }, "n"), { key: "n", dir: "desc" });
  assert.deepEqual(sort.nextSort({ key: "n", dir: "desc" }, "n"), { key: "n", dir: "asc" });
  assert.deepEqual(sort.nextSort({ key: "n", dir: "desc" }, "s"), { key: "s", dir: "asc" });
});

test("10,000 rows draw a small window with honest spacers", () => {
  const base = { viewportHeight: 400, rowHeight: 32, total: 10000 };
  assert.deepEqual(sort.visibleWindow({ ...base, scrollTop: 0 }), { start: 0, end: 22, padTop: 0, padBottom: (10000 - 22) * 32 });
  assert.deepEqual(sort.visibleWindow({ ...base, scrollTop: 160000 }), { start: 4992, end: 5022, padTop: 4992 * 32, padBottom: (10000 - 5022) * 32 });
  const end = sort.visibleWindow({ ...base, scrollTop: 1e9 });
  assert.deepEqual([end.start, end.end, end.padBottom], [9991, 10000, 0]);
  for (const scrollTop of [0, 17, 3200, 159999, 319600, 5e6]) {
    const w = sort.visibleWindow({ ...base, scrollTop });
    assert.ok(w.end - w.start <= 40, "never more than a screenful plus overscan");
    assert.equal(w.padTop + (w.end - w.start) * 32 + w.padBottom, 10000 * 32, "the scroll height never changes");
  }
  assert.deepEqual(sort.visibleWindow({ ...base, total: 0, scrollTop: 50 }), { start: 0, end: 0, padTop: 0, padBottom: 0 });
  assert.deepEqual(sort.visibleWindow({ ...base, total: 3, scrollTop: 0, overscan: 0 }), { start: 0, end: 3, padTop: 0, padBottom: 0 });
});

test("page arithmetic", () => {
  assert.deepEqual(sort.pageInfo(1, 50, 0), { pages: 1, page: 1, from: 0, to: 0, hasPrev: false, hasNext: false });
  assert.deepEqual(sort.pageInfo(3, 50, 120), { pages: 3, page: 3, from: 101, to: 120, hasPrev: true, hasNext: false });
  assert.deepEqual(sort.pageInfo(99, 50, 120).page, 3, "a page past the end is clamped");
  assert.deepEqual(sort.pageInfo(0, 50, 120).page, 1);
  assert.deepEqual(sort.pageInfo(2, 50, 100), { pages: 2, page: 2, from: 51, to: 100, hasPrev: true, hasNext: false });
});

test("linear scales map and invert", () => {
  const y = scale.linearScale([0, 100], [200, 0]);
  assert.equal(y(0), 200);
  assert.equal(y(25), 150);
  assert.equal(y(100), 0);
  assert.equal(y.invert(150), 25);
  assert.equal(scale.linearScale([5, 5], [10, 90])(5), 10, "a zero-width domain does not divide by zero");
  assert.equal(scale.linearScale([0, 1], [7, 7]).invert(7), 0);
});

test("axis maxima and ticks are clean numbers", () => {
  assert.equal(scale.niceMax(87), 100);
  assert.equal(scale.niceMax(2000), 2000);
  assert.equal(scale.niceMax(2100), 2500);
  assert.equal(scale.niceMax(0.3), 0.5);
  assert.equal(scale.niceMax(0), 1);
  assert.equal(scale.niceMax(-4), 1);
  assert.deepEqual(scale.niceTicks(87, 4), [0, 25, 50, 75, 100]);
  assert.deepEqual(scale.niceTicks(100, 4), [0, 25, 50, 75, 100]);
  assert.deepEqual(scale.niceTicks(3, 4, { integer: true }), [0, 1, 2, 3], "counts never get half ticks");
  assert.deepEqual(scale.niceTicks(0.9, 4), [0, 0.25, 0.5, 0.75, 1]);
  assert.deepEqual(scale.niceTicks(0, 4), [0, 1]);
  for (const max of [1, 7, 13, 99, 101, 4999, 123456, 0.07]) {
    const ticks = scale.niceTicks(max, 4);
    assert.equal(ticks[0], 0);
    assert.ok(ticks[ticks.length - 1] >= max, "the top tick covers the data: " + max);
    assert.ok(ticks.length >= 2 && ticks.length <= 8, "a readable number of ticks for " + max + ": " + ticks.length);
  }
});

test("bars are thin, centred in their slot, and never thinner than a pixel", () => {
  const ten = scale.bandLayout(10, 200);
  assert.deepEqual([ten.step, ten.band, ten.x(0), ten.x(1)], [20, 18, 1, 21]);
  const three = scale.bandLayout(3, 300);
  assert.deepEqual([three.band, three.x(0)], [24, 38], "a wide slot leaves air instead of a fat bar");
  assert.equal(scale.bandLayout(1000, 200).band, 1);
  assert.equal(scale.bandLayout(0, 200).step, 200);
  assert.equal(scale.bandIndex(0, 10, 200), 0);
  assert.equal(scale.bandIndex(39.9, 10, 200), 1);
  assert.equal(scale.bandIndex(200, 10, 200), 9);
  assert.equal(scale.bandIndex(-30, 10, 200), 0);
  assert.equal(scale.bandIndex(5, 0, 200), 0);
});

test("stacks add up and ignore missing or negative values", () => {
  const series = [{ values: [1, 2] }, { values: [3, null, 5] }, { values: [-4, "x", 1] }];
  assert.deepEqual(scale.stackValues(series), [
    [[0, 1], [0, 2], [0, 0]],
    [[1, 4], [2, 2], [0, 5]],
    [[4, 4], [2, 2], [5, 6]],
  ]);
  assert.deepEqual(scale.stackTotals(series), [4, 2, 6]);
  assert.deepEqual(scale.stackTotals([]), []);
});

test("a brush snaps outward to whole buckets and stays in range", () => {
  assert.deepEqual(scale.snapBrush(30, 95, 100, 0, 1000, 100), { startMs: 300, endMs: 1000 });
  assert.deepEqual(scale.snapBrush(95, 30, 100, 0, 1000, 100), { startMs: 300, endMs: 1000 }, "dragging right to left is the same");
  assert.deepEqual(scale.snapBrush(42, 42, 100, 0, 1000, 100), { startMs: 400, endMs: 500 }, "a click selects one bucket");
  assert.deepEqual(scale.snapBrush(40, 40, 100, 0, 1000, 100), { startMs: 400, endMs: 500 });
  assert.deepEqual(scale.snapBrush(-50, 400, 100, 0, 1000, 100), { startMs: 0, endMs: 1000 });
  assert.deepEqual(scale.snapBrush(10, 100, 100, 0, 950, 100), { startMs: 0, endMs: 950 }, "a ragged last bucket ends at the range end");
  const base = Date.parse("2026-12-24T00:00:00Z");
  const picked = scale.snapBrush(120, 260, 480, base, base + 86400000, 1800000);
  assert.equal((picked.startMs - base) % 1800000, 0);
  assert.equal((picked.endMs - base) % 1800000, 0);
  assert.deepEqual([picked.startMs - base, picked.endMs - base], [6 * 3600000, 13 * 3600000]);
});

test("heat levels, paths and time labels", () => {
  assert.equal(scale.heatLevel(0, 10, 6), 0);
  assert.equal(scale.heatLevel(0.01, 10, 6), 1, "any activity is visible");
  assert.equal(scale.heatLevel(5, 10, 6), 3);
  assert.equal(scale.heatLevel(10, 10, 6), 6);
  assert.equal(scale.heatLevel(99, 10, 6), 6);
  assert.equal(scale.linePath([[0, 10], [10, 20.456], null, [30, 5], [40, null]]), "M0 10L10 20.46M30 5");
  assert.equal(scale.areaPath([[0, 10], [10, 20]], 50), "M0 50L0 10L10 20L10 50Z");
  assert.equal(scale.areaPath([], 50), "");
  assert.equal(scale.barPath(0, 0, 10, 20, 4), "M0 20V4Q0 0 4 0H6Q10 0 10 4V20Z");
  assert.equal(scale.barPath(0, 18, 10, 2, 4), "M0 20V20Q0 18 2 18H8Q10 18 10 20V20Z", "the corner never exceeds the bar");
  assert.equal(scale.barPath(0, 0, 10, 0, 4), "", "a zero bar draws nothing");
  const at = Date.UTC(2026, 11, 24, 9, 5);
  assert.equal(scale.timeLabel(at, 3600000, true), "09:05");
  assert.equal(scale.timeLabel(at, 3 * 86400000, true), "24 Dec 09:05");
  assert.equal(scale.timeLabel(at, 30 * 86400000, true), "24 Dec");
  assert.equal(scale.timeLabel(at, 300 * 86400000, true), "24 Dec");
  assert.equal(scale.timeLabel(at, 301 * 86400000, true), "Dec 2026", "a day and a month would repeat on an axis longer than about ten months");
  assert.deepEqual(scale.timeTicks(Date.UTC(2010, 0, 1), Date.UTC(2026, 0, 1), 5, true).map((t) => t.label), ["Jan 2010", "Jan 2014", "Jan 2018", "Jan 2022", "Jan 2026"]);
  assert.deepEqual(scale.timeTicks(0, 1000, 5, true).map((t) => t.t), [0, 250, 500, 750, 1000]);
  assert.deepEqual(scale.timeTicks(5, 5, 5, true), []);
  assert.equal(scale.labelEvery(60, 640, 64), 6);
  assert.equal(scale.labelEvery(5, 640, 64), 1);
});
