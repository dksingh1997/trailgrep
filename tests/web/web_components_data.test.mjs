// components/: the query editor, JSON tree, key-value list, combobox, time range picker
// and the charts.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire, key, type, findByText, same } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";

const { document, clipboard } = installDom();
const C = await import(join(WEB, "components", "index.js"));
const { h } = await import(join(WEB, "lib", "dom.js"));
const charts = await import(join(WEB, "components", "charts", "common.js"));

const overlays = () => document.getElementById("overlays");
function reset() {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
}
function mount(node) {
  document.getElementById("app").appendChild(node);
  return node;
}

const KNOWN = { fields: [{ field: "eventName", count: 9, top: [{ value: "ConsoleLogin", count: 5 }] }, { field: "eventSource", count: 9, top: [] }], columns: [] };

function editorWith(extra) {
  const log = { runs: [], changes: [] };
  const editor = mount(C.queryEditor(Object.assign({ value: "eventName=ConsoleLogin | stats count() by x", onChange: (t) => log.changes.push(t), onRun: (t) => log.runs.push(t), known: () => KNOWN }, extra || {})));
  const options = () => editor.querySelectorAll('[role="option"]').map((li) => textOf(li.querySelector(".truncate")));
  return { editor, area: editor.control, list: editor.querySelector('[role="listbox"]'), options, log };
}

test("the editor highlights what is typed and marks the error position", () => {
  reset();
  const { editor, area, log } = editorWith();
  const layer = editor.querySelector(".qe-layer");
  assert.equal(layer.getAttribute("aria-hidden"), "true", "the coloured copy is decoration; the textarea is the control");
  assert.equal(layer.textContent, area.value);
  assert.equal(textOf(layer.querySelector(".tok-stage")), "stats");
  assert.equal(area.getAttribute("aria-label"), "Query");

  editor.setError({ message: "Expected a value after '='.", position: 10 });
  assert.equal(textOf(layer.querySelector(".tok-error")), "ConsoleLogin");
  assert.equal(textOf(editor.querySelector(".qe-error")), "Expected a value after '='. (at character 11)", "the position is also in words");
  assert.equal(editor.querySelector(".qe-error").getAttribute("role"), "alert");
  assert.equal(area.getAttribute("aria-invalid"), "true");
  same(document.getElementById(area.getAttribute("aria-describedby")), editor.querySelector(".qe-error"));

  type(area, "eventName=Console");
  assert.equal(editor.querySelector(".qe-error").hidden, true, "typing clears the old error");
  assert.equal(layer.querySelector(".tok-error"), null);
  assert.equal(area.hasAttribute("aria-invalid"), false);
  assert.equal(layer.textContent, "eventName=Console");
  assert.deepEqual(log.changes, ["eventName=Console"]);
  editor.setValue("a\n");
  assert.equal(layer.textContent, "a\n ", "a trailing newline keeps its line in the layer");
  assert.equal(editor.getValue(), "a\n");
  editor.closeSuggestions();
});

test("Cmd+Enter and Ctrl+Enter run; plain Enter is a new line", () => {
  reset();
  const { area, log } = editorWith();
  assert.equal(key(area, "Enter", { metaKey: true }), false, "the key is consumed");
  key(area, "Enter", { ctrlKey: true });
  assert.equal(key(area, "Enter"), true, "plain Enter is left to the textarea");
  assert.deepEqual(log.runs, ["eventName=ConsoleLogin | stats count() by x", "eventName=ConsoleLogin | stats count() by x"]);
});

test("autocomplete offers local answers at once and the server's when they arrive", async () => {
  reset();
  let reply = () => Promise.resolve(null);
  const asked = [];
  const { editor, area, list, options, log } = editorWith({ value: "", suggest: (text, cursor) => { asked.push([text, cursor]); return reply(text); } });
  assert.equal(list.hidden, true);

  type(area, "eve");
  assert.equal(list.hidden, true, "nothing happens on the keystroke itself");
  await tick(160);
  assert.equal(list.hidden, false);
  assert.deepEqual(options().slice(0, 2), ["eventName", "eventSource"], "known fields first, without waiting for the server");
  assert.deepEqual(asked, [["eve", 3]]);
  assert.equal(area.getAttribute("aria-activedescendant"), list.children[0].id);
  assert.equal(list.children[0].getAttribute("aria-selected"), "true");

  key(area, "ArrowDown");
  assert.equal(list.children[1].getAttribute("aria-selected"), "true");
  assert.equal(key(area, "Enter"), false, "Enter accepts instead of adding a line");
  assert.equal(area.value, "eventSource:");
  assert.equal(area.selectionStart, 12);
  assert.equal(log.changes[log.changes.length - 1], "eventSource:");

  type(area, "eventName=");
  await tick(160);
  assert.deepEqual(options(), ["ConsoleLogin"], "after an operator the field's values are offered");
  key(area, "Tab");
  assert.equal(area.value, "eventName=ConsoleLogin");
  assert.equal(list.hidden, true);

  reply = () => Promise.resolve({ context: "field", replace: { start: 0, end: 3 }, items: [{ text: "eventVersion", kind: "field", detail: "74% of events", insert: "eventVersion:" }] });
  type(area, "eve");
  await tick(160);
  assert.deepEqual(options(), ["eventVersion"], "the server's list replaces the local one");
  assert.equal(textOf(editor.querySelector('[aria-live="polite"]')), "1 suggestion");
  assert.equal(key(area, "Escape"), false);
  assert.equal(list.hidden, true);
  assert.equal(area.hasAttribute("aria-activedescendant"), false);
  assert.equal(area.value, "eve", "Escape closes the list and keeps the text");
});

test("a slow or failing suggest call never disturbs typing", async () => {
  reset();
  const pending = [];
  const { area, list, options } = editorWith({ value: "", suggest: () => new Promise((resolve, reject) => pending.push({ resolve, reject })) });
  type(area, "eve");
  await tick(160);
  type(area, "even");
  await tick(160);
  assert.equal(pending.length, 2);
  pending[0].resolve({ replace: { start: 0, end: 3 }, items: [{ text: "STALE", kind: "field", insert: "STALE" }] });
  await tick(5);
  assert.ok(!options().includes("STALE"), "an answer for text that has moved on is dropped");
  assert.deepEqual(options().slice(0, 2), ["eventName", "eventSource"]);
  pending[1].reject(new Error("502"));
  await tick(5);
  assert.equal(list.hidden, false, "a failed call leaves the local list in place");
  assert.equal(area.value, "even");
  area.blur();
  assert.equal(list.hidden, true, "leaving the field closes the list");
});

test("Ctrl+Space asks for suggestions and Alt+Up walks the history", async () => {
  reset();
  const { editor, area, list, options } = editorWith({ value: "", history: () => ["errorCode:* | top 10 eventName", "eventName:ConsoleLogin"] });
  key(area, " ", { ctrlKey: true });
  assert.equal(list.hidden, false, "an empty editor still offers fields when asked");
  assert.ok(options().includes("eventName"));
  type(area, "my draft");
  key(area, "ArrowUp", { altKey: true });
  assert.equal(area.value, "errorCode:* | top 10 eventName");
  assert.equal(textOf(editor.querySelector('[aria-live="polite"]')), "History 1 of 2");
  key(area, "ArrowUp", { altKey: true });
  key(area, "ArrowUp", { altKey: true });
  assert.equal(area.value, "eventName:ConsoleLogin", "the oldest entry is the end");
  key(area, "ArrowDown", { altKey: true });
  key(area, "ArrowDown", { altKey: true });
  assert.equal(area.value, "my draft", "coming back restores what was being typed");
  await tick(160);
  editor.closeSuggestions();
});

test("the JSON tree opens lazily, reports field paths and bounds what it draws", () => {
  reset();
  const clicks = [];
  const event = { eventName: "ConsoleLogin", userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/alice" }, resources: [{ arn: "arn:aws:s3:::example-bucket" }], "weird key": { inner: 1 }, empty: {}, nothing: null };
  const tree = mount(C.jsonTree(event, { expandDepth: 1, onValueClick: ({ path, value }) => clicks.push([path, value]), actions: (path) => (path === "eventName" ? h("span", { class: "extra" }, "+") : null) }));
  assert.equal(tree.getAttribute("role"), "tree");
  const toggles = () => tree.querySelectorAll(".json-toggle");
  const toggle = (label) => toggles().find((t) => textOf(t).startsWith(label));
  assert.equal(toggles()[0].getAttribute("aria-expanded"), "true");
  assert.equal(toggle("userIdentity").getAttribute("aria-expanded"), "false");
  assert.equal(textOf(toggle("userIdentity")), "userIdentity: {2 keys}");
  assert.equal(toggle("userIdentity").parentNode.querySelector(".json-children").children.length, 0, "closed nodes are not built");
  assert.equal(tree.querySelectorAll(".extra").length, 1);
  assert.ok(textOf(tree).includes("empty: {0 keys}") && textOf(tree).includes("nothing: null"));

  toggle("userIdentity").click();
  assert.equal(toggle("userIdentity").getAttribute("aria-expanded"), "true");
  findByText(tree, '"arn:aws:iam::111122223333:user/alice"', "button").click();
  toggle("resources").click();
  toggle("0").click();
  findByText(tree, '"arn:aws:s3:::example-bucket"', "button").click();
  toggle("weird key").click();
  findByText(tree, "1", "button").click();
  assert.deepEqual(clicks, [["userIdentity.arn", "arn:aws:iam::111122223333:user/alice"], ["resources.arn", "arn:aws:s3:::example-bucket"], ["`weird key`.inner", 1]], "paths are the query language's field paths");

  tree.collapseAll();
  assert.equal(toggle("userIdentity").getAttribute("aria-expanded"), "false");
  assert.equal(toggles()[0].getAttribute("aria-expanded"), "true", "the root stays open");
  tree.expandAll();
  assert.ok(toggles().every((t) => t.getAttribute("aria-expanded") === "true"));

  const wide = {};
  for (let i = 0; i < 250; i += 1) wide["k" + i] = i;
  const big = mount(C.jsonTree({ wide, long: "x".repeat(2500) }, { expandDepth: 2 }));
  assert.equal(big.querySelectorAll(".json-value").length, 201, "200 children and the long string, not 250");
  assert.ok(textOf(big).includes("50 more not shown. Use the raw JSON to see all."));
  assert.ok(textOf(big).includes("(2500 characters, shortened)"));
  assert.equal(big.querySelector("button.json-value"), null, "without onValueClick values are plain text");
});

test("key-value lists and code blocks show text exactly", async () => {
  reset();
  const list = mount(C.kvList([{ key: "Index", value: "main" }, { key: "ARN", value: "arn:aws:iam::111122223333:user/alice", mono: true, copy: true }, { key: "Rule", value: "Root console sign-in", href: "#/detections/rul_001" }, { key: "Missing", value: null }, { key: "Empty", value: "" }, null, { key: "Status", value: C.statusDot("quiet") }, { key: "Long", value: "y".repeat(50), maxLength: 10 }]));
  assert.deepEqual(list.querySelectorAll("dt").map(textOf), ["Index", "ARN", "Rule", "Missing", "Empty", "Status", "Long"]);
  const values = list.querySelectorAll("dd");
  assert.equal(textOf(values[3]), "\u2013", "a missing value is a dash, never 'undefined' or 'null'");
  assert.equal(textOf(values[4]), "\u2013");
  assert.equal(values[2].querySelector("a").getAttribute("href"), "#/detections/rul_001");
  assert.equal(textOf(values[5]), "Quiet");
  assert.equal(textOf(values[6]), "yyyyyyyyy\u2026");
  values[1].querySelector("button").click();
  await tick(2);
  assert.equal(clipboard.text, "arn:aws:iam::111122223333:user/alice");
  assert.equal(values[1].querySelector("button").getAttribute("aria-label"), "Copy ARN");

  const code = mount(C.codeBlock('resource "aws_iam_role" "trailgrep_reader" {\n  name = "<b>"\n}', { label: "Terraform" }));
  assert.equal(code.querySelector("code").textContent, 'resource "aws_iam_role" "trailgrep_reader" {\n  name = "<b>"\n}');
  assert.equal(code.querySelector("code").children.length, 0);
  assert.equal(code.querySelector("pre").getAttribute("tabindex"), "0", "a scrolling block is reachable from the keyboard");
  code.setText("b = 2");
  assert.equal(code.getText(), "b = 2");
  code.querySelector("button").click();
  await tick(2);
  assert.equal(clipboard.text, "b = 2", "copy takes the current text");
  for (const t of document.getElementById("toasts").children.slice()) t.dismiss();
});

test("the combobox filters, selects from the keyboard and loads remotely", async () => {
  reset();
  const options = [{ value: "main", label: "main", hint: "90 days" }, { value: "audit", label: "audit" }, { value: "domain-logs", label: "domain-logs" }];
  assert.deepEqual(C.filterOptions(options, "ma").map((o) => o.value), ["main", "domain-logs"], "prefix matches come before substring matches");
  assert.deepEqual(C.filterOptions(options, "", 2).map((o) => o.value), ["main", "audit"]);
  assert.deepEqual(C.filterOptions(options, "zz"), []);

  const picked = [];
  const combo = mount(C.combobox({ label: "Index", options, value: "audit", onSelect: (o) => picked.push(o.value) }));
  const control = combo.control;
  const list = combo.querySelector('[role="listbox"]');
  assert.equal(control.getAttribute("role"), "combobox");
  assert.equal(control.value, "audit");
  assert.equal(combo.getValue(), "audit");
  control.focus();
  assert.equal(control.getAttribute("aria-expanded"), "true");
  type(control, "ma");
  assert.deepEqual(list.querySelectorAll('[role="option"]').map((li) => textOf(li.querySelector(".truncate"))), ["main", "domain-logs"]);
  key(control, "ArrowDown");
  assert.equal(control.getAttribute("aria-activedescendant"), list.querySelectorAll('[role="option"]')[1].id);
  key(control, "ArrowUp");
  key(control, "Enter");
  assert.deepEqual(picked, ["main"]);
  assert.equal(combo.getValue(), "main");
  assert.equal(list.hidden, true);
  type(control, "zz");
  assert.equal(textOf(list), "No match.");
  key(control, "Escape");
  assert.equal(control.getAttribute("aria-expanded"), "false");

  const custom = mount(C.combobox({ label: "Tag", options: ["prod"], allowCustom: true, onSelect: (o) => picked.push(o.value + (o.custom ? "*" : "")) }));
  type(custom.control, " staging ");
  key(custom.control, "Enter");
  assert.equal(picked[1], "staging*");

  let fail = false;
  const remote = mount(C.combobox({ label: "User", load: async (text) => { if (fail) throw new Error("the directory is offline"); return [text + "@example.com"]; } }));
  type(remote.control, "dana");
  await tick(180);
  assert.equal(textOf(remote.querySelector('[role="option"]')), "dana@example.com");
  fail = true;
  type(remote.control, "x");
  await tick(180);
  assert.equal(textOf(remote.querySelector('[role="listbox"]')), "Could not load options: the directory is offline");
  remote.control.blur();
});

test("the time range picker offers presets first and checks a custom range", () => {
  reset();
  const chosen = [];
  const picker = mount(C.timeRangePicker({ value: { start: "-24h", end: "now" }, onChange: (range) => chosen.push(range) }));
  assert.equal(textOf(picker), "Time range: Last 24 hours");
  picker.click();
  const panel = () => overlays().querySelector(".timepicker");
  const presets = () => panel().querySelectorAll(".timepicker-preset");
  assert.equal(presets().length, 8);
  assert.equal(textOf(presets()[7]), "All time", "the last preset reaches every event there is");
  assert.deepEqual(presets().filter((p) => p.getAttribute("aria-selected") === "true").map(textOf), ["Last 24 hours"]);
  same(document.activeElement, presets()[3], "the current preset has focus");
  key(document.activeElement, "ArrowDown");
  same(document.activeElement, presets()[4]);
  document.activeElement.click();
  assert.deepEqual(chosen, [{ start: "-7d", end: "now" }]);
  assert.equal(panel(), null);
  assert.equal(textOf(picker), "Time range: Last 7 days");
  assert.equal(picker.getAttribute("aria-expanded"), "false");

  picker.click();
  const [from, to] = panel().querySelectorAll('input[type="datetime-local"]');
  assert.ok(panel().querySelector('label[for="' + from.id + '"]') && panel().querySelector('label[for="' + to.id + '"]'));
  from.value = "";
  fire(panel().querySelector("form"), "submit");
  assert.equal(textOf(panel().querySelector(".field-error")), "Enter both a start and an end.");
  from.value = "2026-12-24T10:00";
  to.value = "2026-12-24T09:00";
  fire(panel().querySelector("form"), "submit");
  assert.equal(textOf(panel().querySelector(".field-error")), "The start must be before the end.");
  assert.equal(chosen.length, 1);
  to.value = "2026-12-24T11:30";
  fire(panel().querySelector("form"), "submit");
  assert.equal(chosen.length, 2);
  assert.equal(Date.parse(chosen[1].end) - Date.parse(chosen[1].start), 90 * 60000);
  assert.match(chosen[1].start, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, "an absolute range is sent as RFC 3339");
  assert.equal(panel(), null);
  picker.setValue({ start: "-1h", end: "now" });
  assert.equal(textOf(picker), "Time range: Last hour");
  assert.deepEqual(picker.getValue(), { start: "-1h", end: "now" });

  // All time: the query API takes the word; the picker says it and shows no 1970 start.
  reset();
  const picked = [];
  const wide = mount(C.timeRangePicker({ value: { start: "-24h", end: "now" }, onChange: (range) => picked.push(range) }));
  wide.click();
  findByText(overlays(), "All time", "button").click();
  assert.deepEqual(picked, [{ start: "all", end: "now" }]);
  assert.equal(textOf(wide), "Time range: All time");
  wide.click();
  assert.equal(overlays().querySelector('input[type="datetime-local"]').value, "");
  assert.deepEqual(overlays().querySelectorAll(".timepicker-preset").filter((p) => p.getAttribute("aria-selected") === "true").map(textOf), ["All time"]);
});

const BASE = Date.parse("2026-12-24T00:00:00Z");
const BUCKETS = Array.from({ length: 24 }, (_, i) => ({ t: BASE + i * 3600000, count: i === 5 ? 0 : i * 3 }));

test("the histogram draws one bar per bucket and zooms by drag or by keyboard", () => {
  reset();
  const brushed = [];
  const chart = mount(C.histogram({ buckets: BUCKETS, spanSeconds: 3600, utc: true, onBrush: (range) => brushed.push([(range.startMs - BASE) / 3600000, (range.endMs - BASE) / 3600000]) }));
  const plot = chart.querySelector(".histogram");
  assert.equal(chart.querySelectorAll("path.bar").length, 22, "buckets with no events draw no bar");
  const svg = chart.querySelector("svg");
  assert.equal(svg.getAttribute("role"), "img");
  assert.equal(svg.getAttribute("aria-label"), "813 events in 24 buckets. Peak 69 at 24 Dec 2026, 23:00 UTC.");
  assert.equal(chart.querySelectorAll("path.bar").filter((p) => !p.getAttribute("class").includes("c-series-1")).length, 0, "one series, one colour");

  plot._rect = { left: 0, top: 0, width: 640, height: 120 };
  fire(plot, "pointerdown", { clientX: 44 + 100, clientY: 40, button: 0, pointerId: 1 });
  fire(plot, "pointermove", { clientX: 44 + 300, clientY: 40 });
  assert.ok(chart.querySelector(".chart-brush"), "the selection is drawn while dragging");
  fire(plot, "pointerup", { clientX: 44 + 300, clientY: 40, pointerId: 1 });
  assert.deepEqual(brushed, [[4, 13]], "the range snaps outward to whole buckets");
  fire(plot, "pointerdown", { clientX: 200, clientY: 40, button: 0, pointerId: 1 });
  fire(plot, "pointerup", { clientX: 201, clientY: 40, pointerId: 1 });
  fire(plot, "pointerdown", { clientX: 200, clientY: 40, button: 2, pointerId: 1 });
  fire(plot, "pointerup", { clientX: 400, clientY: 40, pointerId: 1 });
  assert.equal(brushed.length, 1, "a click, or another mouse button, does not zoom");

  plot.focus();
  key(plot, "ArrowRight");
  assert.equal(textOf(chart.querySelector('[aria-live="polite"]')), "24 Dec 2026, 00:00 UTC: 0 events");
  key(plot, "ArrowRight");
  key(plot, "ArrowRight", { shiftKey: true });
  key(plot, "ArrowRight", { shiftKey: true });
  assert.ok(textOf(chart.querySelector('[aria-live="polite"]')).startsWith("Selected 24 Dec 2026, 01:00 UTC: 3 events to 24 Dec 2026, 03:00 UTC: 9 events."));
  key(plot, "Enter");
  assert.deepEqual(brushed[1], [1, 4]);
  key(plot, "Escape");
  assert.equal(chart.querySelector(".chart-brush"), null);
  key(plot, "End");
  key(plot, "Enter");
  assert.deepEqual(brushed[2], [23, 24], "Enter on one bar zooms to that bucket");

  assert.deepEqual(chart.tableData().rows[23], ["24 Dec 2026, 23:00 UTC", "69"]);
  chart.setLoading(true);
  assert.equal(chart.getAttribute("aria-busy"), "true");
  chart.update({ buckets: [], spanSeconds: 60 });
  assert.equal(textOf(chart.querySelector(".chart-empty")), "No events in this time range.");
  assert.equal(chart.querySelector("svg"), null);
});

test("series charts: fixed colour slots, a legend for two or more series, a table twin", () => {
  reset();
  const days = ["Mon", "Tue", "Wed"];
  const bars = C.stackedBars({ categories: days, series: [{ name: "CloudTrail", values: [3, 5, 4] }, { name: "Okta", values: [1, 0, 2] }], label: "GB per day" });
  const frame = mount(C.chartFrame({ title: "Ingest by source", subtitle: "GB per day", chart: bars, legend: bars.legendItems(), tableData: bars.tableData() }));
  assert.deepEqual(frame.querySelectorAll(".legend-item").map(textOf), ["CloudTrail", "Okta"]);
  assert.deepEqual(bars.legendItems().map((i) => i.colorClass), ["c-series-1", "c-series-2"]);
  assert.equal(bars.querySelectorAll(".bar").length, 5, "a zero segment draws nothing");
  assert.deepEqual(bars.tableData(), { columns: ["Period", "CloudTrail", "Okta", "Total"], rows: [["Mon", "3", "1", "4"], ["Tue", "5", "0", "5"], ["Wed", "4", "2", "6"]] });

  const plot = bars.querySelector(".chart-plot");
  plot.focus();
  key(plot, "ArrowRight");
  assert.equal(textOf(bars.querySelector('[aria-live="polite"]')), "Mon: Okta 1, CloudTrail 3, total 4", "the keyboard reads every value");
  assert.equal(textOf(bars.querySelector(".chart-tip")).replace(/\s+/g, " "), "Mon1Okta3CloudTrail4total");
  key(plot, "Escape");
  assert.equal(bars.querySelector(".chart-tip").hidden, true);

  assert.equal(frame.querySelector(".chart-table"), null);
  findByText(frame, "Table", "button").click();
  assert.equal(frame.querySelector(".chart-body").hidden, true);
  assert.deepEqual(frame.querySelectorAll(".chart-table tbody tr").map(textOf), ["Mon314", "Tue505", "Wed426"]);
  assert.equal(textOf(frame.querySelector(".chart-table caption")), "Ingest by source");
  findByText(frame, "Chart", "button").click();
  assert.equal(frame.querySelector(".chart-body").hidden, false);

  const single = C.stackedBars({ categories: days, series: [{ name: "Events", values: [1, 2, 3] }] });
  const lone = mount(C.chartFrame({ title: "Events", chart: single, legend: single.legendItems() }));
  assert.equal(lone.querySelector(".legend"), null, "one series needs no legend");
  assert.equal(lone.querySelector(".segmented").hidden, true, "no table data, no table switch");
  assert.deepEqual(single.tableData().columns, ["Period", "Events"]);

  const severity = C.stackedBars({ categories: days, series: [{ name: "high", values: [1, 1, 1] }, { name: "low", values: [2, 2, 2] }], palette: "severity" });
  assert.deepEqual(severity.legendItems().map((i) => i.colorClass), ["c-ramp-2", "c-ramp-4"], "severity colours follow the meaning, not the position");

  const many = C.stackedBars({ categories: ["Mon"], series: Array.from({ length: 11 }, (_, i) => ({ name: "s" + i, values: [i + 1] })) });
  assert.equal(many.legendItems().length, 8, "never a ninth colour");
  assert.deepEqual([many.legendItems()[7].label, many.legendItems()[7].colorClass], ["Other (4)", "c-series-other"]);
  assert.equal(many.tableData().rows[0][8], String(8 + 9 + 10 + 11));
  assert.equal(charts.seriesClass(7), "c-series-8");
  assert.equal(charts.seriesClass(8), "c-series-other");
  assert.equal(charts.foldSeries([{ name: "a", values: [1] }]).length, 1);

  const nothing = mount(C.stackedBars({ categories: days, series: [{ name: "a", values: [0, 0, 0] }] }));
  assert.equal(textOf(nothing.querySelector(".chart-empty")), "No data in this time range.");

  const line = mount(C.timeChart({ utc: true, label: "Lag", series: [{ name: "p95", points: [[BASE, 3], [BASE + 3600000, null], [BASE + 7200000, 9]] }, { name: "p50", points: [[BASE, 1], [BASE + 3600000, 2], [BASE + 7200000, 2]] }] }));
  assert.equal(line.querySelectorAll("path.line").length, 2);
  assert.equal(line.querySelector("path.area"), null, "an area fill is for a single series only");
  assert.equal((line.querySelector("path.line").getAttribute("d").match(/M/g) || []).length, 2, "a missing value breaks the line instead of drawing through zero");
  assert.deepEqual(line.legendItems().map((i) => [i.label, i.shape]), [["p95", "line"], ["p50", "line"]]);
  assert.deepEqual(line.tableData().rows[1], ["24 Dec 2026, 01:00 UTC", "", "2"]);
  key(line.querySelector(".chart-plot"), "End");
  assert.equal(textOf(line.querySelector('[aria-live="polite"]')), "24 Dec 2026, 02:00 UTC: p95 9, p50 2");
  line.update({ series: [] });
  assert.equal(textOf(line.querySelector(".chart-empty")), "No data in this time range.");
});

test("small charts print their values", () => {
  reset();
  const top = mount(C.topN({ label: "Top users", limit: 2, items: [{ label: "alice", value: 42, href: "#/entities/user/alice" }, { label: "bob", value: 21, hint: "new" }, { label: "carol", value: 1 }] }));
  assert.deepEqual(top.querySelectorAll(".topn-row").map(textOf), ["alice42", "bob21new"]);
  assert.deepEqual(top.querySelectorAll("rect.mark-fill").map((r) => r.getAttribute("width")), ["100.00%", "50.00%"]);
  assert.equal(top.querySelector("a").getAttribute("href"), "#/entities/user/alice");

  const heat = mount(C.heatGrid({ rows: ["Mon", "Tue"], cols: ["00", "01", "02"], values: [[4, 0, 2], [8, 1, 0]], label: "Alerts by hour", unit: "alerts" }));
  assert.deepEqual(heat.querySelectorAll("rect.heat-cell").map((r) => r.getAttribute("class").split(" ")[1]), ["heat-3", "heat-0", "heat-2", "heat-6", "heat-1", "heat-0"]);
  key(heat.querySelector(".heat-plot"), "ArrowRight");
  key(heat.querySelector(".heat-plot"), "ArrowDown");
  assert.equal(textOf(heat.querySelector('[aria-live="polite"]')), "Tue, 00: 8 alerts");
  assert.deepEqual(heat.tableData().rows, [["Mon", "4", "0", "2"], ["Tue", "8", "1", "0"]]);

  const spark = C.sparkline([3, 5, null, 8], { label: "Events per hour, last 4 hours" });
  assert.equal(spark.getAttribute("aria-label"), "Events per hour, last 4 hours");
  assert.equal(spark.querySelectorAll("path").length, 1);
  assert.equal(spark.querySelectorAll("circle").length, 1, "the last value gets a dot");
  assert.equal(C.sparkline([], { label: "x" }).children.length, 0);

  const tile = mount(C.statTile({ label: "Events today", value: "1.2M", hint: "7-day average 1.1M", delta: { text: "9%", tone: "neutral", direction: "up" }, spark: [1, 2, 3] }));
  assert.equal(textOf(tile), "Events today1.2M\u25b2 9%7-day average 1.1M");
  assert.equal(tile.querySelector("svg").getAttribute("aria-label"), "Events today trend");
});

test("the component gallery builds every component and has no accessibility gaps", async () => {
  reset();
  const gallery = await import(join(WEB, "pages", "dev", "components.js"));
  const sections = gallery.buildGallery(BASE);
  assert.ok(sections.length >= 5);
  const page = gallery.render();
  mount(page.el || page);
  await tick(20);
  const headings = document.querySelectorAll("h2").map(textOf);
  for (const wanted of ["Buttons and badges", "Data", "States and overlays", "Charts"]) assert.ok(headings.includes(wanted), wanted);
  assert.ok(document.querySelectorAll("tr[data-index]").length <= 40, "the 10,000 row sample is virtualised");
  assert.deepEqual(a11yProblems(document), []);
  for (const label of ["Modal", "Drawer", "Confirm by typing"]) {
    findByText(document.getElementById("app"), label, "button").click();
    await tick(2);
    assert.deepEqual(a11yProblems(document), [], label);
    key(document.activeElement, "Escape");
    assert.equal(overlays().children.length, 0, label + " closes on Escape");
  }
});
