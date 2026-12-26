// lib/jsonview.js, lib/safe.js, lib/quicknav.js, lib/format.js: the JSON viewer's model
// and escaping, URL safety, the global search targets, number formatting.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { WEB } from "./helpers.mjs";

const json = await import(join(WEB, "lib", "jsonview.js"));
const { safeUrl, isWebLink, printable, SECRET_MARKER, isSecretMarker, secretLabel } = await import(join(WEB, "lib", "safe.js"));
const { entityKind, quickTargets } = await import(join(WEB, "lib", "quicknav.js"));
const fmt = await import(join(WEB, "lib", "format.js"));

test("leaf values are shown as JSON text, so markup is only characters", () => {
  assert.equal(json.valueText("plain"), '"plain"');
  assert.equal(json.valueText('<script>alert("x")</script>'), '"<script>alert(\\"x\\")</script>"');
  assert.equal(json.valueText("a\nb\tc\\d"), '"a\\nb\\tc\\\\d"');
  assert.equal(json.valueText("\u0000\u001b[31mred"), '"\\u0000\\u001b[31mred"', "terminal escapes are spelled out");
  assert.equal(json.valueText("abc\u202egnp.exe"), '"abc\\u202egnp.exe"', "a right-to-left override cannot reorder what is shown");
  assert.equal(json.valueText("x\u2066y\u2069\u0085"), '"x\\u2066y\\u2069\\u0085"');
  assert.equal(json.valueText(42), "42");
  assert.equal(json.valueText(-0.5), "-0.5");
  assert.equal(json.valueText(true), "true");
  assert.equal(json.valueText(null), "null");
  assert.equal(json.valueText(undefined), "null");
  assert.equal(json.valueText([1, 2, 3]), "[3 items]");
  assert.equal(json.valueText({ a: 1 }), "{1 key}");
  assert.equal(json.preview([]), "[0 items]");
  assert.equal(json.preview(["x"]), "[1 item]");
});

test("value types", () => {
  assert.deepEqual([null, undefined, [], {}, "s", 1, false].map(json.valueType), ["null", "null", "array", "object", "string", "number", "boolean"]);
  assert.deepEqual(json.entries({ b: 1, a: [2] }), [["b", 1], ["a", [2]]]);
  assert.deepEqual(json.entries(["x", "y"]), [[0, "x"], [1, "y"]]);
  assert.deepEqual(json.entries("text"), []);
});

test("field paths follow the event model: dots join, arrays add nothing", () => {
  assert.equal(json.childPath("", "userIdentity", false), "userIdentity");
  assert.equal(json.childPath("userIdentity", "arn", false), "userIdentity.arn");
  assert.equal(json.childPath("resources", 0, true), "resources");
  assert.equal(json.childPath("", "ecs.user.name", false), "ecs.user.name", "a key with dots is treated as nested");
  assert.equal(json.childPath("tags", "weird key", false), "tags.`weird key`");
  assert.equal(json.quoteSegment("eventName"), "eventName");
  assert.equal(json.quoteSegment("@timestamp"), "@timestamp");
  assert.equal(json.quoteSegment("has space"), "`has space`");
  assert.equal(json.quoteSegment("tick`mark"), "`tick\\`mark`");
  assert.equal(json.quoteSegment("9lives"), "`9lives`");
});

test("flattenEvent gives every leaf under its path", () => {
  const event = {
    _all: "ignored",
    eventName: "ConsoleLogin",
    userIdentity: { type: "IAMUser", sessionContext: { attributes: { mfaAuthenticated: false } } },
    resources: [{ arn: "arn:aws:s3:::example-bucket" }, { arn: "arn:aws:s3:::example-logs", tags: ["a", "b"] }],
    empty: {},
    none: null,
    list: [],
    bytes: 0,
    "ecs.user.name": "dana",
  };
  const flat = json.flattenEvent(event);
  assert.deepEqual(Array.from(flat.keys()), ["eventName", "userIdentity.type", "userIdentity.sessionContext.attributes.mfaAuthenticated", "resources.arn", "resources.tags", "bytes", "ecs.user.name"]);
  assert.deepEqual(flat.get("resources.arn"), ["arn:aws:s3:::example-bucket", "arn:aws:s3:::example-logs"]);
  assert.deepEqual(flat.get("resources.tags"), ["a", "b"]);
  assert.deepEqual(flat.get("bytes"), [0], "zero and false are leaves");
  assert.deepEqual(flat.get("userIdentity.sessionContext.attributes.mfaAuthenticated"), [false]);
  assert.equal(json.firstLeaf(event, "resources.arn"), "arn:aws:s3:::example-bucket");
  assert.equal(json.firstLeaf(event, "nope"), undefined);
  assert.equal(json.firstLeaf(event, "empty"), undefined);
  assert.equal(json.flattenEvent("not an object").size, 0);
  assert.equal(json.flattenEvent(null).size, 0);
});

test("fieldStats counts events per field and the commonest values", () => {
  const events = [
    { eventName: "ConsoleLogin", src: "198.51.100.14", n: 1 },
    { eventName: "ConsoleLogin", src: "203.0.113.66", tags: ["a", "a", "b"] },
    { eventName: "GetObject", src: "198.51.100.14" },
    { other: true },
  ];
  const stats = json.fieldStats(events, { top: 2 });
  assert.deepEqual(stats.map((s) => s.field), ["eventName", "src", "n", "other", "tags"]);
  assert.deepEqual(stats[0], { field: "eventName", count: 3, distinct: 2, top: [{ value: "ConsoleLogin", count: 2 }, { value: "GetObject", count: 1 }] });
  const tags = stats.find((s) => s.field === "tags");
  assert.deepEqual(tags, { field: "tags", count: 1, distinct: 2, top: [{ value: "a", count: 1 }, { value: "b", count: 1 }] }, "a value repeated inside one event counts that event once");
  assert.deepEqual(stats.find((s) => s.field === "other").top, [{ value: "true", count: 1 }]);
  assert.deepEqual(json.fieldStats([]), []);
});

test("only same-origin paths and http, https, mailto links are allowed in an href", () => {
  const allowed = ["https://example.com/a?b=c#d", "http://example.com", "HTTPS://EXAMPLE.COM", "mailto:dana@example.com", "#/search?q=a", "/v1/query/export", "./docs/index.html", "../x", "docs/page.html", "?q=1"];
  for (const url of allowed) assert.equal(safeUrl(url), url, url);
  assert.equal(safeUrl("  https://example.com  "), "https://example.com");
  const refused = [
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    " javascript:alert(1)",
    "java\tscript:alert(1)",
    "java\nscript:alert(1)",
    "\u0001javascript:alert(1)",
    "\u200bjavascript:alert(1)",
    "jav\u0000ascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/hosts",
    "blob:https://example.com/1",
    "//example.com/x",
    "/\\example.com",
    "\\\\example.com\\share",
    "ftp://example.com",
    "",
    "   ",
    null,
    undefined,
    42,
    { href: "https://example.com" },
  ];
  for (const url of refused) assert.equal(safeUrl(url), null, JSON.stringify(url));
});

test("isWebLink is true only for absolute web links", () => {
  assert.equal(isWebLink("https://example.com/path"), true);
  assert.equal(isWebLink("http://198.51.100.14:8080/"), true);
  assert.equal(isWebLink("javascript:alert(1)"), false);
  assert.equal(isWebLink("https://example.com/a b"), false);
  assert.equal(isWebLink("/local/path"), false);
  assert.equal(isWebLink("example.com"), false);
  assert.equal(isWebLink(null), false);
});

test("a stored secret comes back as a marker, which is recognised and never shown", () => {
  assert.equal(SECRET_MARKER, "********");
  const env = { redacted: "********", has_secret: true, source: "env", ref: "TRAILGREP_SLACK_TOKEN" };
  const file = { redacted: "********", has_secret: true, source: "file", ref: "/etc/trailgrep/token" };
  const stored = { redacted: "********", has_secret: true };
  for (const marker of [SECRET_MARKER, env, file, stored]) assert.equal(isSecretMarker(marker), true);
  for (const other of ["", "*******", "hunter2", null, undefined, 0, [], ["********"], {}, { redacted: "********" }, { has_secret: true }, { redacted: "********", has_secret: false }]) {
    assert.equal(isSecretMarker(other), false, JSON.stringify(other));
  }
  assert.equal(secretLabel(SECRET_MARKER), "Saved");
  assert.equal(secretLabel(stored), "Saved");
  assert.equal(secretLabel(env), "Saved: read from the environment (TRAILGREP_SLACK_TOKEN)");
  assert.equal(secretLabel(file), "Saved: read from a file (/etc/trailgrep/token)");
  assert.equal(secretLabel("hunter2"), "", "a value that is not a marker gets no label");
  const odd = secretLabel({ redacted: "********", has_secret: true, source: "env", ref: "A\u0000B" });
  assert.ok(!odd.includes("\u0000"), "a reference name is printed safely");
});

test("printable shows control characters and bounds the length", () => {
  assert.equal(printable("ok"), "ok");
  assert.equal(printable(null), "");
  assert.equal(printable(undefined), "");
  assert.equal(printable(0), "0");
  assert.equal(printable(false), "false");
  assert.equal(printable({ a: [1, "<b>"] }), '{"a":[1,"<b>"]}');
  assert.equal(printable("a\u0000b\u001bc\u007f"), "a\\u0000b\\u001bc\\u007f");
  assert.equal(printable("evil\u202etxt.exe"), "evil\\u202etxt.exe");
  assert.equal(printable("line\nbreak\ttab"), "line\nbreak\ttab", "newlines and tabs are ordinary whitespace");
  assert.equal(printable("abcdefghij", 5), "abcd\u2026");
  assert.equal(printable("abcde", 5), "abcde");
  assert.equal(printable("<img src=x onerror=alert(1)>"), "<img src=x onerror=alert(1)>", "markup is left as the text it is; it only ever reaches a text node");
});

test("the global search recognises pasted entities", () => {
  assert.equal(entityKind("198.51.100.14"), "ip");
  assert.equal(entityKind("999.1.1.1"), null);
  assert.equal(entityKind("2001:db8::1"), "ip");
  assert.equal(entityKind("AKIAEXAMPLE000000001"), "access_key");
  assert.equal(entityKind("d41d8cd98f00b204e9800998ecf8427e"), "hash");
  assert.equal(entityKind("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "hash");
  assert.equal(entityKind("dana@example.com"), "user");
  assert.equal(entityKind("eventName=ConsoleLogin"), null);
  assert.equal(entityKind("two words"), null);
  assert.equal(entityKind(""), null);
  assert.equal(entityKind("12:30"), null, "a clock time is not an address");
});

test("quickTargets offers a search first, then the entity, then pages", () => {
  const nav = [{ label: "Search", path: "/search" }, { label: "Settings", path: "/settings" }, { label: "Alerts", path: "/alerts" }];
  assert.deepEqual(quickTargets("", nav), []);
  assert.deepEqual(quickTargets("   ", nav), []);
  const ip = quickTargets(" 203.0.113.66 ", nav, { start: "-7d", end: "now" });
  assert.deepEqual(ip, [
    { kind: "search", label: "Search events for 203.0.113.66", path: "/search", query: { q: "203.0.113.66", start: "-7d", end: "now" } },
    { kind: "entity", label: "Open ip 203.0.113.66", path: "/entities/ip/203.0.113.66" },
  ]);
  const user = quickTargets("dana/x@example.com", nav);
  assert.equal(user[1].path, "/entities/user/dana%2Fx%40example.com", "the value is one path segment");
  const pages = quickTargets("se", nav);
  assert.deepEqual(pages.map((t) => t.label), ["Search events for se", "Go to Search", "Go to Settings"]);
  assert.deepEqual(quickTargets("x", null).length, 1);

  // What the caller's role cannot open is not offered.
  assert.deepEqual(quickTargets("203.0.113.66", nav, null, { search: false }).map((t) => t.kind), ["entity"]);
  assert.deepEqual(quickTargets("203.0.113.66", nav, null, { entity: false }).map((t) => t.kind), ["search"]);
  assert.deepEqual(quickTargets("203.0.113.66", nav, null, { search: false, entity: false }), []);
  assert.deepEqual(quickTargets("al", nav, null, { search: false, entity: false }), [{ kind: "page", label: "Go to Alerts", path: "/alerts" }]);
});

test("numbers, sizes, money and percentages read the same on every machine", () => {
  assert.equal(fmt.formatNumber(1284), "1,284");
  assert.equal(fmt.formatNumber(1234567.891), "1,234,567.89");
  assert.equal(fmt.formatNumber(-1234.5), "-1,234.5");
  assert.equal(fmt.formatNumber(12.5, 2), "12.50");
  assert.equal(fmt.formatNumber(0), "0");
  assert.equal(fmt.formatNumber(null), "\u2013");
  assert.equal(fmt.formatNumber("abc"), "\u2013");
  assert.equal(fmt.formatCompact(9999), "9,999");
  assert.equal(fmt.formatCompact(12900), "12.9K");
  assert.equal(fmt.formatCompact(4200000), "4.2M");
  assert.equal(fmt.formatCompact(250000000), "250M");
  assert.equal(fmt.formatCompact(3000000000), "3B");
  assert.equal(fmt.formatBytes(0), "0 B");
  assert.equal(fmt.formatBytes(999), "999 B");
  assert.equal(fmt.formatBytes(1000), "1.00 KB");
  assert.equal(fmt.formatBytes(41500000000), "41.5 GB");
  assert.equal(fmt.formatBytes(123456789000), "123 GB");
  assert.equal(fmt.formatGb(41.5), "41.50 GB");
  assert.equal(fmt.formatGb(1234.5678, 1), "1,234.6 GB");
  assert.equal(fmt.formatMoney(1234.5), "$1,234.50");
  assert.equal(fmt.formatMoney(0.085, "USD", 3), "$0.085");
  assert.equal(fmt.formatMoney(-12, "EUR"), "-\u20ac12.00");
  assert.equal(fmt.formatMoney(undefined), "\u2013");
  assert.equal(fmt.formatPercent(0.4567), "46%");
  assert.equal(fmt.formatPercent(0.4567, 1), "45.7%");
  assert.equal(fmt.formatPercent(null), "\u2013");
  assert.equal(fmt.plural(1, "event"), "1 event");
  assert.equal(fmt.plural(1284, "event"), "1,284 events");
  assert.equal(fmt.plural(2, "query", "queries"), "2 queries");
  assert.equal(fmt.initials("Dana Okafor"), "DO");
  assert.equal(fmt.initials("dana.okafor@example.com"), "DO");
  assert.equal(fmt.initials(""), "?");
  assert.equal(fmt.titleCase("detection_engineer"), "Detection engineer");
});

test("durations and ages never show a part of sixty", () => {
  assert.equal(fmt.formatDuration(950), "950 ms");
  assert.equal(fmt.formatDuration(1000), "1.0 s");
  assert.equal(fmt.formatDuration(9960), "10 s");
  assert.equal(fmt.formatDuration(14200), "14 s");
  assert.equal(fmt.formatDuration(59600), "1m 0s");
  assert.equal(fmt.formatDuration(119500), "2m 0s");
  assert.equal(fmt.formatDuration(125000), "2m 5s");
  assert.equal(fmt.formatDuration(7500000), "2h 5m");
  assert.equal(fmt.formatDuration(3 * 86400000 + 5 * 3600000), "3d 5h");
  assert.equal(fmt.formatDuration(-5), "0 ms");
  assert.equal(fmt.formatDuration(null), "\u2013");
  const now = Date.parse("2026-12-24T12:00:00Z");
  assert.equal(fmt.formatAge("2026-12-24T11:59:40Z", now), "just now");
  assert.equal(fmt.formatAge("2026-12-24T11:55:00Z", now), "5 minutes ago");
  assert.equal(fmt.formatAge("2026-12-24T11:00:00Z", now), "1 hour ago");
  assert.equal(fmt.formatAge("2026-12-22T12:00:00Z", now), "2 days ago");
  assert.equal(fmt.formatAge("2026-12-27T12:00:00Z", now), "in 3 days");
  assert.equal(fmt.formatAge("2026-12-24T12:00:20Z", now), "in a moment");
  assert.equal(fmt.formatAge(now - 7200000, now), "2 hours ago");
  assert.equal(fmt.formatAge("never", now), "");
});
