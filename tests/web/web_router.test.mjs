// lib/router.js: the hash router. Links carry the query and the time range.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { WEB } from "./helpers.mjs";

const { parseQueryString, buildQueryString, parseHash, buildHash, buildPath, compilePattern, matchRoute, patchQuery, createRouter } = await import(join(WEB, "lib", "router.js"));

test("query strings round-trip, including characters a query uses", () => {
  const query = { q: 'eventName=ConsoleLogin userAgent="aws-cli/2.0 (x; y)" | stats count() by a&b', start: "-24h", end: "now" };
  const text = buildQueryString(query);
  assert.deepEqual(parseQueryString(text), query);
  assert.ok(!text.includes(" ") && !text.includes("#"), "the encoded form has no raw space or hash");
  assert.deepEqual(parseQueryString("a=1&b=&c"), { a: "1", b: "", c: "" });
  assert.deepEqual(parseQueryString(""), {});
  assert.equal(buildQueryString({ a: null, b: undefined, c: "", d: 0 }), "d=0");
  assert.deepEqual(parseQueryString("q=a%2Bb+c"), { q: "a+b c" });
  assert.deepEqual(parseQueryString("q=%E0%A4%A"), { q: "%E0%A4%A" }, "a broken escape is kept as text, not thrown");
});

test("parseHash and buildHash agree", () => {
  assert.deepEqual(parseHash(""), { path: "/", query: {} });
  assert.deepEqual(parseHash("#/"), { path: "/", query: {} });
  assert.deepEqual(parseHash("#/search?q=a%3Ab&start=-7d"), { path: "/search", query: { q: "a:b", start: "-7d" } });
  assert.deepEqual(parseHash("#/alerts/"), { path: "/alerts", query: {} });
  assert.equal(buildHash("/search", { q: "errorCode:*", start: "-24h", end: "now" }), "#/search?q=errorCode%3A*&start=-24h&end=now");
  assert.equal(buildHash("alerts"), "#/alerts");
  const hash = buildHash("/search", { q: "a=b | top 5 c" });
  assert.deepEqual(parseHash(hash), { path: "/search", query: { q: "a=b | top 5 c" } });
});

test("patterns take parameters and a rest segment", () => {
  const compiled = compilePattern("/alerts/:id");
  assert.deepEqual(compiled.keys, ["id"]);
  assert.deepEqual(compiled.regex.exec("/alerts/alr_1").slice(1), ["alr_1"]);
  assert.equal(compilePattern("/a.b").regex.test("/axb"), false, "a dot in a path is literal");
  const routes = [{ path: "/alerts/new" }, { path: "/alerts/:id" }, { path: "/settings/*rest" }, { path: "/" }];
  assert.equal(matchRoute(routes, "/alerts/new").route, routes[0], "the first match wins");
  assert.deepEqual(matchRoute(routes, "/alerts/a%20b").params, { id: "a b" });
  assert.deepEqual(matchRoute(routes, "/settings/users/usr_1").params, { rest: "users/usr_1" });
  assert.equal(matchRoute(routes, "/alerts/a/b"), null);
  assert.equal(matchRoute(routes, "/nope"), null);
  assert.equal(matchRoute(routes, "/").route, routes[3]);
  assert.equal(buildPath("/alerts/:id", { id: "a 1/2" }), "/alerts/a%201%2F2");
});

test("patchQuery removes empty values and leaves the original alone", () => {
  const before = { q: "a", view: "json" };
  assert.deepEqual(patchQuery(before, { view: null, start: "-1h", q: "" }), { start: "-1h" });
  assert.deepEqual(before, { q: "a", view: "json" });
});

function fakeWindow(hash) {
  const listeners = [];
  const win = {
    location: { hash: hash || "", href: "http://127.0.0.1:8290/" + (hash || "") },
    history: {
      replaced: [],
      replaceState(_state, _title, url) {
        this.replaced.push(url);
        win.location.hash = url.slice(url.indexOf("#"));
        win.location.href = url;
      },
    },
    addEventListener(type, fn) {
      if (type === "hashchange") listeners.push(fn);
    },
    go(next) {
      win.location.hash = next;
      win.location.href = "http://127.0.0.1:8290/" + next;
      listeners.forEach((fn) => fn());
    },
  };
  return win;
}

test("the router resolves the hash, navigates and replaces", () => {
  const seen = [];
  const win = fakeWindow("#/search?q=alice");
  const router = createRouter({ routes: [{ path: "/" }, { path: "/search" }, { path: "/alerts/:id" }], onRoute: (match) => seen.push(match), win });
  router.start();
  assert.equal(seen.length, 1);
  assert.equal(seen[0].path, "/search");
  assert.deepEqual(seen[0].query, { q: "alice" });
  assert.equal(seen[0].previous, null);

  router.navigate("/alerts/alr_7", { tab: "events" });
  assert.equal(win.location.hash, "#/alerts/alr_7?tab=events", "navigate sets the hash; the browser adds the history entry");
  win.go(win.location.hash);
  assert.deepEqual(seen[1].params, { id: "alr_7" });
  assert.equal(seen[1].previous.path, "/search");

  router.setQuery({ tab: null, view: "json" });
  assert.equal(win.history.replaced.length, 1, "setQuery replaces: typing must not fill the history");
  assert.equal(win.location.hash, "#/alerts/alr_7?view=json");
  assert.deepEqual(seen[2].query, { view: "json" });

  router.replace("/alerts/alr_7", { view: "json" });
  assert.equal(seen.length, 3, "replacing with the same URL does nothing");

  win.go("#/nope");
  assert.equal(seen[3].route, null);
  assert.equal(router.href("/search", { q: "x" }), "#/search?q=x");
  assert.equal(router.current.path, "/nope");
});
