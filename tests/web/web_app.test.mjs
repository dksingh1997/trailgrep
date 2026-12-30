// The whole application, booted from web/app.js against the dev server with the real
// API server in process over demo data (no socket; see appkit.mjs): the shell, the
// router, Home and Search as an administrator uses them, and the files a browser would
// download. Pages of other areas are visited only as far as the shell goes (address,
// title, current navigation item); their content has its own tests.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { runInThisContext } from "node:vm";
import { installDom, textOf, tick, fire, key, type, findByText, same } from "./fakedom.mjs";
import { WEB, a11yProblems, startServer } from "./helpers.mjs";
import { boot, store } from "./appkit.mjs";

const NAV = ["Home", "Search", "Alerts", "Detections", "Connections", "Entities", "Dashboards", "Library", "Settings"];

test("an administrator opens the app: shell, Home, navigation and the global search", async (t) => {
  const app = await boot(t);
  const { document } = app;
  await app.until(() => document.querySelector("section[data-panel]"), "the Home panels");

  // Boot: who am I first, then the page. Home is one request.
  assert.equal(app.server.requests[0].target, "/v1/me");
  assert.equal(app.sent("GET", "/v1/home").length, 1);
  assert.equal(app.sent("GET", "/v1/health").length, 1);
  assert.equal(app.title(), "Home \u00b7 Trailgrep");
  assert.equal(document.getElementById("app").hasAttribute("aria-busy"), false);

  // The navigation of docs/spec/product.md section 3, in order, with the current page marked.
  assert.deepEqual(app.nav(), NAV);
  assert.deepEqual(app.currentNav(), ["Home"]);
  assert.equal(document.querySelector("nav").getAttribute("aria-label"), "Main");
  assert.deepEqual(document.querySelectorAll(".nav-item").map((a) => a.getAttribute("href")), ["#/", "#/search", "#/alerts", "#/detections", "#/connections", "#/entities", "#/dashboards", "#/library", "#/settings"]);

  // The top bar: workspace, time range, health, theme, account.
  const topbar = document.querySelector(".topbar");
  assert.equal(textOf(topbar.querySelector(".topbar-workspace")), "Example Corp");
  assert.equal(textOf(app.main().querySelector(".home-composer .timepicker-trigger")), "Time range: Last 24 hours");
  const health = topbar.querySelector(".health-link");
  assert.match(health.getAttribute("aria-label"), /^System health: .+/);
  assert.match(textOf(health), /Healthy|Degraded|Down/, "the health state is a word, not only a dot");
  assert.equal(health.getAttribute("href"), "#/settings/health");
  assert.equal(textOf(topbar.querySelector(".user-name")), "Dana Admin");
  assert.equal(document.querySelector('[role="menuitemradio"]'), null);
  assert.ok(topbar.querySelector('button[aria-label="Theme: follow system"]'));
  assert.deepEqual(a11yProblems(document), []);
  assert.deepEqual(app.errors, []);

  // Theme: system -> light -> dark -> system, remembered.
  topbar.querySelector('button[aria-label="Theme: follow system"]').click();
  assert.equal(document.documentElement.getAttribute("data-theme"), "light");
  assert.equal(globalThis.localStorage.getItem("trailgrep.theme"), "light");
  topbar.querySelector('button[aria-label="Theme: light"]').click();
  assert.equal(document.documentElement.getAttribute("data-theme"), "dark");
  topbar.querySelector('button[aria-label="Theme: dark"]').click();
  assert.equal(document.documentElement.hasAttribute("data-theme"), false);
  assert.equal(globalThis.localStorage.getItem("trailgrep.theme"), null);

  // "/" focuses the global search; it offers a search and, for an IP address, the entity.
  const composer = app.main().querySelector(".home-composer");
  const box = composer.querySelector('input[type="search"]');
  assert.equal(document.querySelectorAll(".topbar-search").length, 1);
  key(document.body, "/");
  same(document.activeElement, box);
  type(box, "198.51.100.14");
  const options = () => composer.querySelectorAll('[role="option"]').map((li) => textOf(li));
  assert.deepEqual(options(), ["Search events for 198.51.100.14", "Open ip 198.51.100.14"]);
  assert.equal(box.getAttribute("aria-expanded"), "true");
  type(box, "det");
  assert.deepEqual(options(), ["Search events for det", "Go to Detections"]);
  key(box, "ArrowDown");
  key(box, "Enter");
  await app.until(() => app.title() === "Detections \u00b7 Trailgrep", "the Detections page");
  assert.equal(app.hash(), "#/detections");
  same(topbar.querySelector('input[type="search"]'), box);
  assert.ok(topbar.querySelector(".timepicker-trigger"));
  assert.deepEqual(app.currentNav(), ["Detections"]);
  assert.equal(app.sent("GET", "/v1/home").length, 1);

  // Deeper paths of an area keep the area current; unknown paths say so.
  app.go("#/settings/usage");
  await app.until(() => app.title() === "Usage and cost \u00b7 Trailgrep", "a settings sub-page");
  assert.deepEqual(app.currentNav(), ["Settings"]);
  app.go("#/nowhere/at/all");
  await app.until(() => /There is no page at \/nowhere\/at\/all/.test(app.text()), "the not-found page");
  assert.deepEqual(app.currentNav(), []);
  assert.equal(app.title(), "Not found \u00b7 Trailgrep");
  assert.equal(findByText(app.main(), "Go to Home", "a").getAttribute("href"), "#/");
  same(document.activeElement, app.main(), "focus moves to the new page's content");
  const quiet = app.errors.length; // pages of other areas have their own tests

  // The component gallery is a page like any other.
  app.go("#/dev/components");
  await app.until(() => app.title() === "Components \u00b7 Trailgrep" && app.main().querySelector("h1"), "the component gallery");
  assert.deepEqual(app.errors.slice(quiet), []);

  // Back to Home: a fresh request, the panels again.
  document.querySelector(".nav-brand").click();
  app.go("#/");
  await app.until(() => document.querySelector("section[data-panel]"), "Home again");
  assert.equal(app.sent("GET", "/v1/home").length, 2);
  assert.deepEqual(app.errors.slice(quiet), []);
  await app.close();
});

test("a dialog goes with the page it was opened on, and stays through a change of the query", async (t) => {
  const app = await boot(t);
  const { document } = app;
  await app.until(() => document.querySelector("section[data-panel]"), "the Home panels");
  const { modal, drawer } = await import(join(WEB, "components", "overlay.js"));
  const overlays = () => document.getElementById("overlays");

  app.go("#/settings/usage");
  await app.until(() => app.title().startsWith("Usage"), "the Usage page");
  let closed = 0;
  modal({ title: "Invite a user", body: document.createElement("p"), onClose: () => (closed += 1) });
  drawer({ title: "Details", body: document.createElement("p"), onClose: () => (closed += 1) });
  assert.equal(overlays().querySelectorAll('[role="dialog"]').length, 2);

  // The same page with another query string: nothing closes.
  app.go("#/settings/usage?period=30d");
  await tick();
  await tick();
  assert.equal(closed, 0);
  assert.equal(overlays().querySelectorAll('[role="dialog"]').length, 2);

  // Another page, as the Back button would bring it: both are gone, each closed once.
  app.go("#/");
  await app.until(() => app.title().startsWith("Home"), "Home again");
  assert.equal(closed, 2);
  assert.equal(overlays().children.length, 0, "no dialog is left on top of the next page");
  assert.deepEqual(app.errors, []);
});

test("Search runs against the real engine: results, click-to-filter, errors, table results, Back", async (t) => {
  const app = await boot(t, { hash: "#/search" });
  const { document } = app;
  const rows = () => document.querySelectorAll("tr[data-index]");
  const facts = () => document.querySelectorAll(".search-fact").map((s) => textOf(s));
  await app.until(() => rows().length > 0 && facts().length > 0, "the first search result");
  assert.equal(app.title(), "Search \u00b7 Trailgrep");
  assert.deepEqual(app.currentNav(), ["Search"]);
  assert.equal(app.hash(), "#/search?start=-24h&end=now", "the defaults are written to the URL");
  assert.equal(app.sent("POST", "/v1/query").length, 1, "the page is rendered once and searches once");
  assert.equal(app.sent("POST", "/v1/query/histogram").length, 1);

  // Writes carry the CSRF token of the session (the server refuses them without it);
  // the session itself is a cookie, not a header. An empty editor asks for everything.
  const first = app.sent("POST", "/v1/query")[0];
  assert.equal(first.status, 200);
  assert.match(first.headers["X-CSRF-Token"], /^[0-9a-f]{32,}$/);
  assert.equal(first.headers["X-CSRF-Token"], app.server.cookies.get("trailgrep_csrf"));
  assert.equal(first.headers["X-CSRF-Token"], store.get("me").csrf_token);
  assert.equal(first.headers.Authorization, undefined);
  assert.deepEqual(JSON.parse(first.body), { limit: 200, query: "*", start: "-24h", end: "now" });
  const answered = JSON.parse(first.reply);
  assert.equal(answered.events.length, 200, "the demo holds more than a page of events in a day");
  assert.equal(facts()[0], "Showing the newest 200 of " + answered.meta.matched.toLocaleString("en-US") + " events");
  assert.match(facts()[facts().length - 1], /^(Exact|Verified)$/);
  assert.match(textOf(document.querySelector(".search-more")), /Load more/);
  // What the server knows about the indexes fills the field list beyond the loaded page.
  assert.equal(app.sent("GET", "/v1/query/history").length, 1);
  await app.until(() => app.server.requests.some((r) => /^\/v1\/indexes\/[^/]+\/fields\?top=8$/.test(r.target) && r.status === 200), "the fields of the indexes");
  assert.deepEqual(a11yProblems(document), []);

  // "/" inside the editor types a slash; it does not steal focus.
  const area = document.querySelector(".search textarea");
  area.focus();
  key(area, "/");
  same(document.activeElement, area);

  // Click a value in the field sidebar: the query text changes and the search runs.
  const field = () => document.querySelectorAll(".search-field").find((li) => textOf(li.querySelector(".search-field-name")) === "_type");
  field().querySelector(".search-field-toggle").click();
  field().querySelector('button[aria-label="Include _type = aws:cloudtrail"]').click();
  assert.equal(area.value, "_type=aws:cloudtrail");
  await app.until(() => app.sent("POST", "/v1/query").length === 2 && app.sent("POST", "/v1/query")[1].status === 200 && /^\d+ events?$/.test(facts()[0] || ""), "the filtered result");
  assert.equal(app.hash(), "#/search?start=-24h&end=now&q=_type%3Daws%3Acloudtrail");
  const second = app.sent("POST", "/v1/query")[1];
  assert.equal(JSON.parse(second.body).query, "_type=aws:cloudtrail");
  const matched = JSON.parse(second.reply).meta.matched;
  assert.ok(matched > 0 && matched < 200, "a day of CloudTrail fits on one page: " + matched);
  assert.equal(facts()[0], matched + " events");
  assert.ok(rows().length > 0 && rows().length <= matched, "the table draws the rows in view");
  assert.ok(rows().every((tr) => tr.querySelectorAll("td").some((td) => textOf(td) === "aws:cloudtrail")));

  // A query the engine rejects: the message and the position come from the server.
  type(area, "_type=aws:cloudtrail | stats count( by x");
  fire(area, "keydown", { key: "Enter", ctrlKey: true, metaKey: true });
  await app.until(() => { const e = document.querySelector(".qe-error"); return e && !e.hidden; }, "the query error");
  const refused = app.sent("POST", "/v1/query").slice(-1)[0];
  assert.equal(refused.status, 400);
  const problem = JSON.parse(refused.reply).error;
  assert.equal(problem.code, "invalid_query");
  assert.equal(typeof problem.position, "number", "the server names the position flat on the error");
  assert.match(textOf(document.querySelector(".qe-error")), /\(at character \d+\)$/);
  assert.equal(textOf(document.querySelector(".qe-error")).match(/at character/g).length, 1);
  assert.ok(document.querySelector(".qe-layer .tok-error"), "the position is underlined");
  assert.match(textOf(document.querySelector(".search-results .error-panel")), /The query has an error/);

  // A table-making stage: a chart first, the table one click away.
  type(area, "* | stats count() as events by _type | sort -events | head 5");
  fire(area, "keydown", { key: "Enter", ctrlKey: true, metaKey: true });
  await app.until(() => document.querySelector(".search-chart"), "the chart of a stats result");
  assert.match(facts()[0], /^5 rows from [\d,]+ events$/);
  findByText(document.querySelector('.segmented[aria-label="Show the result as"]'), "Table", "button").click();
  assert.deepEqual(document.querySelectorAll(".search-results thead th").map((th) => textOf(th)), ["_type", "events"]);
  assert.equal(rows().length, 5);
  assert.match(app.hash(), /&display=table$/);
  assert.deepEqual(a11yProblems(document), []);

  // The time picker in the top bar drives the search.
  const before = app.sent("POST", "/v1/query").length;
  document.querySelector(".timepicker-trigger").click();
  findByText(document.getElementById("overlays"), "Last 7 days", "button").click();
  await app.until(() => app.sent("POST", "/v1/query").length === before + 1 && app.sent("POST", "/v1/query").slice(-1)[0].status === 200, "the search over 7 days");
  assert.equal(JSON.parse(app.sent("POST", "/v1/query").slice(-1)[0].body).start, "-7d");
  assert.match(app.hash(), /start=-7d&end=now/);

  // Back to the earlier query and range: one search, the editor and the picker follow.
  const runs = app.sent("POST", "/v1/query").length;
  app.go("#/search?start=-24h&end=now&q=_type%3Daws%3Acloudtrail");
  await app.until(() => area.value === "_type=aws:cloudtrail" && /^\d+ events?$/.test(facts()[0] || ""), "the earlier search");
  await tick(30);
  assert.equal(app.sent("POST", "/v1/query").length, runs + 1, "a URL that changes the query and the range searches once");
  assert.equal(textOf(document.querySelector(".timepicker-trigger")), "Time range: Last 24 hours");
  assert.deepEqual(store.get("timeRange"), { start: "-24h", end: "now" });

  // A row opens the detail drawer; the surrounding events come from the server.
  rows()[0].click();
  const drawer = await app.until(() => document.getElementById("overlays").querySelector(".drawer"), "the detail drawer");
  assert.match(app.hash(), /&event=[0-9a-f]+$/);
  drawer.querySelector(".search-pivots button").click();
  await app.until(() => drawer.querySelector(".search-context-list, .search-context-slot p"), "the surrounding events");
  assert.equal(app.sent("GET", "/v1/query/context").slice(-1)[0].status, 200);
  drawer.close();

  // The History button lists what this session ran, as the server recorded it.
  findByText(app.main(), "History", "button").click();
  const history = await app.until(() => document.getElementById("overlays").querySelector(".search-history-list"), "the query history");
  const ran = history.querySelectorAll(".search-history-pick").map((b) => textOf(b));
  assert.ok(ran.some((text) => text.includes("stats count() as events by _type")), ran.join(" | "));
  assert.equal(app.sent("GET", "/v1/query/history").slice(-1)[0].status, 200);
  key(document.activeElement, "Escape");

  // Leaving Search stops it: no request follows a later change of the time range.
  app.go("#/nowhere");
  await app.until(() => /There is no page at \/nowhere/.test(app.text()), "another page");
  const total = app.server.requests.length;
  store.set("timeRange", { start: "-1h", end: "now" });
  await tick(30);
  assert.equal(app.server.requests.length, total);
  assert.deepEqual(app.errors, []);
  await app.close();
});

test("a shared link sets the query, the time range and the view", async (t) => {
  const app = await boot(t, { hash: "#/search?q=eventName%3DAssumeRole&start=-7d&end=now&view=json" });
  await app.until(() => app.document.querySelector(".search-json-list"), "the JSON view of a shared search");
  assert.equal(app.document.querySelector(".search textarea").value, "eventName=AssumeRole");
  assert.equal(textOf(app.document.querySelector(".timepicker-trigger")), "Time range: Last 7 days");
  assert.equal(app.sent("POST", "/v1/query").length, 1);
  assert.deepEqual(JSON.parse(app.sent("POST", "/v1/query")[0].body), { limit: 200, query: "eventName=AssumeRole", start: "-7d", end: "now" });
  await app.close();
});

test("the dev server sends every file the app loads, each under the Content-Security-Policy", async (t) => {
  const server = startServer();
  t.after(() => server.close());
  const get = async (path) => {
    const response = await server.fetch(path);
    return { status: response.status, type: response.headers.get("Content-Type"), csp: response.headers.get("Content-Security-Policy"), nosniff: response.headers.get("X-Content-Type-Options"), body: await response.text() };
  };
  const page = await get("/");
  assert.equal(page.status, 200);
  assert.equal(page.type, "text/html; charset=utf-8");
  assert.equal(page.body, readFileSync(join(WEB, "index.html"), "utf8"));
  for (const part of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "base-uri 'none'", "frame-ancestors 'none'"]) assert.ok(page.csp.includes(part), part);
  assert.ok(!/unsafe-inline|unsafe-eval|https?:|\*/.test(page.csp), "nothing inline, nothing from another origin: " + page.csp);
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>|<style|\son\w+=|\sstyle=|https?:\/\//i.test(page.body), "the page has no inline script, style, handler or outside link");

  // Everything index.html names, then every module reachable from app.js by import.
  const named = Array.from(page.body.matchAll(/(?:src|href)="([^"#]+)"/g), (m) => m[1]);
  assert.ok(named.includes("app.js") && named.includes("styles/tokens.css") && named.includes("theme-init.js"));
  const seen = new Set();
  const queue = named.map((name) => join(WEB, name));
  while (queue.length) {
    const file = queue.shift();
    if (seen.has(file)) continue;
    seen.add(file);
    const url = "/" + relative(WEB, file).split("\\").join("/");
    const got = await get(url);
    assert.equal(got.status, 200, url);
    assert.equal(got.nosniff, "nosniff", url);
    assert.equal(got.csp, page.csp, url);
    const expected = file.endsWith(".js") ? "text/javascript; charset=utf-8" : file.endsWith(".css") ? "text/css; charset=utf-8" : file.endsWith(".svg") ? "image/svg+xml" : "text/html; charset=utf-8";
    assert.equal(got.type, expected, url);
    assert.equal(got.body, readFileSync(file, "utf8"), url);
    if (file.endsWith(".js")) {
      const code = got.body.replace(/^\s*\/\/.*$/gm, ""); // comments show example imports
      const wanted = [];
      for (const m of code.matchAll(/^(?:import|export)\s[^;]*?\sfrom\s+"([^"]+)";/gm)) wanted.push(m[1]);
      for (const m of code.matchAll(/^import\s+"([^"]+)";/gm)) wanted.push(m[1]);
      for (const m of code.matchAll(/\bimport\(\s*"([^"]+)"\s*\)/g)) wanted.push(m[1]);
      for (const spec of wanted) {
        assert.match(spec, /^\.{1,2}\/.+\.js$/, url + " imports only relative modules (no packages, no CDN): " + spec);
        queue.push(resolve(dirname(file), spec));
      }
    }
    if (file.endsWith(".css")) assert.ok(!/@import|url\(\s*["']?(?:https?:|\/\/)/.test(got.body), url + " loads nothing from elsewhere");
  }
  const modules = Array.from(seen).filter((f) => f.endsWith(".js"));
  assert.ok(modules.length >= 55, "the import graph was walked: " + modules.length + " modules");
  for (const must of ["pages/home/index.js", "pages/search/index.js", "pages/search/history.js", "pages/auth/login.js", "pages/auth/setup.js", "pages/dev/components.js", "lib/api.js", "components/charts/histogram.js"]) {
    assert.ok(seen.has(join(WEB, must)), must + " is reachable from app.js");
  }

  // What is not the app is not served.
  for (const path of ["/dev_server.py", "/mock/_me.json", "/mock_api.py", "/../README.md", "/%2e%2e/docs/PLAN.md", "/styles/"]) {
    assert.notEqual((await get(path)).status, 200, path);
  }
  const missing = await get("/v1/no-such-endpoint");
  assert.equal(missing.status, 404);
  assert.equal(JSON.parse(missing.body).error.code, "not_found");
  await server.close();
});

test("the pre-paint script applies a stored theme choice and survives blocked storage", () => {
  // A classic script, as index.html loads it: run its text against the globals.
  const source = readFileSync(join(WEB, "theme-init.js"), "utf8");
  assert.ok(!/\b(import|export)\b/.test(source.replace(/^\s*\/\/.*$/gm, "")), "theme-init.js must stay a classic script: it has to run before first paint");
  const run = (prepare) => {
    const dom = installDom();
    prepare(dom.window);
    runInThisContext(source, { filename: "theme-init.js" });
    return dom.document.documentElement.getAttribute("data-theme");
  };
  assert.equal(run((w) => w.localStorage.setItem("trailgrep.theme", "dark")), "dark");
  assert.equal(run((w) => w.localStorage.setItem("trailgrep.theme", "light")), "light");
  assert.equal(run(() => {}), null, "no choice: the system theme applies through CSS");
  assert.equal(run((w) => w.localStorage.setItem("trailgrep.theme", "<script>")), null, "only the two known values are used");
  assert.equal(run((w) => Object.defineProperty(w, "localStorage", { get() { throw new Error("blocked"); } })), null, "blocked storage is not an error");
});

test("Home examples are editable and only run on submit, and the rail keeps accessible names", async (t) => {
  const app = await boot(t);
  const { document } = app;
  await app.until(() => app.main() && app.main().querySelector(".home-composer input"), "Home search");
  const rail = document.querySelector(".rail-button");
  rail.click();
  assert.equal(rail.getAttribute("aria-expanded"), "false");
  assert.equal(globalThis.localStorage.getItem("trailgrep.rail"), "small");
  assert.deepEqual(app.nav(), NAV);
  rail.click();
  assert.equal(rail.getAttribute("aria-expanded"), "true");
  assert.equal(globalThis.localStorage.getItem("trailgrep.rail"), "wide");
  const entry = document.querySelector(".home-composer input");
  const submit = document.querySelector(".composer-go");
  submit.click();
  same(document.activeElement, entry);
  const queries = ["* | stats count() as events by _type", "error", "* | head 20"];
  const presets = document.querySelectorAll(".composer-example");
  assert.equal(presets.length, queries.length);
  for (const [i, preset] of presets.entries()) {
    preset.click();
    assert.equal(entry.value, queries[i]);
    same(document.activeElement, entry);
  }
  assert.equal(app.sent("POST", "/v1/query").length, 0);
  type(entry, "errorCode:* | stats count() by eventName");
  submit.click();
  await app.until(() => app.title() === "Search \u00b7 Trailgrep", "Search");
  const q = new URLSearchParams(app.hash().split("?")[1]);
  assert.equal(q.get("q"), "errorCode:* | stats count() by eventName");
  assert.equal(q.get("start"), "-24h");
  assert.equal(q.get("end"), "now");
  assert.equal(document.querySelector(".composer-go").hidden, true);
  app.go("#/");
  await app.until(() => app.main().querySelector(".home-composer input"), "Home again");
  same(document.querySelector(".home-composer input"), entry);
  assert.equal(entry.value, "");
  assert.deepEqual(a11yProblems(document), []);
});

// A server process that ends used to fail its test with "The server process ended." and
// nothing else; why it ended was somewhere above, among the output of other tests.
test("a server process that ends says why in the failure of the test that asked it", async (t) => {
  // The size of the demo load is not a number: the process starts and ends on that.
  const server = startServer({ firstRun: true, demoEvents: "many" });
  t.after(() => server.close());
  const failure = await server.fetch("/v1/auth/status").then(() => null, (err) => err);
  assert.ok(failure instanceof TypeError, "the request fails as a request to a server that is gone does");
  assert.match(failure.message, /^The server process ended\. It wrote: .*ValueError: invalid literal for int\(\) with base 10: 'many'$/);
  const again = await server.fetch("/v1/auth/status").then(() => null, (err) => err);
  assert.equal(again.message, failure.message, "and so does every request after it");
});
