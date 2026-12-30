// lib/api.js, lib/endpoints.js, lib/perms.js, lib/state.js: the API client, the
// permission helper and the shared store.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { WEB, fakeFetch, fixture } from "./helpers.mjs";

const { createApi, ApiError, readCookie, errorFromResponse, errorDetails } = await import(join(WEB, "lib", "api.js"));
const { ENDPOINTS, fillPath, pathParamCount, fixtureName } = await import(join(WEB, "lib", "endpoints.js"));
const { holds, makeCan, can, canAll, visibleNav, roleNames } = await import(join(WEB, "lib", "perms.js"));
const { createStore, store, applyTheme, storedTheme, nextTheme } = await import(join(WEB, "lib", "state.js"));

const ok = (body) => () => ({ status: 200, body });

test("every endpoint is a function and has a fixture named after it", () => {
  const api = createApi({ fetch: fakeFetch(ok({})) });
  const names = Object.keys(ENDPOINTS);
  assert.ok(names.length > 100, "the table lists the whole API the app uses");
  const seen = new Set();
  for (const name of names) {
    const [method, template] = ENDPOINTS[name];
    assert.equal(typeof api[name], "function", name);
    assert.match(method, /^(GET|POST|PUT|PATCH|DELETE)$/);
    assert.match(template, /^\/v1\/[a-z0-9/{}_-]+$/);
    assert.ok(!seen.has(method + " " + template), "listed once: " + method + " " + template);
    seen.add(method + " " + template);
    assert.ok(existsSync(join(WEB, "mock", fixtureName(method, template))), "fixture for " + name);
  }
  assert.equal(fixtureName("GET", "/v1/connections/{id}/health"), "GET_v1_connections_ID_health.json");
  assert.equal(fixtureName("DELETE", "/v1/rules/{id}/exceptions/{eid}"), "DELETE_v1_rules_ID_exceptions_EID.json");
});

test("path parameters are encoded and required", () => {
  assert.deepEqual(fillPath("/v1/alerts/{id}", ["a 1/2"]), { path: "/v1/alerts/a%201%2F2", used: 1 });
  assert.equal(fillPath("/v1/entities/{kind}/{value}", ["user", "dana@example.com"]).path, "/v1/entities/user/dana%40example.com");
  assert.equal(fillPath("/v1/entities/{kind}/{value}", ["ip", "../../admin"]).path, "/v1/entities/ip/..%2F..%2Fadmin", "a value cannot climb out of its segment");
  assert.throws(() => fillPath("/v1/alerts/{id}", []), /Missing path parameter 'id'/);
  assert.throws(() => fillPath("/v1/alerts/{id}", [""]), /Missing path parameter/);
  assert.equal(pathParamCount("/v1/rules/{id}/exceptions/{eid}"), 2);
  assert.equal(pathParamCount("/v1/home"), 0);
});

test("GET sends the payload as a query string; writes send JSON", async () => {
  const fetch = fakeFetch(ok({ items: [], total: 0 }));
  const api = createApi({ fetch });
  await api.listAlerts({ status: "open", severity: "high", q: "a b&c", empty: "" });
  assert.equal(fetch.requests[0].method, "GET");
  assert.equal(fetch.requests[0].url, "/v1/alerts?status=open&severity=high&q=a%20b%26c");
  assert.equal(fetch.requests[0].body, undefined);
  assert.equal(fetch.requests[0].headers.Accept, "application/json");

  await api.updateAlert("alr_1", { status: "acknowledged" });
  assert.equal(fetch.requests[1].method, "PATCH");
  assert.equal(fetch.requests[1].url, "/v1/alerts/alr_1");
  assert.equal(fetch.requests[1].body, '{"status":"acknowledged"}');
  assert.equal(fetch.requests[1].headers["Content-Type"], "application/json");

  await api.getEntity("user", "dana@example.com", { start: "-7d" });
  assert.equal(fetch.requests[2].url, "/v1/entities/user/dana%40example.com?start=-7d");

  await api.importSigma("title: x\n", { headers: { "Content-Type": "application/yaml" }, query: { dry_run: "true" } });
  assert.equal(fetch.requests[3].url, "/v1/rules/import-sigma?dry_run=true");
  assert.equal(fetch.requests[3].body, "title: x\n");
  assert.equal(fetch.requests[3].headers["Content-Type"], "application/yaml");

  const based = createApi({ fetch, baseUrl: "http://127.0.0.1:8280" });
  await based.getHome();
  assert.equal(fetch.requests[4].url, "http://127.0.0.1:8280/v1/home");
});

test("writes carry the CSRF header; reads do not", async () => {
  const fetch = fakeFetch(ok({}));
  const api = createApi({ fetch });
  api.setCsrfToken("tok-123");
  await api.getHome();
  await api.runQuery({ query: "*" });
  await api.updateRule("rul_1", {});
  await api.updateAlert("alr_1", {});
  await api.deleteRule("rul_1");
  const [get, post, put, patch, del] = fetch.requests;
  assert.equal(get.headers["X-CSRF-Token"], undefined);
  for (const request of [post, put, patch, del]) assert.equal(request.headers["X-CSRF-Token"], "tok-123", request.method);
  assert.equal(get.headers.Authorization, undefined, "a browser session uses the cookie, not a bearer");

  const fromCookie = createApi({ fetch, getCsrfToken: () => readCookie("theme=dark; trailgrep_csrf=c%2Fk; other=1", "trailgrep_csrf") });
  await fromCookie.logout();
  assert.equal(fetch.requests[5].headers["X-CSRF-Token"], "c/k");
  assert.equal(readCookie("a=1; b=2", "c"), null);
  assert.equal(readCookie("bad=%E0%A4%A", "bad"), "%E0%A4%A");
});

test("a bearer token is sent when one is set", async () => {
  const fetch = fakeFetch(ok({}));
  const api = createApi({ fetch });
  api.setBearer("pk_demo_0001");
  await api.getMe();
  assert.equal(fetch.requests[0].headers.Authorization, "Bearer pk_demo_0001");
  api.setBearer(null);
  await api.getMe();
  assert.equal(fetch.requests[1].headers.Authorization, undefined);
});

test("failures are ApiError objects with code, message and position", async () => {
  const replies = {
    "/v1/query": { status: 400, body: { error: { code: "invalid_query", message: "Expected a value after '='.", position: 10 } } },
    "/v1/alerts/alr_x": { status: 404, body: "<html>not found</html>", headers: { "content-type": "text/html" } },
    "/v1/rules": { status: 403, body: { error: { code: "forbidden", message: "Your role cannot write rules.", details: { missing: "rules:write" } } } },
    "/v1/usage": { status: 502, body: "bad gateway", headers: { "content-type": "text/plain" } },
    "/v1/status": { status: 400, body: "{ not json", headers: { "content-type": "application/json" } },
  };
  const api = createApi({ fetch: fakeFetch((request) => replies[request.url]) });

  const invalid = await api.runQuery({ query: "eventName=" }).catch((err) => err);
  assert.ok(invalid instanceof ApiError && invalid instanceof Error);
  assert.deepEqual([invalid.status, invalid.code, invalid.message, invalid.position, invalid.cancelled], [400, "invalid_query", "Expected a value after '='.", 10, false]);
  assert.deepEqual([invalid.method, invalid.path], ["POST", "/v1/query"]);

  const missing = await api.getAlert("alr_x").catch((err) => err);
  assert.deepEqual([missing.status, missing.code, missing.position], [404, "not_found", null]);
  assert.ok(!missing.message.includes("<html>"), "an HTML error page is never shown as the message");

  const forbidden = await api.createRule({}).catch((err) => err);
  assert.deepEqual([forbidden.code, forbidden.details.missing], ["forbidden", "rules:write"]);

  const gateway = await api.getUsage().catch((err) => err);
  assert.deepEqual([gateway.status, gateway.code], [502, "server_error"]);
  assert.match(gateway.message, /HTTP 502/);

  const garbled = await api.getStatus().catch((err) => err);
  assert.equal(garbled.code, "bad_request");

  assert.equal(errorFromResponse(429, null, "GET", "/v1/x").code, "rate_limited");
  assert.equal(errorFromResponse(400, { error: { code: "invalid_query", message: "m", position: 0 } }).position, 0, "position 0 is a position");
  assert.equal(errorFromResponse(400, { error: { code: "x", message: "m", position: "7" } }).position, null);
});

test("what the server says beside the code and message is read as details", async () => {
  // The server writes extra values flat: {"error": {"code", "message", "needs": [...]}}.
  const replies = {
    "/v1/rules": { status: 403, body: { error: { code: "forbidden", message: "this needs rules:write", needs: ["rules:write"] } } },
    "/v1/auth/login": { status: 429, body: { error: { code: "account_locked", message: "too many failed sign-ins", retry_after: 840 } } },
    "/v1/users": { status: 400, body: { error: { code: "invalid", message: "email is not an address", field: "email" } } },
    "/v1/query": { status: 400, body: { error: { code: "invalid_query", message: "Expected a value.", position: 4 } } },
    "/v1/sinks": { status: 400, body: { error: { code: "invalid", message: "m", field: "url", details: { field: "config.url", fix: "Use https." } } } },
  };
  const api = createApi({ fetch: fakeFetch((request) => replies[request.url]) });

  const forbidden = await api.createRule({}).catch((err) => err);
  assert.deepEqual([forbidden.status, forbidden.code, forbidden.details], [403, "forbidden", { needs: ["rules:write"] }]);
  const locked = await api.login({ username: "dana@example.com", password: "x" }).catch((err) => err);
  assert.deepEqual([locked.code, locked.details.retry_after], ["account_locked", 840]);
  const invalid = await api.createUser({}).catch((err) => err);
  assert.equal(invalid.details.field, "email");
  const plain = await api.runQuery({ query: "a=" }).catch((err) => err);
  assert.deepEqual([plain.position, plain.details], [4, null], "code, message and position are not details");
  const nested = await api.createSink({}).catch((err) => err);
  assert.deepEqual(nested.details, { field: "config.url", fix: "Use https." }, "a nested details object still works and wins");

  assert.equal(errorDetails(null), null);
  assert.equal(errorDetails({ code: "x", message: "m", details: null, field: null }), null);
  assert.deepEqual(errorDetails({ code: "x", index: "main", details: ["not", "an", "object"] }), { index: "main" });
});

test("a network failure is reported in words", async () => {
  const api = createApi({ fetch: () => Promise.reject(new TypeError("Failed to fetch")) });
  const err = await api.getHome().catch((e) => e);
  assert.deepEqual([err.code, err.status, err.cancelled], ["network", 0, false]);
  assert.match(err.message, /Could not reach the server/);
});

test("401 calls onUnauthenticated unless the caller asked for quiet", async () => {
  const seen = [];
  const api = createApi({ fetch: fakeFetch(() => ({ status: 401, body: { error: { code: "unauthenticated", message: "Sign in." } } })), onUnauthenticated: (err) => seen.push(err.code) });
  await api.getHome().catch(() => {});
  assert.deepEqual(seen, ["unauthenticated"]);
  const quiet = await api.getMe({}, { quiet401: true }).catch((err) => err);
  assert.equal(quiet.status, 401);
  assert.equal(seen.length, 1);
});

test("a newer request with the same cancelKey supersedes the older one", async () => {
  let n = 0;
  const fetch = fakeFetch(() => {
    n += 1;
    return n === 1 ? undefined : { status: 200, body: { n } };
  });
  const api = createApi({ fetch });
  const first = api.runQuery({ query: "a" }, { cancelKey: "search" }).catch((err) => err);
  const second = api.runQuery({ query: "ab" }, { cancelKey: "search" });
  const other = api.queryHistogram({ query: "ab" }, { cancelKey: "histogram" });
  const firstResult = await first;
  assert.ok(firstResult instanceof ApiError);
  assert.equal(firstResult.cancelled, true);
  assert.equal(firstResult.code, "cancelled");
  assert.deepEqual(await second, { n: 2 });
  assert.deepEqual(await other, { n: 3 }, "a different key is not affected");
  assert.equal(fetch.requests[0].signal.aborted, true);
  assert.equal(fetch.requests[1].signal.aborted, false);
});

test("a request is still superseded while its body is arriving", async () => {
  let release;
  const slowBody = new Promise((resolve) => {
    release = resolve;
  });
  let n = 0;
  const fetch = (url, init) => {
    n += 1;
    const mine = n;
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: () => "application/json" },
      text: () => (mine === 1 ? slowBody.then(() => (init.signal.aborted ? Promise.reject(new Error("aborted")) : '{"n":1}')) : Promise.resolve('{"n":2}')),
    });
  };
  const api = createApi({ fetch });
  const first = api.runQuery({ query: "a" }, { cancelKey: "search" }).catch((err) => err);
  await new Promise((resolve) => setImmediate(resolve));
  const second = await api.runQuery({ query: "ab" }, { cancelKey: "search" });
  release();
  assert.deepEqual(second, { n: 2 });
  assert.equal((await first).cancelled, true, "the stale result never reaches the page");
});

test("cancel(key) and the caller's own signal both cancel", async () => {
  const fetch = fakeFetch(() => undefined);
  const api = createApi({ fetch });
  const pending = api.getHome({}, { cancelKey: "home" }).catch((err) => err);
  api.cancel("home");
  assert.equal((await pending).cancelled, true);
  api.cancel("nothing-in-flight");

  const controller = new AbortController();
  const mine = api.getHome({}, { signal: controller.signal }).catch((err) => err);
  controller.abort();
  assert.equal((await mine).cancelled, true);

  const already = new AbortController();
  already.abort();
  assert.equal((await api.getHome({}, { signal: already.signal }).catch((err) => err)).cancelled, true);
});

test("raw gives text, 204 gives null", async () => {
  const api = createApi({
    fetch: fakeFetch((request) => (request.url === "/v1/query/export" ? { status: 200, body: "a,b\n1,2\n", headers: { "content-type": "text/csv" } } : { status: 204, body: "" })),
  });
  assert.equal(await api.exportQuery({ query: "*", format: "csv" }, { raw: true }), "a,b\n1,2\n");
  assert.equal(await api.logout(), null);
});

test("raw \"response\" gives the text with what the answer's headers say", async () => {
  const api = createApi({
    fetch: fakeFetch(() => ({ status: 200, body: "a,b\n1,2\n", headers: { "content-type": "text/csv", "x-trailgrep-more": "true", "x-trailgrep-note": "Only the first row is in the file." } })),
  });
  const found = await api.exportQuery({ query: "*", format: "csv" }, { raw: "response" });
  assert.equal(found.text, "a,b\n1,2\n");
  assert.equal(found.header("X-Trailgrep-More"), "true");
  assert.equal(found.header("X-Trailgrep-Note"), "Only the first row is in the file.");
  assert.equal(found.header("X-Trailgrep-Row-Cap"), null);
});

test("a body that breaks off is not a server that cannot be reached, and none of it is handed on", async () => {
  // The server ends a download it cannot finish without finishing it: the answer has
  // begun (status and headers arrived) and reading its body fails.
  const reads = [];
  const cut = () => Promise.resolve({ ok: true, status: 200, headers: { get: () => "text/csv" }, text: () => { reads.push(1); return Promise.reject(new TypeError("network error")); } });
  const api = createApi({ fetch: cut });
  for (const raw of [true, "response", undefined]) {
    const err = await api.exportQuery({ query: "*", format: "csv" }, { raw }).catch((e) => e);
    assert.deepEqual([err.name, err.code, err.status, err.cancelled], ["ApiError", "incomplete_response", 200, false]);
    assert.match(err.message, /ended before it was whole, so none of it is kept/);
    assert.doesNotMatch(err.message, /Could not reach the server/);
  }
  assert.equal(reads.length, 3);
});

test("permissions: exact, wildcard and any-of", () => {
  assert.equal(holds(["query:run"], "query:run"), true);
  assert.equal(holds(["query:run"], "rules:write"), false);
  assert.equal(holds(["rules:*"], "rules:write"), true);
  assert.equal(holds(["rules:*"], "rulesets:write"), false, "a resource wildcard does not match by prefix");
  assert.equal(holds(["*"], "anything:at-all"), true);
  assert.equal(holds([], "query:run"), false);
  assert.equal(holds(null, "query:run"), false);
  assert.equal(holds(["*"], ""), false);
  assert.equal(holds(["*"], undefined), false);
  const check = makeCan(["query:run", "alerts:read"]);
  assert.equal(check("alerts:read"), true);
  assert.equal(check("alerts:write"), false);
  assert.equal(check(["rules:write", "alerts:read"]), true, "an array means any of them");
  assert.equal(check(["rules:write", "rules:promote"]), false);
  assert.equal(check([]), false);
});

test("can() follows the signed-in user and is false when signed out", () => {
  store.set("me", null);
  assert.equal(can("query:run"), false);
  store.set("me", { permissions: ["query:run", "rules:*"] });
  assert.equal(can("query:run"), true);
  assert.equal(can("rules:write"), true);
  assert.equal(can("users:write"), false);
  assert.equal(canAll(["query:run", "rules:promote"]), true);
  assert.equal(canAll(["query:run", "users:write"]), false);
  store.set("me", null);
  assert.equal(can("query:run"), false);
});

test("each fixture role sees the navigation its permissions allow", async () => {
  const { NAV } = await import(join(WEB, "routes.js"));
  const roles = fixture("_me.json");
  const labels = (role) => visibleNav(NAV, roles[role].permissions).map((item) => item.label);
  assert.deepEqual(labels("admin"), ["Home", "Search", "Alerts", "Detections", "Connections", "Entities", "Dashboards", "Library", "Settings"]);
  assert.ok(!labels("reader").includes("Connections") || roles.reader.permissions.some((p) => p.startsWith("connections:")));
  const ingest = labels("ingest");
  assert.ok(ingest.includes("Home"));
  assert.ok(!ingest.includes("Search"), "an ingest-only key cannot search");
  assert.ok(!ingest.includes("Alerts"));
  assert.deepEqual(visibleNav(NAV, []).map((item) => item.label), NAV.filter((item) => !item.permissions || item.permissions.length === 0).map((item) => item.label));
});

test("role ids are shown as words", () => {
  assert.equal(roleNames({ roles: ["admin"] }), "Admin");
  assert.equal(roleNames({ roles: [{ id: "rol_de", name: "detection_engineer" }, "analyst"] }), "Detection engineer, Analyst");
  assert.equal(roleNames({ roles: [{ id: "rol_x" }, null, ""] }), "Rol x");
  assert.equal(roleNames({ roles: [] }), "none");
  assert.equal(roleNames({}), "none");
  assert.equal(roleNames(null), "none");
  for (const role of Object.keys(fixture("_me.json"))) assert.notEqual(roleNames(fixture("_me.json")[role]), "none", role);
});

test("the store notifies on change only, with the previous value", () => {
  const s = createStore({ timeRange: { start: "-24h", end: "now" }, n: 1 });
  const seen = [];
  const off = s.subscribe("timeRange", (value, previous) => seen.push([value.start, previous.start]));
  assert.equal(s.set("timeRange", { start: "-24h", end: "now" }), false, "an equal range is not a change");
  assert.equal(s.set("timeRange", { start: "-7d", end: "now" }), true);
  assert.deepEqual(seen, [["-7d", "-24h"]]);
  s.set("n", 2);
  assert.equal(seen.length, 1, "other keys do not notify");
  off();
  s.set("timeRange", { start: "-1h", end: "now" });
  assert.equal(seen.length, 1);
  assert.deepEqual(s.get("timeRange"), { start: "-1h", end: "now" });
});

test("theme choice is applied as an attribute and remembered", () => {
  const attrs = {};
  const root = { setAttribute: (k, v) => (attrs[k] = v), removeAttribute: (k) => delete attrs[k] };
  const kept = {};
  const storage = { setItem: (k, v) => (kept[k] = v), removeItem: (k) => delete kept[k], getItem: (k) => (k in kept ? kept[k] : null) };
  applyTheme("dark", root, storage);
  assert.equal(attrs["data-theme"], "dark");
  assert.equal(storedTheme(storage), "dark");
  applyTheme("system", root, storage);
  assert.equal("data-theme" in attrs, false, "system removes the attribute so CSS follows the OS");
  assert.equal(storedTheme(storage), "system");
  kept["trailgrep.theme"] = "<script>";
  assert.equal(storedTheme(storage), "system", "an unknown stored value is ignored");
  assert.equal(storedTheme({ getItem() { throw new Error("blocked"); } }), "system");
  assert.deepEqual(["system", "light", "dark"].map(nextTheme), ["light", "dark", "system"]);
});
