// The application for other callers: an analyst, an ingest-only role, a signed-out
// visitor, a session that expires, a first run, and a server that cannot be reached.
// Booted from web/app.js against the dev server with the real API server in process
// (appkit.mjs): the users, their roles, sign-in and every refusal are the server's own.
// Only the role switch of the fixture mock runs against the mock.


import test from "node:test";
import assert from "node:assert/strict";
import { textOf, tick, fire, key, type, findByText } from "./fakedom.mjs";
import { a11yProblems } from "./helpers.mjs";
import { boot, store, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

const PASSWORD = "walnut-tram-Signal-88"; // web/mockgen/realapp.py PASSWORD
const panels = (app) => app.document.querySelectorAll("section[data-panel]").map((s) => s.dataset.panel);

test("an analyst sees alerts before ingest, no cost panel, and no rule writing", async (t) => {
  const app = await boot(t, { role: "analyst" });
  await app.until(() => panels(app).length > 0, "the analyst's Home");
  // The server orders the panels for the role; the page draws them in that order.
  const order = JSON.parse(app.sent("GET", "/v1/home")[0].reply).panels;
  assert.deepEqual(panels(app), order);
  assert.deepEqual(order.slice(0, 2), ["needs_attention", "alerts"], "a triage role gets alerts first");
  assert.ok(!order.includes("month") && !order.includes("getting_started") && !order.includes("recent_activity"), "no cost, setup or audit panel for this role");
  assert.deepEqual(app.nav(), ["Home", "Search", "Alerts", "Detections", "Connections", "Entities", "Dashboards", "Library", "Settings"]);
  assert.deepEqual(store.get("me").roles.map((role) => role.name), ["analyst"]);
  assert.equal(textOf(app.document.querySelector(".user-name")), "Demo analyst");

  app.go("#/search");
  await app.until(() => app.document.querySelectorAll("tr[data-index]").length > 0, "the analyst's search");
  findByText(app.main(), "Actions", "button").click();
  const items = app.document.getElementById("overlays").querySelectorAll('[role="menuitem"]').map((el) => textOf(el));
  assert.ok(items.includes("Save query") && items.includes("Add to dashboard"));
  assert.ok(!items.includes("Create rule from this query"), "rules:write is not in this role");
  fire(app.document.body, "pointerdown");
  assert.deepEqual(a11yProblems(app.document), []);
  assert.deepEqual(app.errors, []);
});

test("an ingest-only role sees connection health and nothing it cannot open", async (t) => {
  const app = await boot(t, { role: "ingest" });
  const { document } = app;
  await app.until(() => panels(app).length > 0, "the ingest role's Home");
  assert.deepEqual(panels(app), ["connections"]);
  assert.deepEqual(store.get("me").permissions.slice().sort(), ["health:read", "ingest:write"]);
  assert.deepEqual(app.nav(), ["Home", "Settings"], "items the role cannot open are hidden");
  // Connection health is shown, without links to pages this role cannot open.
  assert.match(app.text(), /Connection health/);
  assert.equal(app.main().querySelector('a[href^="#/connections"]'), null);

  // The global search offers page jumps only: this role cannot run queries.
  const box = document.querySelector('.topbar input[type="search"]');
  assert.equal(box.getAttribute("aria-label"), "Jump to a page");
  key(document.body, "/");
  type(box, "198.51.100.14");
  assert.deepEqual(document.querySelectorAll('.topbar [role="option"]').map((li) => textOf(li)), []);
  type(box, "conn");
  assert.deepEqual(document.querySelectorAll('.topbar [role="option"]').map((li) => textOf(li)), []);
  type(box, "sett");
  assert.deepEqual(document.querySelectorAll('.topbar [role="option"]').map((li) => textOf(li)), ["Go to Settings"]);
  key(box, "Escape");

  // A typed or shared address the role cannot open: said plainly, and nothing is requested.
  app.go("#/search?q=eventName%3DGetObject");
  await app.until(() => /Your role cannot open Search/.test(app.text()), "the no-access page");
  assert.match(app.text(), /This page needs one of: query:run\. Your roles \(Ingest\) include none of them\./);
  assert.match(app.text(), /Ask an administrator to add a role with that permission/);
  assert.equal(findByText(app.main(), "Go to Home", "a").getAttribute("href"), "#/");
  assert.equal(app.title(), "Search \u00b7 Trailgrep");
  await tick(30);
  assert.equal(app.sent("POST", "/v1/query").length, 0, "the page was not loaded and sent nothing");
  for (const hash of ["#/alerts", "#/detections/rul_001", "#/connections", "#/entities/ip/198.51.100.14", "#/dashboards", "#/library"]) {
    app.go(hash);
    await app.until(() => /^Your role cannot open /.test(textOf(app.main().querySelector(".error-panel strong") || app.main())) && app.hash() === hash, "no access to " + hash);
  }
  assert.deepEqual(a11yProblems(document), []);
  assert.deepEqual(app.errors, []);
  assert.deepEqual(app.server.requests.map((r) => r.target), ["/v1/me", "/v1/health", "/v1/home"], "a page the role cannot open asks the server for nothing");

  // The account menu names the user and the role; the real server offers no role switch.
  document.querySelector(".user-button").click();
  const menu = document.getElementById("overlays");
  assert.match(textOf(menu), /demo-ingest-operator@example\.com/);
  assert.match(textOf(menu), /Roles: Ingest/);
  assert.equal(menu.querySelector('[role="menuitemradio"]'), null);
});

test("the role switch of the fixture mock sets the mock role cookie and reloads", async (t) => {
  const app = await boot(t, { mock: true });
  await app.until(() => panels(app).length > 0, "Home");
  app.document.querySelector(".user-button").click();
  const menu = () => app.document.getElementById("overlays");
  assert.match(textOf(menu()), /admin@example\.com/);
  assert.match(textOf(menu()), /Roles: AdminAccountAPI keys/, "the role is shown as a word");
  const roles = menu().querySelectorAll('[role="menuitemradio"]');
  assert.deepEqual(roles.map((el) => [textOf(el), el.getAttribute("aria-checked")]), [["admin", "true"], ["analyst", "false"], ["detection_engineer", "false"], ["ingest", "false"], ["reader", "false"]]);
  roles[3].click();
  assert.equal(app.document.cookie, "trailgrep_mock_role=ingest; path=/; SameSite=Lax");
  assert.equal(app.window.location.reloads, 1);
});

test("signed out: the sign-in page, then the page the link pointed at; sign out returns there", async (t) => {
  const app = await boot(t, { signedOut: true, hash: "#/search?q=eventName%3DAssumeRole" });
  const { document } = app;
  await app.until(() => document.querySelector(".auth-card form"), "the sign-in page");
  assert.equal(app.hash(), "#/login?next=%23%2Fsearch%3Fq%3DeventName%253DAssumeRole");
  assert.equal(app.title(), "Sign in \u00b7 Trailgrep");
  assert.equal(document.querySelector(".shell"), null, "no navigation or top bar when signed out");
  assert.equal(document.querySelector("nav"), null);
  assert.equal(app.server.requests[0].status, 401);
  assert.equal(app.sent("GET", "/v1/home").length, 0, "nothing is requested for a page that was not shown");
  // What the page offers is what GET /v1/auth/status says: a password, and no single
  // sign-on on this server.
  const status = JSON.parse(app.sent("GET", "/v1/auth/status")[0].reply);
  assert.equal(status.password, true);
  assert.equal(status.sso.enabled, false);
  await app.until(() => /Workspace: Example Corp\./.test(textOf(document.body)), "the workspace's name");
  assert.equal(findByText(document.body, "Sign in with SSO", "a"), null);
  assert.deepEqual(a11yProblems(document), []);

  // A wrong password stays on the page and does not loop through "you are signed out".
  type(document.querySelector('input[name="email"]'), "admin@example.com");
  type(document.querySelector('input[name="password"]'), "wrong");
  fire(document.querySelector("form"), "submit");
  await app.until(() => /The email or password is wrong\. Check both and try again\./.test(textOf(document.body)), "the wrong-password message");
  const refused = app.sent("POST", "/v1/auth/login")[0];
  assert.equal(refused.status, 401);
  assert.equal(JSON.parse(refused.reply).error.code, "unauthenticated", "the server's code for a failed sign-in");
  assert.deepEqual(JSON.parse(refused.body), { username: "admin@example.com", password: "wrong" });
  assert.match(app.hash(), /^#\/login\?next=/);

  type(document.querySelector('input[name="password"]'), PASSWORD);
  fire(document.querySelector("form"), "submit");
  await app.until(() => document.querySelectorAll("tr[data-index]").length > 0, "the search the link pointed at");
  assert.equal(app.hash().split("&")[0], "#/search?q=eventName%3DAssumeRole");
  assert.equal(document.querySelector(".search textarea").value, "eventName=AssumeRole");
  assert.equal(textOf(document.querySelector(".user-name")), "Dana Admin");
  assert.deepEqual(app.currentNav(), ["Search"]);
  const token = JSON.parse(app.sent("POST", "/v1/auth/login")[1].reply).csrf_token;
  assert.match(token, /^[0-9a-f]{32,}$/);
  assert.equal(app.sent("POST", "/v1/query")[0].headers["X-CSRF-Token"], token, "the token of the new session is used");
  assert.equal(app.sent("POST", "/v1/query")[0].status, 200);

  // A signed-in user has no use for the sign-in page.
  app.go("#/login");
  await app.until(() => panels(app).length > 0, "Home instead of the sign-in page");
  assert.equal(app.hash(), "#/");

  // Sign out from the account menu: the session ends on the server too.
  const session = app.server.cookies.get("trailgrep_session");
  await app.account("Sign out");
  await app.until(() => document.querySelector(".auth-card form"), "the sign-in page after signing out");
  assert.equal(app.sent("POST", "/v1/auth/logout")[0].status, 200);
  assert.equal(app.hash(), "#/login");
  assert.equal(store.get("me"), null);
  assert.equal(document.querySelector(".shell"), null);
  assert.equal(app.server.cookies.has("trailgrep_session"), false, "the server cleared the session cookie");
  const stale = await app.server.fetch("/v1/me", { headers: { Cookie: "trailgrep_session=" + session } });
  assert.equal(stale.status, 401);
  assert.deepEqual(app.errors, []);
});

test("a session that ends mid-use goes to sign-in and comes back to the same page", async (t) => {
  const app = await boot(t, { hash: "#/search?q=eventName%3DAssumeRole" });
  const { document } = app;
  await app.until(() => document.querySelectorAll("tr[data-index]").length > 0, "a search");
  app.server.cookies.delete("trailgrep_session"); // the session is gone: expired, or ended elsewhere
  const area = document.querySelector(".search textarea");
  fire(area, "keydown", { key: "Enter", ctrlKey: true, metaKey: true });
  await app.until(() => document.querySelector(".auth-card form"), "the sign-in page after a 401");
  // The search and its histogram go out together; whichever is refused first sends the
  // app to sign-in, and the other may be dropped before it is answered.
  const refused = app.sent("POST", "/v1/query").concat(app.sent("POST", "/v1/query/histogram")).filter((r) => r.status === 401);
  assert.ok(refused.length >= 1, "the server answered 401");
  assert.match(app.hash(), /^#\/login\?next=%23%2Fsearch%3F/);
  assert.match(decodeURIComponent(decodeURIComponent(app.hash())), /q=eventName=AssumeRole/);
  assert.equal(store.get("me"), null);
  type(document.querySelector('input[name="email"]'), "admin@example.com");
  type(document.querySelector('input[name="password"]'), PASSWORD);
  fire(document.querySelector("form"), "submit");
  await app.until(() => document.querySelectorAll("tr[data-index]").length > 0, "the same search after signing in again");
  assert.equal(document.querySelector(".search textarea").value, "eventName=AssumeRole");
  assert.equal(app.sent("POST", "/v1/query").slice(-1)[0].status, 200);
  assert.deepEqual(app.errors, []);
});

test("first run: Load demo data loads the server's demo and the app opens on it", async (t) => {
  // The server's default demo (200,000 events) takes a minute or two; the bridge asks
  // for 2,000 instead. Everything else is the server's: 202, progress, then the summary.
  const app = await boot(t, { firstRun: true, demoEvents: 2000 });
  const { document } = app;
  await app.until(() => document.querySelector('input[name="name"]'), "the first-run setup");
  for (const [name, value] of [["name", "Dana Admin"], ["email", "dana@example.com"], ["password", "correct horse battery"], ["confirm", "correct horse battery"], ["workspace_name", "Example Corp"]]) type(document.querySelector('input[name="' + name + '"]'), value);
  fire(document.querySelector("form"), "submit");
  (await app.until(() => findByText(document.body, "Load demo data", "button"), "the demo data step")).click();

  await app.until(() => /Loading the demo data/.test(textOf(document.body)), "the loading view");
  const started = app.sent("POST", "/v1/demo/seed");
  assert.deepEqual(started.map((r) => [r.status, r.body]), [[202, "{}"]], "the page names no size");
  assert.equal(JSON.parse(started[0].reply).state, "seeding");
  assert.equal(document.querySelector(".auth-demo-progress").getAttribute("role"), "status");
  assert.deepEqual(a11yProblems(document), []);

  await app.until(() => /The workspace is ready/.test(textOf(document.body)), "the done step", SERVER_WORK_WAIT_MS);
  const looks = app.sent("GET", "/v1/demo").map((r) => JSON.parse(r.reply));
  assert.ok(looks.length >= 2, "the page asked how far the load was");
  assert.ok(looks.slice(1, -1).every((view) => view.state === "seeding" && typeof view.progress.stage === "string"));
  const ready = looks[looks.length - 1];
  assert.deepEqual([ready.present, ready.state, ready.error], [true, "ready", null]);
  assert.equal(app.sent("POST", "/v1/demo/seed").length, 1, "one load, however many looks");
  const said = textOf(document.body);
  assert.ok(said.includes(ready.summary.events.toLocaleString("en-US") + " demo events from " + Object.keys(ready.summary.sources).length + " sources are searchable"), said);
  assert.ok(said.includes(ready.summary.rules + " rules are watching them"), said);
  assert.ok(said.includes(ready.summary.alerts.total + " alerts are waiting in the queue"), said);
  assert.ok(ready.summary.events >= 2000 && ready.summary.alerts.total > 0 && ready.summary.cases.length > 0);

  // The app opens on the demo: Home has alerts to show, not the empty-workspace list.
  findByText(document.body, "Open Trailgrep", "button").click();
  await app.until(() => panels(app).length > 0, "Home after the demo load");
  assert.equal(app.hash(), "#/");
  assert.ok(panels(app).includes("needs_attention") && panels(app).includes("alerts"), panels(app).join(", "));
  assert.ok(!panels(app).includes("getting_started"));
  assert.equal(app.sent("GET", "/v1/home").slice(-1)[0].status, 200);
  assert.deepEqual(app.errors, []);
});

test("first run: setup creates the administrator, offers demo data and opens the app", async (t) => {
  const app = await boot(t, { firstRun: true });
  const { document } = app;
  await app.until(() => document.querySelector('input[name="name"]'), "the first-run setup");
  assert.equal(app.hash(), "#/setup");
  assert.equal(app.title(), "Set up Trailgrep \u00b7 Trailgrep");
  assert.deepEqual(app.server.requests.slice(0, 2).map((r) => [r.target, r.status]), [["/v1/me", 401], ["/v1/auth/status", 200]]);
  const status = JSON.parse(app.sent("GET", "/v1/auth/status")[0].reply);
  assert.equal(status.setup_required, true);
  // This server has no admin API key and the browser is on its machine: the form is
  // shown, and it does not ask for a key.
  assert.deepEqual(status.setup, { required: true, needs_bootstrap_key: false, local_only: true, allowed_from_this_address: true });
  assert.equal(document.querySelector('input[name="bootstrap_key"]'), null);

  // The sign-in page has nothing to offer yet.
  app.go("#/login");
  await app.until(() => app.hash() === "#/setup" && document.querySelector('input[name="name"]'), "setup again instead of sign-in");

  for (const [name, value] of [["name", "Dana Admin"], ["email", "dana@example.com"], ["password", "short"], ["confirm", "short"], ["workspace_name", "Example Corp"]]) type(document.querySelector('input[name="' + name + '"]'), value);
  fire(document.querySelector("form"), "submit");
  await tick(10);
  assert.match(textOf(document.body), /Use at least 12 characters/);
  assert.equal(app.sent("POST", "/v1/auth/setup").length, 0);
  type(document.querySelector('input[name="password"]'), "correct horse battery");
  type(document.querySelector('input[name="confirm"]'), "correct horse battery");
  fire(document.querySelector("form"), "submit");

  // The administrator exists and is signed in. This server can load demo data (it
  // answers GET /v1/demo), so the page offers it; the workspace starts empty here.
  await app.until(() => findByText(document.body, "Load demo data", "button"), "the demo data step");
  const sent = app.sent("POST", "/v1/auth/setup");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].status, 201);
  assert.deepEqual(JSON.parse(sent[0].body), { username: "dana@example.com", email: "dana@example.com", name: "Dana Admin", password: "correct horse battery", workspace: "Example Corp" });
  assert.deepEqual(JSON.parse(sent[0].reply).demo_data, { loaded: false, available: true, reason: "Setup does not load demo data. Load it from the app or with POST /v1/demo/seed." });
  assert.deepEqual(JSON.parse(app.sent("GET", "/v1/demo")[0].reply), { present: false, state: "absent", summary: null, progress: null, error: null });
  assert.match(textOf(document.querySelector(".auth-steps")), /Administrator \(done\).*Demo data \(current step\).*Done \(not started\)/);
  assert.deepEqual(a11yProblems(document), []);
  // Starting empty goes straight into the app: the session began with the setup.
  findByText(document.body, "Start empty", "button").click();
  await app.until(() => panels(app).length > 0, "Home after setup");
  assert.equal(app.sent("POST", "/v1/demo/seed").length, 0);
  assert.equal(app.sent("POST", "/v1/auth/login").length, 0, "nobody is asked to sign in after setup");
  assert.equal(app.hash(), "#/");
  assert.deepEqual(app.currentNav(), ["Home"]);
  assert.equal(app.sent("GET", "/v1/me").slice(-1)[0].status, 200);
  assert.equal(textOf(document.querySelector(".topbar-workspace")), "Example Corp");
  assert.ok(panels(app).includes("getting_started"), "an empty workspace starts with the setup list");
  assert.match(app.text(), /0 of 6 done/);

  // Setup is over: the address now leads into the app.
  app.go("#/setup");
  await app.until(() => app.hash() === "#/" && panels(app).length > 0, "Home instead of setup");
  assert.deepEqual(app.errors, []);
});

test("a server that cannot be reached is reported with a way to retry", async (t) => {
  const app = await boot(t, { fetch: () => Promise.reject(new TypeError("fetch failed")) });
  await app.until(() => app.document.querySelector(".error-panel"), "the start-up error");
  const panel = app.document.querySelector(".error-panel");
  assert.match(textOf(panel), /Could not start Trailgrep/);
  assert.match(textOf(panel), /Could not reach the server\. Check that it is running and that you are online\./);
  assert.match(textOf(panel), /Check that the Trailgrep server is running and reachable, then retry\./);
  findByText(panel, "Retry", "button").click();
  assert.equal(app.window.location.reloads, 1);
  assert.equal(app.document.getElementById("app").hasAttribute("aria-busy"), false);
});

test("a narrow laptop gets the same shell and pages", async (t) => {
  const app = await boot(t, { width: 1024, hash: "#/search?q=_type%3Daws%3Acloudtrail" });
  await app.until(() => app.document.querySelectorAll("tr[data-index]").length > 0, "search at 1024 pixels");
  assert.equal(app.nav().length, 9);
  assert.ok(app.document.querySelector(".nav-item .nav-label"), "labels stay in the tree when the rail collapses to icons, so links keep their names");
  assert.deepEqual(a11yProblems(app.document), []);
});
