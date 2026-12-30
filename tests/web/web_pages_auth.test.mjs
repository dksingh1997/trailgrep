// pages/auth: sign-in (password and single sign-on) and the first-run setup. The
// fixtures are what the real server answered (web/mock/README.md); what the demo
// server does not have (single sign-on, a running demo load) is written here in the
// shapes of src/trailgrep/api/routes/auth.py and demo.py.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire, type, findByText, same } from "./fakedom.mjs";
import { WEB, fixture, makeCtx, a11yProblems } from "./helpers.mjs";

const { document } = installDom();
const login = await import(join(WEB, "pages", "auth", "login.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));
const setup = await import(join(WEB, "pages", "auth", "setup.js"));
const STATUS = fixture("GET_v1_auth_status.json");
// The same server with one single sign-on connection.
const WITH_SSO = Object.assign({}, STATUS, { sso: { enabled: true, provider: "Okta", start_path: "/v1/auth/oidc/start", connections: [{ id: "sso_okta", name: "Okta" }] } });
const DEMO = fixture("GET_v1_demo.json");
// A server with no administrator yet, in its three states, as the real server answers
// them (web/mock/_first_run.json, written by web/mockgen/capture.py first_run()).
const FIRST = fixture("_first_run.json");
// A first run that shows the form: no admin API key, asked from the server's machine.
const FRESH = FIRST.local.status;
const refusal = (state, code) => errorFromResponse(FIRST[state].refused[code].status, FIRST[state].refused[code].body, "POST", "/v1/auth/setup");
const ABSENT = { present: false, state: "absent", summary: null, progress: null, error: null };
const fail = (message, fields) => Object.assign(new Error(message), fields);

const pages = [];

async function open(page, api, query) {
  while (pages.length) pages.pop().destroy(); // as the router does when a page is left
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
  const ctx = await makeCtx({ api, me: null, path: page === login ? "/login" : "/setup", query: query || {} });
  ctx.store.set("me", null);
  const signedIn = [];
  ctx.session.signedIn = async (next) => { signedIn.push(next); };
  const out = page.render(ctx);
  const el = out.el || out;
  if (out.destroy) pages.push(out);
  document.getElementById("app").appendChild(el);
  const field = (name) => el.querySelector('[name="' + name + '"]');
  const errorOf = (name) => { const p = document.getElementById(field(name).id + "-error"); return p.hidden ? "" : textOf(p); };
  const submit = async () => { fire(el.querySelector("form"), "submit"); await tick(10); };
  return { ctx, el, field, errorOf, submit, signedIn, callsTo: (name) => ctx.calls.filter((c) => c.name === name), replaced: () => ctx.navigations.filter((n) => n.kind === "replace").map((n) => n.path) };
}

test("only a route inside the app may follow sign-in", () => {
  assert.equal(login.safeNext("#/search?q=a%3Db"), "#/search?q=a%3Db");
  assert.equal(login.safeNext("#/"), "#/");
  for (const bad of [undefined, null, "", 7, "#/login", "#/login?next=%23%2F", "#/setup", "/search", "https://example.com/", "//example.com", "javascript:alert(1)", "#javascript:alert(1)", "# /x"]) {
    assert.equal(login.safeNext(bad), "", String(bad));
  }
});

test("the sign-in page offers a password form and the server's single sign-on", async () => {
  const s = await open(login, { getAuthStatus: async () => WITH_SSO, login: async () => fixture("POST_v1_auth_login.json") }, { next: "#/search?q=eventName%3DGetObject" });
  await tick(10);
  assert.equal(textOf(s.el.querySelector("h1")), "Sign in");
  same(document.activeElement, s.field("email"), "the name field has focus");
  assert.equal(s.field("email").getAttribute("autocomplete"), "username");
  assert.equal(textOf(s.el.querySelector('label[for="' + s.field("email").id + '"]')).replace(/\s*\*$/, ""), "Email or user name");
  assert.equal(s.field("password").getAttribute("type"), "password");
  assert.equal(s.field("password").getAttribute("autocomplete"), "current-password");
  assert.deepEqual(s.callsTo("getAuthStatus")[0].args, [undefined, { quiet401: true }]);

  const sso = findByText(s.el, "Sign in with SSO", "a");
  assert.equal(sso.getAttribute("href"), "/v1/auth/oidc/start?connection=sso_okta");
  assert.match(textOf(s.el), /Your organisation signs in with Okta\./);
  assert.match(textOf(s.el), /Workspace: Example Corp\./);
  assert.deepEqual(a11yProblems(document), []);

  // Validation happens before any request.
  await s.submit();
  assert.equal(s.callsTo("login").length, 0);
  assert.equal(s.errorOf("email"), "Enter the email address or user name you were invited with.");
  assert.equal(s.errorOf("password"), "This is required.");
  same(document.activeElement, s.field("email"));

  // The server signs in by `username`; an email address is one.
  type(s.field("email"), "  admin@example.com ");
  type(s.field("password"), "correct horse battery");
  await s.submit();
  assert.deepEqual(s.callsTo("login")[0].args, [{ username: "admin@example.com", password: "correct horse battery" }, { quiet401: true }], "the password is sent as typed; a wrong one must not sign the user out");
  assert.deepEqual(s.signedIn, ["#/search?q=eventName%3DGetObject"], "after signing in the app goes where the link pointed");
});

test("a refused sign-in is explained in the server's terms", () => {
  // 401 `unauthenticated` for a wrong name or password alike; the old mock's code too.
  const wrong = "The email or password is wrong. Check both and try again.";
  assert.equal(login.signInProblem(fail("invalid user name or password", { code: "unauthenticated", status: 401 })), wrong);
  assert.equal(login.signInProblem(fail("x", { code: "invalid_credentials", status: 401 })), wrong);
  // 429 `account_locked` carries `retry_after` seconds, which lib/api.js files under details.
  assert.equal(login.signInProblem(fail("locked", { code: "account_locked", status: 429, details: { retry_after: 840 } })), "Too many failed sign-ins. This account is locked for 14 more minutes. Wait, or ask an administrator to unlock it.");
  assert.equal(login.signInProblem(fail("locked", { code: "account_locked", status: 429, details: { retry_after: 30 } })), "Too many failed sign-ins. This account is locked for 1 more minute. Wait, or ask an administrator to unlock it.");
  assert.equal(login.signInProblem(fail("locked", { code: "account_locked", status: 429 })), "Too many failed sign-ins. This account is locked for now. Wait, or ask an administrator to unlock it.");
  assert.equal(login.signInProblem(fail("down", { code: "unavailable", status: 503 })), null, "not about the credentials");
  assert.equal(login.signInProblem(null), null);
});

test("the right password of an account that is held since a restore is not called wrong", () => {
  // 401 `credentials_held`: the server's sentence says why and what ends it.
  const held = "This account is held. The workspace was restored from a backup made 2026-12-24T07:14:21Z, and an administrator has to release it.";
  assert.equal(login.signInProblem(fail(held, { code: "credentials_held", status: 401 })), held);
  assert.match(login.signInProblem(fail("", { code: "credentials_held", status: 401 })), /held since the workspace was restored from a backup\. Ask an administrator/);
});

test("wrong credentials, a locked account, a server problem and a workspace that is not set up", async () => {
  let mode = "wrong";
  const s = await open(login, {
    getAuthStatus: async () => STATUS,
    login: async () => {
      if (mode === "wrong") throw fail("invalid user name or password", { code: "unauthenticated", status: 401 });
      if (mode === "locked") throw fail("this account is locked", { code: "account_locked", status: 429, details: { retry_after: 600 } });
      if (mode === "down") throw fail("The metadata store is not reachable.", { code: "server_error", status: 503 });
      throw fail("This workspace has no administrator yet.", { code: "setup_required", status: 409 });
    },
  });
  await tick(10);
  type(s.field("email"), "admin@example.com");
  type(s.field("password"), "wrong");
  await s.submit();
  assert.equal(s.errorOf("password"), "The email or password is wrong. Check both and try again.", "the message does not say which of the two was wrong");
  assert.equal(s.field("password").value, "", "the wrong password is cleared");
  assert.equal(s.field("email").value, "admin@example.com");
  assert.equal(s.field("password").getAttribute("aria-invalid"), "true");
  assert.deepEqual(s.signedIn, []);

  mode = "locked";
  type(s.field("password"), "wrong again");
  await s.submit();
  assert.equal(s.errorOf("password"), "Too many failed sign-ins. This account is locked for 10 more minutes. Wait, or ask an administrator to unlock it.");

  mode = "down";
  type(s.field("password"), "anything");
  await s.submit();
  assert.match(textOf(s.el.querySelector(".error-panel")), /Could not sign in.*The metadata store is not reachable\. \(server_error, HTTP 503\)/);
  assert.deepEqual(s.signedIn, []);

  mode = "setup";
  await s.submit();
  assert.deepEqual(s.replaced(), ["/setup"]);
});

test("single sign-on links follow what the server lists", () => {
  assert.deepEqual(login.ssoLinks(STATUS.sso), [], "the demo server has no single sign-on");
  assert.deepEqual(login.ssoLinks(null), []);
  assert.deepEqual(login.ssoLinks({ enabled: true }), [{ label: "Sign in with SSO", href: "/v1/auth/oidc/start" }]);
  assert.deepEqual(login.ssoLinks(WITH_SSO.sso), [{ label: "Sign in with SSO", href: "/v1/auth/oidc/start?connection=sso_okta" }]);
  // Several connections: the server has to be told which one.
  const two = { enabled: true, start_path: "/v1/auth/oidc/start", connections: [{ id: "sso_okta", name: "Okta" }, { id: "sso_entra", name: "Entra ID" }] };
  assert.deepEqual(login.ssoLinks(two), [{ label: "Sign in with Okta", href: "/v1/auth/oidc/start?connection=sso_okta" }, { label: "Sign in with Entra ID", href: "/v1/auth/oidc/start?connection=sso_entra" }]);
  // A start path that leaves this origin is not used.
  for (const start of ["https://evil.example/start", "//evil.example/start", "/\\evil.example", "javascript:alert(1)", 7]) {
    assert.deepEqual(login.ssoLinks({ enabled: true, start_path: start }), [{ label: "Sign in with SSO", href: "/v1/auth/oidc/start" }], String(start));
  }
});

test("the sign-in page adapts to what the server offers", async () => {
  // First run: straight to setup.
  const fresh = await open(login, { getAuthStatus: async () => Object.assign({}, STATUS, { setup_required: true }) });
  await tick(10);
  assert.deepEqual(fresh.replaced(), ["/setup"]);

  // Single sign-on only: no password form, the SSO button is the main action.
  const ssoOnly = await open(login, { getAuthStatus: async () => Object.assign({}, WITH_SSO, { password: false }) });
  await tick(10);
  assert.equal(ssoOnly.el.querySelector("form").hidden, true);
  const button = findByText(ssoOnly.el, "Sign in with SSO", "a");
  assert.ok(button.classList.contains("btn-primary"));
  assert.equal(ssoOnly.el.querySelector(".auth-divider"), null);

  // Password only: what the demo server offers.
  const passwordOnly = await open(login, { getAuthStatus: async () => STATUS });
  await tick(10);
  assert.equal(findByText(passwordOnly.el, "Sign in with SSO", "a"), null);
  assert.equal(passwordOnly.el.querySelector("form").hidden, false);
  assert.equal(passwordOnly.el.querySelector(".auth-divider"), null);

  // A single sign-on attempt that failed comes back with the reason in the address.
  const failed = await open(login, { getAuthStatus: async () => WITH_SSO }, { error: "The identity provider refused the sign-in." });
  await tick(10);
  assert.match(textOf(failed.el.querySelector(".notice")), /Single sign-on did not finish: The identity provider refused the sign-in\./);

  // The status call failed: say so, keep the password form usable.
  const offline = await open(login, { getAuthStatus: async () => { throw fail("Could not reach the server.", { code: "network" }); }, login: async () => ({}) });
  await tick(10);
  assert.match(textOf(offline.el), /Could not ask the server which sign-in methods it offers\. You can still try your password\./);
  type(offline.field("email"), "admin@example.com");
  type(offline.field("password"), "a password");
  await offline.submit();
  assert.deepEqual(offline.signedIn, [""]);

  const cancelled = await open(login, { getAuthStatus: async () => { throw fail("cancelled", { code: "cancelled", cancelled: true }); } });
  await tick(10);
  assert.equal(cancelled.el.querySelector(".notice"), null);
});

test("the administrator form is validated before anything is sent", () => {
  const good = { name: "Dana Admin", email: "admin@example.com", password: "correct horse battery", confirm: "correct horse battery" };
  assert.equal(setup.validateAdmin(good), null);
  assert.deepEqual(setup.validateAdmin({}), { name: "Enter your name.", email: "Enter an email address, such as you@example.com.", password: "Use at least 12 characters. A few unrelated words work well." });
  assert.deepEqual(setup.validateAdmin(Object.assign({}, good, { name: "   " })), { name: "Enter your name." });
  for (const email of ["dana", "dana@", "@example.com", "dana@example", "da na@example.com", "dana@@example.com"]) {
    assert.deepEqual(Object.keys(setup.validateAdmin(Object.assign({}, good, { email }))), ["email"], email);
  }
  assert.deepEqual(setup.validateAdmin(Object.assign({}, good, { password: "short", confirm: "short" })), { password: "Use at least 12 characters. A few unrelated words work well." });
  assert.deepEqual(setup.validateAdmin(Object.assign({}, good, { confirm: "correct horse batterx" })), { confirm: "The two passwords are different." });
  assert.equal(setup.MIN_PASSWORD, 12);
});

function fillAdmin(s, values) {
  const v = Object.assign({ name: "Dana Admin", email: "admin@example.com", password: "correct horse battery", confirm: "correct horse battery", workspace_name: "Example Corp" }, values || {});
  for (const name of Object.keys(v)) type(s.field(name), v[name]);
}
const currentStep = (s) => textOf(s.el.querySelector('[aria-current="step"] .stepper-label'));
const stepLabels = (s) => s.el.querySelectorAll(".stepper-label").map((el) => textOf(el));

test("the setup form follows the server's password rules and field names", () => {
  // trailgrep.auth.passwords: at least four different characters, not the user name.
  const good = { name: "Dana Admin", email: "admin@example.com", password: "correct horse battery", confirm: "correct horse battery" };
  assert.deepEqual(setup.validateAdmin(Object.assign({}, good, { password: "aaaaaaaaaaaaaa", confirm: "aaaaaaaaaaaaaa" })), { password: "Use at least four different characters." });
  assert.deepEqual(setup.validateAdmin(Object.assign({}, good, { email: "administrator@example.com", password: "administrator", confirm: "administrator" })), { password: "The password must not be your email address." });
  // Which field a refusal is about: flat `field` on the error, or the code alone.
  assert.equal(setup.setupField(fail("x", { code: "weak_password", status: 400 })), "password");
  assert.equal(setup.setupField(fail("x", { code: "invalid_request", details: { field: "username" } })), "email");
  assert.equal(setup.setupField(fail("x", { code: "invalid_request", details: { field: "workspace" } })), "workspace_name");
  assert.equal(setup.setupField(fail("x", { code: "invalid_request", details: { field: "display_name" } })), "name");
  assert.equal(setup.setupField(fail("x", { code: "unavailable", status: 503 })), null);
  assert.equal(setup.setupField(null), null);
});

test("what the server says about demo data is read in one shape", () => {
  // GET /v1/demo on a server that has it loaded (the captured fixture).
  const loaded = setup.demoSummary(DEMO);
  assert.deepEqual(loaded, { loaded: true, events: DEMO.summary.events, sources: Object.keys(DEMO.summary.sources).length, rules: DEMO.summary.rules, alerts: DEMO.summary.alerts.total, cases: DEMO.summary.cases.length });
  assert.ok(loaded.events > 1000 && loaded.sources >= 3 && loaded.rules > 0 && loaded.alerts > 0);
  assert.deepEqual(setup.demoSummary(ABSENT), { loaded: false, events: null, sources: null, rules: null, alerts: null, cases: null });
  assert.deepEqual(setup.demoSummary({ loaded: false, reason: "This server does not load demo data during setup." }).loaded, false);
  assert.deepEqual(setup.demoSummary(null), { loaded: true, events: null, sources: null, rules: null, alerts: null, cases: null });
  // Progress while loading, as src/trailgrep/demo reports it.
  assert.equal(setup.demoProgress({ stage: "generate", done: 3, total: 10 }), "Writing two weeks of logs (3 of 10)");
  assert.equal(setup.demoProgress({ stage: "detect" }), "Running the rules over the two weeks");
  assert.equal(setup.demoProgress({ stage: "rules" }), "Installing the rule packs");
  assert.equal(setup.demoProgress({ stage: "something new" }), "Loading");
  assert.equal(setup.demoProgress(null), "Loading");
});

test("first run: the administrator is created at once; a server with no demo data ends there", async () => {
  const sent = [];
  let answer;
  const s = await open(setup, {
    getAuthStatus: () => new Promise((resolve) => { answer = resolve; }),
    setup: async (payload, options) => { sent.push([payload, options]); return fixture("POST_v1_auth_setup.json"); },
    getDemo: async () => { throw fail("There is no such page.", { code: "not_found", status: 404 }); },
  });
  assert.ok(s.el.querySelector('[aria-label="Checking this server"]'), "nothing is offered until the server says this is a first run");
  assert.equal(s.el.querySelector("form"), null);
  // The captured status is the demo server's, which has demo data: this one has none.
  answer(Object.assign({}, FRESH, { demo_data_available: false, demo_data_loaded: false }));
  await tick(10);
  assert.equal(textOf(s.el.querySelector("h1")), "Set up Trailgrep");
  assert.deepEqual(stepLabels(s), ["Administrator", "Done"]);
  assert.equal(currentStep(s), "Administrator");
  same(document.activeElement, s.field("name"));
  assert.equal(s.field("password").getAttribute("autocomplete"), "new-password");
  assert.deepEqual(a11yProblems(document), []);

  await s.submit();
  assert.equal(s.errorOf("name"), "Enter your name.");
  assert.equal(s.errorOf("password"), "Use at least 12 characters. A few unrelated words work well.");
  assert.equal(currentStep(s), "Administrator");
  assert.equal(sent.length, 0);

  fillAdmin(s);
  await s.submit();
  // The fields the server takes: {username, email, name, password, workspace}; the
  // person signs in with the email address, so it is the user name too. No key is
  // sent to a server that asks for none.
  assert.deepEqual(sent, [[{ username: "admin@example.com", email: "admin@example.com", name: "Dana Admin", password: "correct horse battery", workspace: "Example Corp" }, { quiet401: true }]]);
  assert.equal(s.callsTo("getDemo").length, 1, "the page asks whether demo data can be loaded");
  assert.equal(currentStep(s), "Done");
  assert.deepEqual(stepLabels(s), ["Administrator", "Done"], "no demo step on a server without the route");
  assert.match(textOf(s.el), /The workspace is ready/);
  assert.match(textOf(s.el), /You are signed in as admin@example\.com, the administrator of Example Corp\./);
  assert.match(textOf(s.el), /The workspace is empty\. Connect a source to see events\./);
  same(document.activeElement, findByText(s.el, "Connect a source", "button"));
  assert.deepEqual(a11yProblems(document), []);
  findByText(s.el, "Connect a source", "button").click();
  findByText(s.el, "Look around first", "button").click();
  await tick(5);
  assert.deepEqual(s.signedIn, ["#/connections", "#/"]);
});

test("first run on a server that can load demo data: offered after setup, loaded on request", async () => {
  const sent = [];
  let state = ABSENT;
  const s = await open(setup, {
    // An older server says only `setup_required`: the form is shown as before.
    getAuthStatus: async () => ({ setup_required: true }),
    setup: async (payload) => { sent.push(payload); return { user: { email: payload.email }, workspace: {}, csrf_token: "t", demo_data: { loaded: false, available: true, reason: "Setup does not load demo data. Load it from the app or with POST /v1/demo/seed." } }; },
    getDemo: async () => state,
    // POST /v1/demo/seed answers 202 at once; the work goes on in the server.
    loadDemoData: async () => { state = { present: false, state: "seeding", summary: null, progress: { stage: "starting" }, error: null }; return state; },
  });
  await tick(10);
  fillAdmin(s, { workspace_name: "" });
  await s.submit();
  assert.deepEqual(sent, [{ username: "admin@example.com", email: "admin@example.com", name: "Dana Admin", password: "correct horse battery" }], "an empty workspace name is left out");
  assert.deepEqual(s.callsTo("getDemo")[0].args, [undefined, { quiet401: true, cancelKey: "setup-demo" }]);
  assert.deepEqual(stepLabels(s), ["Administrator", "Demo data", "Done"]);
  assert.equal(currentStep(s), "Demo data");
  assert.match(textOf(s.el), /Load demo data\?/);
  assert.match(textOf(s.el), /Loading takes a minute or two\./);
  same(document.activeElement, findByText(s.el, "Load demo data", "button"));
  assert.deepEqual(a11yProblems(document), []);

  findByText(s.el, "Load demo data", "button").click();
  await tick(10);
  assert.deepEqual(s.callsTo("loadDemoData")[0].args, [{}], "the server's own defaults decide the size");
  assert.match(textOf(s.el), /Loading the demo data/);
  assert.equal(textOf(s.el.querySelector('[role="status"]')), "Starting");
  assert.deepEqual(a11yProblems(document), []);

  // The page asks again until the server says ready.
  state = { present: false, state: "seeding", summary: null, progress: { stage: "ingest", done: 4, total: 10 }, error: null };
  await tick(setup.DEMO_POLL_MS + 100);
  assert.equal(textOf(s.el.querySelector('[role="status"]')), "Reading the logs in (4 of 10)");
  state = DEMO;
  await tick(setup.DEMO_POLL_MS + 100);
  assert.equal(currentStep(s), "Done");
  const d = DEMO.summary;
  assert.ok(textOf(s.el).includes(d.events.toLocaleString("en-US") + " demo events from " + Object.keys(d.sources).length + " sources are searchable, " + d.rules.toLocaleString("en-US") + " rules are watching them, " + d.alerts.total + " alerts are waiting in the queue, " + d.cases.length + " cases are open."), textOf(s.el));
  same(document.activeElement, findByText(s.el, "Open Trailgrep", "button"));
  findByText(s.el, "Open Trailgrep", "button").click();
  await tick(5);
  assert.deepEqual(s.signedIn, ["#/"]);
});

test("first run: a status answer that goes missing while the demo loads is asked for again", async () => {
  let state = ABSENT;
  let down = false;
  const s = await open(setup, {
    getAuthStatus: async () => ({ setup_required: true }),
    setup: async (payload) => ({ user: { email: payload.email }, workspace: {} }),
    // A server that is busy writing can answer one request with an error.
    getDemo: async () => {
      if (down) throw fail("Another change is still being written, so this one was not made. Try again in a moment.", { code: "busy", status: 503 });
      return state;
    },
    loadDemoData: async () => { state = { present: false, state: "seeding", summary: null, progress: { stage: "ingest", done: 9, total: 10 }, error: null }; return state; },
  });
  await tick(10);
  fillAdmin(s);
  await s.submit();
  findByText(s.el, "Load demo data", "button").click();
  await tick(10);
  assert.equal(textOf(s.el.querySelector('[role="status"]')), "Reading the logs in (9 of 10)");
  down = true;
  await tick(setup.DEMO_POLL_MS + 100);
  assert.match(textOf(s.el), /Loading the demo data/, "one missing answer is not a failed load");
  assert.equal(textOf(s.el.querySelector('[role="status"]')), "Reading the logs in (9 of 10)", "the last known stage stays");
  assert.equal(s.el.querySelector(".notice"), null);
  // The load finished meanwhile: the next answer says so.
  down = false;
  state = DEMO;
  await tick(setup.DEMO_POLL_MS + 100);
  assert.equal(currentStep(s), "Done");
  assert.ok(setup.DEMO_POLL_MISSES >= 5, "a load is not given up on after a few seconds without an answer");
});

test("first run: a demo load that fails or is skipped, and leaving the page", async () => {
  let state = ABSENT;
  let mode = "refused";
  const api = {
    getAuthStatus: async () => ({ setup_required: true }),
    setup: async (payload) => ({ user: { email: payload.email }, workspace: { name: "Example Corp" } }),
    getDemo: async () => state,
    loadDemoData: async () => {
      if (mode === "refused") throw fail("The demo needs a data directory to write its log files to; this server has none.", { code: "no_data_dir", status: 503 });
      state = { present: false, state: "seeding", summary: null, progress: { stage: "generate", done: 0, total: 10 }, error: null };
      return state;
    },
  };
  const s = await open(setup, api);
  await tick(10);
  fillAdmin(s);
  await s.submit();
  findByText(s.el, "Load demo data", "button").click();
  await tick(10);
  assert.match(textOf(s.el.querySelector(".error-panel")), /Could not load the demo data.*The demo needs a data directory/);
  assert.equal(currentStep(s), "Demo data", "the offer stays: load again or start empty");

  // The load starts, then fails on the server: GET /v1/demo says so.
  mode = "starts";
  findByText(s.el, "Load demo data", "button").click();
  await tick(10);
  assert.match(textOf(s.el), /Loading the demo data/);
  state = { present: false, state: "failed", summary: null, progress: null, error: "DemoError: the rule packs are missing" };
  await tick(setup.DEMO_POLL_MS + 100);
  assert.match(textOf(s.el.querySelector(".notice")), /The last load did not finish: DemoError: the rule packs are missing/);
  assert.ok(findByText(s.el, "Load demo data", "button"));
  // Starting empty goes straight into the app: the session began with the setup.
  findByText(s.el, "Start empty", "button").click();
  await tick(5);
  assert.deepEqual(s.signedIn, ["#/"]);

  // Leaving the page while a load runs stops the asking; the load itself goes on.
  state = ABSENT;
  const left = await open(setup, api);
  await tick(10);
  fillAdmin(left);
  await left.submit();
  findByText(left.el, "Load demo data", "button").click();
  await tick(10);
  const asked = left.callsTo("getDemo").length;
  await open(login, { getAuthStatus: async () => STATUS }); // the router destroys the page it leaves
  await tick(setup.DEMO_POLL_MS + 200);
  assert.equal(left.callsTo("getDemo").length, asked);
});

test("first run: server refusals name the field; a set-up workspace is sent to sign in", async () => {
  let mode = "field";
  const s = await open(setup, {
    getAuthStatus: async () => ({ setup_required: true }),
    setup: async () => {
      // As lib/api.js delivers the server's flat error fields: under `details`.
      if (mode === "field") throw fail("username must not be empty", { code: "invalid_request", status: 400, details: { field: "username" } });
      if (mode === "weak") throw fail("password is too common", { code: "weak_password", status: 400 });
      if (mode === "done") throw fail("this workspace is already set up", { code: "setup_done", status: 409 });
      throw fail("The metadata store is not reachable.", { code: "server_error", status: 503 });
    },
  });
  await tick(10);
  fillAdmin(s);
  await s.submit();
  assert.equal(currentStep(s), "Administrator");
  assert.equal(s.errorOf("email"), "Username must not be empty.", "the server's fragment is shown as a sentence under the field it names");
  assert.equal(s.field("email").value, "admin@example.com");

  // A refused password comes with the rules of this server, so the next try can pass.
  mode = "weak";
  await s.submit();
  assert.equal(s.errorOf("password"), "Password is too common. The rules here: at least 12 characters, not a common password and not your email address.");

  mode = "down";
  await s.submit();
  assert.equal(currentStep(s), "Administrator");
  assert.match(textOf(s.el.querySelector(".error-panel")), /Could not finish the setup.*The metadata store is not reachable\./);
  assert.deepEqual(s.signedIn, []);

  // Someone else finished the setup meanwhile: 409 `setup_done`.
  mode = "done";
  await s.submit();
  assert.match(textOf(s.el), /This workspace is set up already: someone can sign in\./);
  assert.equal(findByText(s.el, "Go to sign in", "a").getAttribute("href"), "#/login");

  const done = await open(setup, { getAuthStatus: async () => STATUS });
  await tick(10);
  assert.match(textOf(done.el), /This workspace is set up already: someone can sign in\./);
  assert.equal(findByText(done.el, "Go to sign in", "a").getAttribute("href"), "#/login");
  assert.equal(done.el.querySelector(".stepper").parentNode.hidden, true, "no steps to show");
  assert.equal(done.el.querySelector("form"), null);

  const offline = await open(setup, { getAuthStatus: async () => { throw fail("Could not reach the server.", { code: "network" }); } });
  await tick(10);
  assert.match(textOf(offline.el.querySelector(".error-panel")), /Could not reach the server.*Check that the Trailgrep server is running and reachable, then retry\./);
  assert.ok(findByText(offline.el, "Retry", "button"));
});

test("first run, in each state the server can be in: the form, the form with the admin API key, or no form", async () => {
  // What the status says, in one shape.
  assert.deepEqual(setup.setupNeeds(FIRST.local.status), { required: true, needsKey: false, notHere: false, minLength: 12, rejectCommon: true, rejectUsername: true });
  assert.deepEqual(setup.setupNeeds(FIRST.key.status), { required: true, needsKey: true, notHere: false, minLength: 12, rejectCommon: true, rejectUsername: true });
  assert.deepEqual(setup.setupNeeds(FIRST.remote.status), { required: true, needsKey: false, notHere: true, minLength: 12, rejectCommon: true, rejectUsername: true });
  assert.equal(setup.setupNeeds(STATUS).required, false, "a set-up server");
  assert.equal(setup.setupNeeds({ setup_required: true }).required, true, "a server that says only setup_required");
  assert.equal(setup.setupNeeds(null).required, false);
  assert.equal(setup.passwordRules(setup.setupNeeds(FRESH)), "At least 12 characters, not a common password and not your email address.");
  assert.equal(setup.passwordRules({ minLength: 16, rejectCommon: false, rejectUsername: false }), "At least 16 characters.");

  // No key needed, asked from the server's own machine: the form, without a key field.
  const local = await open(setup, { getAuthStatus: async () => FIRST.local.status });
  await tick(10);
  assert.ok(local.field("name"));
  assert.equal(local.field("bootstrap_key"), null);
  assert.match(textOf(local.el), /At least 12 characters, not a common password and not your email address\./);
  assert.deepEqual(a11yProblems(document), []);

  // Started with an admin API key: the form asks for it, in a field that hides it.
  const sent = [];
  let mode = "missing";
  const key = await open(setup, {
    getAuthStatus: async () => FIRST.key.status,
    setup: async (payload) => {
      sent.push(payload);
      if (mode === "wrong") throw refusal("key", "bootstrap_key_invalid");
      if (mode === "taken") throw refusal("key", "username_taken");
      return Object.assign({}, fixture("POST_v1_auth_setup.json"), { demo_data: { loaded: false, available: false, reason: "This server cannot load demo data." } });
    },
  });
  await tick(10);
  const field = key.field("bootstrap_key");
  assert.equal(field.getAttribute("type"), "password");
  assert.equal(field.getAttribute("autocomplete"), "off");
  assert.match(textOf(key.el), /Admin API key.*The key you set as TRAILGREP_ADMIN_API_KEY when you started the server\./);
  same(document.activeElement, field, "the key comes first");
  assert.deepEqual(a11yProblems(document), []);
  fillAdmin(key);
  await key.submit();
  assert.equal(key.errorOf("bootstrap_key"), "Enter the admin API key: the value of TRAILGREP_ADMIN_API_KEY the server was started with.");
  assert.equal(sent.length, 0, "nothing is sent without the key");

  // A wrong key is said under the key field, in words about the key.
  mode = "wrong";
  type(field, "not-the-key");
  await key.submit();
  assert.equal(sent[0].bootstrap_key, "not-the-key");
  assert.equal(key.errorOf("bootstrap_key"), "That is not the admin API key of this server. Use the value of TRAILGREP_ADMIN_API_KEY it was started with.");
  assert.equal(key.field("email").value, "admin@example.com", "the rest of the form is kept");
  // A name that belongs to a service account (the key's own): under the email field.
  mode = "taken";
  await key.submit();
  assert.equal(key.errorOf("email"), FIRST.key.refused.username_taken.body.error.message);
  assert.match(key.errorOf("email"), /belongs to a service account of this install/);

  // The right key: the account is made, and a server with no demo data opens the app.
  mode = "right";
  type(field, " " + FIRST.key.bootstrap_key + " ");
  await key.submit();
  assert.deepEqual(sent.at(-1), { username: "admin@example.com", email: "admin@example.com", name: "Dana Admin", password: "correct horse battery", workspace: "Example Corp", bootstrap_key: FIRST.key.bootstrap_key });
  assert.deepEqual(key.signedIn, ["#/"], "straight into the app");
  assert.equal(key.callsTo("getDemo").length, 0, "the answer said there is no demo data to offer");

  // No key, and the browser is not on the server's machine: no form, and why.
  const remote = await open(setup, { getAuthStatus: async () => FIRST.remote.status });
  await tick(10);
  assert.equal(remote.el.querySelector("form"), null);
  assert.match(textOf(remote.el), /The first administrator can only be created on the machine the server runs on, and this browser is on another one\./);
  assert.match(textOf(remote.el), /Open this page in a browser on that machine, or.*restart the server with an admin API key \(the setting TRAILGREP_ADMIN_API_KEY\)/);
  assert.equal(remote.el.querySelector(".stepper").parentNode.hidden, true);
  assert.deepEqual(a11yProblems(document), []);
  // "Check again" asks the server once more.
  findByText(remote.el, "Check again", "button").click();
  await tick(10);
  assert.equal(remote.callsTo("getAuthStatus").length, 2);

  // A form that was shown (the address changed meanwhile) and is refused as not local.
  const late = await open(setup, { getAuthStatus: async () => FIRST.local.status, setup: async () => { throw refusal("remote", "setup_not_local"); } });
  await tick(10);
  fillAdmin(late);
  await late.submit();
  assert.equal(late.el.querySelector("form"), null);
  assert.match(textOf(late.el), /this browser is on another one/);
  assert.ok(textOf(late.el).includes("The server said: " + FIRST.remote.refused.setup_not_local.body.error.message));
  assert.deepEqual(late.signedIn, []);
});

test("first run: the server's own refusals land where they belong", async () => {
  let throwing = refusal("local", "weak_password");
  const s = await open(setup, { getAuthStatus: async () => FRESH, setup: async () => { throw throwing; } });
  await tick(10);
  fillAdmin(s);
  await s.submit();
  // 400 weak_password: the server's reason, then the policy it read from the status.
  assert.match(s.errorOf("password"), /^Password must be at least 12 characters long; this one has 5\..* The rules here: at least 12 characters, not a common password and not your email address\.$/);
  throwing = refusal("local", "weak_password_is_username");
  await s.submit();
  assert.match(s.errorOf("password"), /^Password must not be the user name/);
  // 403 csrf_failed: not about a field; the page says how to get a fresh token.
  throwing = errorFromResponse(403, { error: { code: "csrf_failed", message: "The CSRF token is missing or does not match." } }, "POST", "/v1/auth/setup");
  await s.submit();
  assert.match(textOf(s.el.querySelector(".error-panel")), /Could not finish the setup.*The CSRF token is missing or does not match\. Reload this page and try again\./);
  // 409 setup_done: someone can already sign in.
  throwing = refusal("local", "setup_done");
  await s.submit();
  assert.match(textOf(s.el), /This workspace is set up already: someone can sign in\. Sign in, or ask an administrator for an account\./);
  assert.equal(findByText(s.el, "Go to sign in", "a").getAttribute("href"), "#/login");
  assert.deepEqual(a11yProblems(document), []);
  assert.deepEqual(s.signedIn, []);
});
