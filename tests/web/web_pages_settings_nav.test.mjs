// pages/settings: which sections each role sees, the routes behind them, the
// no-permission state of every section, and the role model (matrix, plain words).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, ROLES, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const layout = await import(join(WEB, "pages", "settings", "layout.js"));
const model = await import(join(WEB, "pages", "settings", "role_model.js"));
const home = await import(join(WEB, "pages", "settings", "index.js"));
const { ROUTES } = await import(join(WEB, "routes.js"));
const { makeCan } = await import(join(WEB, "lib", "perms.js"));

const PAGES = { users: "users.js", roles: "roles.js", "service-accounts": "service_accounts.js", "api-keys": "apikeys.js", sso: "sso.js", sinks: "sinks.js", "alert-sla": "alert_sla.js", "entity-risk": "entity_risk.js", indexes: "indexes.js", usage: "usage.js", secrets: "secrets.js", audit: "audit.js", health: "health.js", ai: "ai.js" };
const CATALOG = payload("permissions").items;

async function mount(module, me, options) {
  resetPage(document);
  const ctx = await makeCtx(Object.assign({ api: {}, me, path: "/settings" }, options || {}));
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(5);
  return { ctx, el };
}

const EXPECTED = {
  admin: ["users", "roles", "service-accounts", "api-keys", "sso", "indexes", "usage", "sinks", "alert-sla", "entity-risk", "secrets", "audit", "health", "ai"],
  // settings:read without settings:write: everything but Secrets.
  detection_engineer: ["users", "roles", "service-accounts", "api-keys", "sso", "indexes", "usage", "sinks", "alert-sla", "entity-risk", "audit", "health", "ai"],
  analyst: ["indexes", "sinks", "health", "ai"],
  reader: ["indexes", "sinks", "health"],
  ingest: ["health"],
  agent: ["indexes", "ai"],
  contractor: [],
};

test("each role sees exactly the sections its permissions allow", () => {
  for (const role of ROLES) {
    const can = makeCan(ME[role].permissions);
    assert.deepEqual(layout.visibleSections(can).map((s) => s.id), EXPECTED[role], role);
  }
});

test("every section has its own route under #/settings/ with the same permissions", () => {
  for (const section of layout.SECTIONS) {
    const route = ROUTES.find((r) => r.path === section.path);
    assert.ok(route, section.path);
    assert.deepEqual(route.permissions, section.permissions, section.path);
    assert.equal(route.nav, "settings");
    assert.equal(typeof route.load, "function");
  }
  assert.ok(ROUTES.find((r) => r.path === "/settings/roles/:id"));
  assert.ok(ROUTES.findIndex((r) => r.path === "/settings/indexes/:name") < ROUTES.findIndex((r) => r.path === "/settings/indexes"), "the page of one index comes before the list");
  assert.deepEqual(ROUTES.find((r) => r.path === "/settings/indexes/:name").permissions, ["indexes:read"]);
  assert.ok(ROUTES.findIndex((r) => r.path === "/settings/roles/:id") < ROUTES.findIndex((r) => r.path === "/settings"), "detail routes come first");
  assert.equal(ROUTES.some((r) => r.path === "/settings/*rest" || r.path === "/connections/*rest"), false, "no placeholder is left");
  for (const path of ["/connections", "/connections/new", "/connections/:id"]) assert.ok(ROUTES.find((r) => r.path === path), path);
  assert.deepEqual(ROUTES.find((r) => r.path === "/connections/new").permissions, ["connections:write"]);
  assert.ok(ROUTES.findIndex((r) => r.path === "/connections/new") < ROUTES.findIndex((r) => r.path === "/connections/:id"));
});

test("#/settings lists the caller's sections, goes straight to a single one, and says when there is none", async () => {
  const admin = await mount(home, ME.admin);
  assert.deepEqual(admin.el.querySelectorAll("a[data-section]").map((a) => a.dataset.section), EXPECTED.admin);
  assert.equal(admin.el.querySelector('a[data-section="api-keys"]').getAttribute("href"), "#/settings/api-keys");
  // Grouped by what they are about, each group a grid of cards.
  assert.deepEqual(admin.el.querySelectorAll(".settings-group").map((group) => [textOf(group.querySelector("h2")), group.querySelectorAll("a[data-section]").map((a) => a.dataset.section)]), [
    ["Access", ["users", "roles", "service-accounts", "api-keys", "sso"]],
    ["Data", ["indexes", "usage"]],
    ["Alerting", ["sinks", "alert-sla", "entity-risk"]],
    ["System", ["secrets", "audit", "health", "ai"]],
  ]);
  assert.equal(admin.el.classList.contains("settings-page"), false, "the overview is not squeezed into the section list's column");
  assert.deepEqual(a11yProblems(document), []);
  const analyst = await mount(home, ME.analyst);
  assert.deepEqual(analyst.el.querySelectorAll("a[data-section]").map((a) => a.dataset.section), EXPECTED.analyst);
  const ingest = await mount(home, ME.ingest);
  assert.deepEqual(ingest.ctx.navigations, [{ kind: "replace", path: "/settings/health", query: {} }]);
  const none = await mount(home, ME.contractor);
  assert.ok(textOf(none.el).includes("Your role cannot open any settings"));
  assert.ok(none.el.querySelector('[data-state="forbidden"]'));
  assert.deepEqual(a11yProblems(document), []);
});

test("every section shows a no-permission state, naming the permission, and asks the server nothing", async () => {
  for (const id of Object.keys(PAGES)) {
    const module = await import(join(WEB, "pages", "settings", PAGES[id]));
    const { ctx, el } = await mount(module, ME.contractor);
    const state = el.querySelector('[data-state="forbidden"]');
    assert.ok(state, id + " has a no-permission state");
    const section = layout.SECTIONS.find((s) => s.id === id);
    assert.ok(textOf(state).includes(section.permissions[0]), id + " names the permission");
    assert.equal(ctx.calls.length, 0, id + " asks nothing");
    assert.equal(el.querySelectorAll(".settings-nav a").length, 0, "the list of sections shows none to this role");
    assert.deepEqual(a11yProblems(document), [], id);
  }
});

test("the section list marks the current section and hides what the role lacks", async () => {
  const health = await import(join(WEB, "pages", "settings", "health.js"));
  const { el } = await mount(health, ME.analyst, { api: { getHealth: () => Promise.resolve(payload("health")) } });
  const links = el.querySelectorAll(".settings-nav a");
  assert.deepEqual(links.map((a) => textOf(a)), ["Indexes", "Alert destinations", "Health", "AI and MCP"]);
  assert.equal(links[2].getAttribute("aria-current"), "page");
  assert.equal(links[0].getAttribute("aria-current"), null);
  assert.equal(el.querySelector("nav").getAttribute("aria-label"), "Settings sections");
  assert.deepEqual(a11yProblems(document), []);
});

test("role model: the matrix has a row per area and a column per action", () => {
  const m = model.matrix(CATALOG);
  assert.deepEqual(m.actions, ["read", "run", "use", "write", "manage", "promote"]);
  assert.equal(m.rows.length, new Set(CATALOG.map((p) => p.resource)).size);
  const rules = m.rows.find((r) => r.resource === "rules");
  assert.deepEqual(Object.keys(rules.cells).sort(), ["promote", "read", "write"]);
  assert.equal(rules.label, "Detection rules");
  assert.equal(Object.values(m.rows.flatMap((r) => Object.values(r.cells))).length, CATALOG.length);
  assert.deepEqual(model.expand(["*"], CATALOG).length, CATALOG.length);
  assert.deepEqual(model.expand(["rules:*", "*:run"], CATALOG).sort(), ["query:run", "rules:promote", "rules:read", "rules:write"]);
  assert.equal(model.grants(["*:read"], "alerts:read"), true);
  assert.equal(model.grants(["*:read"], "alerts:write"), false);
});

test("role model: what a role can and cannot see, in plain words", () => {
  const contractor = model.describeRole(payload("role"), CATALOG);
  assert.deepEqual(contractor.can, ["Search: run", "Alerts: read", "Cases: read", "Entities: read"]);
  assert.ok(contractor.cannot.includes("Detection rules: read, write and promote"));
  assert.ok(contractor.cannot.includes("Users and roles: read and manage"));
  assert.deepEqual(contractor.sees, [
    "Sees events only in the indexes matching aws-*. Every other index is invisible to it.",
    "In those indexes it sees only the events that match cloud.account.id=111122223333. This filter is added to every search, alert and dashboard, and cannot be removed by the user.",
    "The values of userIdentity.accessKeyId and *.email are hidden: shown as masked, and not searchable.",
  ]);
  assert.equal(contractor.readOnly, true);
  const builtin = Object.fromEntries(payload("roles_builtin").items.map((r) => [r.id, r]));
  const admin = model.describeRole(builtin.admin, CATALOG);
  assert.deepEqual(admin.cannot, []);
  assert.equal(admin.admin, true);
  assert.deepEqual(admin.sees, ["Sees events in every index.", "No restriction filter: it sees every event in those indexes.", "No field is masked."]);
  assert.deepEqual(model.describeRole(builtin.ingest, CATALOG).sees, ["Cannot search events at all, because it lacks Search: run."]);
  assert.equal(model.roleSummary(payload("role"), CATALOG), "Read-only; indexes aws-*; with a restriction filter; 2 masked fields");
  assert.equal(model.roleSummary(builtin.admin, CATALOG), "Everything; all indexes");
  assert.equal(model.roleSummary(builtin.analyst, CATALOG), "Can change alerts, cases and dashboards; all indexes");
  assert.equal(model.roleSummary(builtin.ingest, CATALOG), "Can change ingest; cannot search events");
});

test("role model: the body sent to the server keeps an empty index list empty", () => {
  const body = model.roleBody({ name: " tier-1 ", description: "x", permissions: ["query:run"], indexes: "aws-*, okta-*\n", restriction_filter: " team=sec ", masked_fields: "*.email\nuser.name" });
  assert.deepEqual(body, { name: "tier-1", description: "x", permissions: ["query:run"], data_scope: { indexes: ["aws-*", "okta-*"], restriction_filter: "team=sec", masked_fields: ["*.email", "user.name"] } });
  assert.deepEqual(model.roleBody({ name: "x", permissions: [], indexes: "", restriction_filter: "", masked_fields: "" }).data_scope, { indexes: [], restriction_filter: null, masked_fields: [] }, "never widened to every index by accident");
  assert.deepEqual(model.scopeOf(payload("role")), { indexes: ["aws-*"], restriction_filter: "cloud.account.id=111122223333", masked_fields: ["userIdentity.accessKeyId", "*.email"] });
});
