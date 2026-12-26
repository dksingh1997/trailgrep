// pages/settings: what API keys, Users and Single sign-on gained: network ranges and
// expiry of a key, when and from where it was last used, the filter for unused keys;
// two-step sign-in of each user; claims mapped to roles and the verified-email rule of
// a sign-in connection. Payloads follow the server's shape (src/trailgrep/auth/apikeys.py
// `attribution`, src/trailgrep/auth/mfa.py `states`, src/trailgrep/auth/sso.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, fieldNamed, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const dialog = () => document.getElementById("overlays").querySelectorAll('[role="dialog"]').at(-1) || null;
const errorUnder = (root, name) => textOf(fieldNamed(root, name).closest(".field").querySelector(".field-error"));
const refusal = (status, error) => () => Promise.reject(Object.assign(new Error(error.message), error, { status }));

async function open(file, api, options) {
  resetPage(document);
  const o = options || {};
  const module = await import(join(WEB, "pages", "settings", file));
  const ctx = await makeCtx({ api, me: o.me || ME.admin, query: o.query || {}, path: "/settings" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(8);
  return { ctx, el, view: out, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

async function click(root, name) {
  const b = buttonNamed(root, name);
  assert.ok(b, "a control named " + name);
  fire(b, "click");
  await tick(8);
}
const submit = async (root) => {
  fire(root.querySelector("form"), "submit");
  await tick(8);
};
// Choose an option of a select the way a person does.
const choose = (select, value) => {
  for (const option of select.querySelectorAll("option")) option.selected = (option.hasAttribute("value") ? option.getAttribute("value") : option.value) === value;
  select.value = value;
  fire(select, "change");
};
// The message under the mapping rows (each box in a row has an empty one of its own).
const mappingError = (root) => textOf(root.querySelectorAll('[data-field="role_mappings"] .field-error').at(-1));

// --- API keys -----------------------------------------------------------------------------

const FIRST = payload("api_keys").items[0];
const KEYS = [
  Object.assign({}, FIRST, { id: "key_a", name: "CI rule sync", last_used_at: "2026-12-23T08:00:00.000000Z", last_used_ip: "198.51.100.7", last_used_from: "198.51.100.7", allowed_cidrs: ["198.51.100.0/24"], expired: false, service_account: false, created_by_other: false }),
  Object.assign({}, FIRST, { id: "key_b", name: "edge-01", owner: "collector", last_used_at: null, last_used_ip: null, last_used_from: null, allowed_cidrs: [], expires_at: "2026-01-01T00:00:00.000000Z", expired: true, service_account: true, created_by_other: true, created_by_name: "root@example.com" }),
];

test("API keys: last used with the address, an expired key and a key of a service account are marked", async () => {
  const t = await open("apikeys.js", { listApiKeys: () => Promise.resolve({ items: KEYS, next: null, total: 2 }) });
  assert.deepEqual(t.calls("listApiKeys")[0].args, [{ limit: 500 }]);
  const rows = t.el.querySelectorAll("tbody tr");
  for (const part of ["CI rule sync", "from 198.51.100.7", "198.51.100.0/24"]) assert.ok(textOf(rows[0]).includes(part), part);
  assert.equal(textOf(rows[0]).includes("Expired"), false);
  assert.equal(textOf(rows[0]).includes("Service account"), false);
  for (const part of ["edge-01", "Service account", "Never", "Expired", "Any address", "Created by root@example.com"]) assert.ok(textOf(rows[1]).includes(part), part);
  assert.deepEqual(a11yProblems(document), []);
});

test("API keys: a new key takes network ranges, one per line, and an expiry; a bad range is said before it is sent", async () => {
  let answer = refusal(400, { code: "invalid_resource", message: "'10.0.0.0/8x' is not a network range; write one like 198.51.100.0/24, 2001:db8::/32 or a single address", field: "allowed_cidrs" });
  const t = await open("apikeys.js", { listApiKeys: answers("api_keys"), createApiKey: (...args) => answer(...args) });
  await click(t.el, "Create API key");
  const d = dialog();
  type(fieldNamed(d, "name"), "edge");
  for (const bad of ["not-a-range", "198.51.100.0/33", "198.51.100.256", "2001:db8::/129", "1:2:3:4:5:6:7:8:9"]) {
    type(fieldNamed(d, "allowed_cidrs"), "198.51.100.0/24\n" + bad);
    await submit(d);
    assert.ok(errorUnder(d, "allowed_cidrs").includes(bad), bad);
  }
  assert.equal(t.calls("createApiKey").length, 0);
  type(fieldNamed(d, "allowed_cidrs"), " 198.51.100.0/24 \n\n2001:db8::/32\n203.0.113.9\n::ffff:198.51.100.7\n198.51.100.0/24");
  const expires = fieldNamed(d, "expires");
  assert.equal(fieldNamed(d, "expires_at").closest(".field").hidden, true);
  choose(expires, "date");
  assert.equal(fieldNamed(d, "expires_at").closest(".field").hidden, false);
  await submit(d);
  assert.ok(errorUnder(d, "expires_at"), "a date is asked for");
  type(fieldNamed(d, "expires_at"), "2020-01-01");
  await submit(d);
  assert.ok(errorUnder(d, "expires_at").includes("not passed"));
  type(fieldNamed(d, "expires_at"), "2999-06-30");
  assert.deepEqual(a11yProblems(document), []);
  await submit(d);
  assert.deepEqual(t.calls("createApiKey")[0].args, [{ name: "edge", expires_at: "2999-06-30T23:59:59Z", allowed_cidrs: ["198.51.100.0/24", "2001:db8::/32", "203.0.113.9", "::ffff:198.51.100.7"] }]);
  assert.ok(errorUnder(d, "allowed_cidrs").includes("is not a network range"), "the server's refusal lands under the ranges");

  answer = refusal(400, { code: "invalid_resource", message: "expires_at is in the past", field: "expires_at" });
  await submit(d);
  assert.equal(errorUnder(d, "expires_at"), "expires_at is in the past");
  answer = () => Promise.resolve(Object.assign({}, KEYS[0], { name: "edge", key: "tgk_00000000000000000000000000000001" }));
  choose(expires, "");
  await submit(d);
  assert.deepEqual(Object.keys(t.calls("createApiKey").at(-1).args[0]).sort(), ["allowed_cidrs", "name"], "Never sends no expiry");
  assert.ok(textOf(dialog()).includes("198.51.100.0/24"), "the ranges are shown with the key");
});

test("API keys: Not used for N days is sent to the server, kept in the URL and followed from it", async () => {
  const t = await open("apikeys.js", { listApiKeys: (query) => Promise.resolve({ items: query.unused_days ? [KEYS[1]] : KEYS, next: null }) });
  assert.equal(t.el.querySelectorAll("tbody tr").length, 2);
  choose(fieldNamed(t.el, "unused_days"), "90");
  await tick(8);
  assert.deepEqual(t.calls("listApiKeys").at(-1).args, [{ limit: 500, unused_days: 90 }]);
  assert.deepEqual(t.ctx.navigations.at(-1), { kind: "setQuery", patch: { unused_days: "90" }, push: false });
  assert.equal(t.el.querySelectorAll("tbody tr").length, 1);
  assert.ok(textOf(t.el).includes("1 key was not used in the last 90 days, or never."));
  assert.deepEqual(a11yProblems(document), []);

  // Opened from a link, and then the URL changes under the page.
  const linked = await open("apikeys.js", { listApiKeys: () => Promise.resolve({ items: [], next: null }) }, { query: { unused_days: "45" } });
  assert.deepEqual(linked.calls("listApiKeys")[0].args, [{ limit: 500, unused_days: 45 }]);
  assert.equal(fieldNamed(linked.el, "unused_days").value, "45");
  assert.ok(textOf(linked.el).includes("Every key was used in the last 45 days"));
  linked.view.update(Object.assign({}, linked.ctx, { query: {} }));
  await tick(8);
  assert.deepEqual(linked.calls("listApiKeys").at(-1).args, [{ limit: 500 }]);
  assert.ok(textOf(linked.el).includes("No API keys"));

  const refused = await open("apikeys.js", { listApiKeys: refusal(400, { code: "invalid_request", message: "unused_days must be a number of days from 0 to 36500.", field: "unused_days" }) }, { query: { unused_days: "30" } });
  assert.ok(textOf(refused.el).includes("unused_days must be a number of days from 0 to 36500."));
});

// --- Users: two-step sign-in -----------------------------------------------------------------

test("users: two-step sign-in is a column when the server sends it, and absent when it does not", async () => {
  const base = payload("users").items;
  const withMfa = [
    Object.assign({}, base[0], { mfa: { enabled: true, methods: ["totp"], enrolled_at: "2026-12-01T10:00:00.000000Z" } }),
    Object.assign({}, base[1], { mfa: { enabled: false, methods: [], enrolled_at: null } }),
    Object.assign({}, base[2], { auth: "sso", source: "sso", mfa: { enabled: false, methods: [], enrolled_at: null } }),
    Object.assign({}, base[0], { id: "usr_svc", username: "collector", name: "collector", display_name: "collector", type: "service", auth: "none", mfa: { enabled: false, methods: [], enrolled_at: null } }),
  ];
  const t = await open("users.js", { listUsers: () => Promise.resolve({ items: withMfa, next: null, total: 4 }), listRoles: answers("roles") });
  const heads = t.el.querySelectorAll("thead th").map((th) => textOf(th));
  assert.ok(heads.includes("Two-step sign-in"), heads.join(", "));
  const at = heads.indexOf("Two-step sign-in");
  const cell = (row) => t.el.querySelectorAll("tbody tr")[row].querySelectorAll("td")[at];
  assert.equal(textOf(cell(0)), "On");
  assert.ok(cell(0).querySelector("[title]").getAttribute("title").includes("an authenticator app, since"));
  assert.equal(textOf(cell(1)), "Off");
  assert.equal(textOf(cell(2)), "At the provider");
  assert.equal(textOf(cell(3)), "\u2013");
  const service = t.el.querySelectorAll("tbody tr")[3];
  assert.ok(textOf(service).includes("Service account"));
  assert.ok(textOf(service).includes("API keys"));
  assert.equal(buttonNamed(t.el, "Actions for collector"), null, "a service account is changed on its own page");
  assert.equal(buttonNamed(t.el, "Open the service account collector").getAttribute("href"), t.ctx.href("/settings/service-accounts"));
  assert.ok(textOf(t.el).includes("1 person signs in with a password and no second step"));
  assert.deepEqual(a11yProblems(document), []);

  // A caller with users:read alone gets the list without `mfa`.
  const reader = await open("users.js", { listUsers: answers("users"), listRoles: answers("roles") }, { me: ME.detection_engineer });
  assert.equal(reader.el.querySelectorAll("thead th").map((th) => textOf(th)).includes("Two-step sign-in"), false);
  assert.equal(textOf(reader.el).includes("no second step"), false);
});

// --- Single sign-on: claims to roles, verified email ----------------------------------------

test("single sign-on: claims mapped to roles are shown, edited row by row and sent as the server takes them", async () => {
  const stored = Object.assign({}, payload("sso_connections").items[0], {
    role_mappings: [
      { claim: "department", value: "security", roles: ["analyst"] },
      { claim: "clearance", value: 3, roles: ["reader", "analyst"] },
    ],
    require_verified_email: true,
    username_claim: "upn",
    link_local_users: true,
  });
  let answer = refusal(400, { code: "invalid_resource", message: "role_mappings[1].claim must be the name of a claim", field: "role_mappings" });
  const t = await open("sso.js", { listSsoConnections: () => Promise.resolve({ items: [stored], next: null }), listScimTokens: answers("scim_tokens_empty"), updateSsoConnection: (...args) => answer(...args) });
  const card = textOf(t.el.querySelector("li[data-sso]"));
  for (const part of ["department is security: analyst", "clearance is 3: reader, analyst", "Must be verified by the provider"]) assert.ok(card.includes(part), part);

  await click(t.el, "Edit " + stored.name);
  const d = dialog();
  const rows = () => d.querySelectorAll("[data-mapping]");
  assert.equal(rows().length, 2);
  assert.equal(fieldNamed(d, "require_verified_email").checked, true);
  assert.deepEqual(rows()[1].querySelectorAll("input").map((i) => i.value), ["clearance", "3", "reader, analyst"]);
  await click(d, "Add a mapping");
  assert.equal(rows().length, 3);
  assert.deepEqual(a11yProblems(document), []);
  const [claim, value, roles] = rows()[2].querySelectorAll("input");
  type(claim, "groups");
  type(value, "secops");
  await submit(d);
  assert.equal(t.calls("updateSsoConnection").length, 0, "a row without roles is not sent");
  assert.ok(mappingError(d).includes("role_mappings[2] needs a claim, a value and at least one role"));
  type(roles, "analyst, soc-emea");
  await click(d, "Remove mapping 1");
  assert.equal(rows().length, 2);
  fieldNamed(d, "require_verified_email").checked = false;
  await submit(d);
  const body = t.calls("updateSsoConnection")[0].args[1];
  assert.deepEqual(body.role_mappings, [
    { claim: "clearance", value: 3, roles: ["reader", "analyst"] },
    { claim: "groups", value: "secops", roles: ["analyst", "soc-emea"] },
  ]);
  assert.equal(body.require_verified_email, false);
  assert.equal(body.username_claim, "upn", "what the form does not show goes back as it came");
  assert.equal(body.link_local_users, true);
  assert.equal(body.version, stored.version);
  assert.equal("id" in body, false);
  assert.equal(mappingError(d), "role_mappings[1].claim must be the name of a claim");
  assert.equal(rows()[1].querySelectorAll("input")[0].getAttribute("aria-invalid"), "true", "the row and the part the server names are marked");
  assert.equal(rows()[0].querySelectorAll("input")[0].getAttribute("aria-invalid"), null);

  answer = answers("sso_update");
  await submit(d);
  assert.equal(dialog(), null);

  const reader = await open("sso.js", { listSsoConnections: () => Promise.resolve({ items: [stored], next: null }), listScimTokens: answers("scim_tokens_empty") }, { me: ME.detection_engineer });
  assert.equal(buttonNamed(reader.el, "Edit " + stored.name), null);
  assert.ok(textOf(reader.el).includes("department is security: analyst"));
});
