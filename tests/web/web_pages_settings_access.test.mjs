// pages/settings: Users, Roles and the role editor, API keys, single sign-on and SCIM,
// over the answers the server gave (tests/web/payloads/settings), for the roles that
// differ.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, deferred, fieldNamed, payload, rejects, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const load = (file) => import(join(WEB, "pages", "settings", file));
const overlays = () => document.getElementById("overlays");
const dialog = () => overlays().querySelectorAll('[role="dialog"]').at(-1) || null;
const toasts = () => textOf(document.getElementById("toasts"));

async function open(file, api, options) {
  resetPage(document);
  const o = options || {};
  const module = await load(file);
  const ctx = await makeCtx({ api, me: o.me || ME.admin, query: o.query || {}, params: o.params || {}, path: "/settings" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(8);
  return { ctx, el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

const click = async (root, name) => {
  const b = buttonNamed(root, name);
  assert.ok(b, "a control named " + name);
  fire(b, "click");
  await tick(8);
};
// A person's actions are behind one menu: open it, then choose.
const menuItems = () => document.getElementById("overlays").querySelectorAll('[role="menuitem"]');
const openActions = async (root, username) => {
  await click(root, "Actions for " + username);
  return menuItems().map((item) => textOf(item.querySelector(".grow")));
};
const choose = async (root, username, label) => {
  await openActions(root, username);
  const item = menuItems().find((entry) => textOf(entry.querySelector(".grow")) === label);
  assert.ok(item, label + " in the actions of " + username);
  fire(item, "click");
  await tick(8);
};
const errorUnder = (root, name) => textOf(fieldNamed(root, name).closest(".field").querySelector(".field-error"));

// --- Users ----------------------------------------------------------------------------

const USERS = { listUsers: answers("users"), listRoles: answers("roles") };

test("users: loading, then everyone with roles and status; an admin can act", async () => {
  const wait = deferred();
  const t = await open("users.js", { listUsers: () => wait.promise, listRoles: answers("roles") });
  assert.ok(t.el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  wait.resolve(payload("users"));
  await tick(8);
  const users = payload("users").items;
  assert.ok(t.el.querySelector(".settings-user-name"));
  assert.ok(t.el.querySelector(".settings-user-status"));
  assert.equal(t.el.querySelector(".table-wrap").style.getPropertyValue("--table-row-h"), "56px");
  assert.equal(t.el.querySelectorAll("tbody tr").length, users.length);
  const text = textOf(t.el);
  for (const part of ["Ann Analyst", "ann@example.com", "analyst", "Invited, has not signed in", "Active"]) assert.ok(text.includes(part), part);
  assert.ok(buttonNamed(t.el, "Invite a user"));
  assert.deepEqual(await openActions(t.el, "ann@example.com"), ["Change roles", "Deactivate", "End sessions", "Reset two-step sign-in"]);
  fire(document.body, "keydown", { key: "Escape" });
  assert.deepEqual(a11yProblems(document), []);
});

test("users: a role with users:read only sees the list without actions", async () => {
  const t = await open("users.js", USERS, { me: ME.detection_engineer });
  assert.equal(t.el.querySelectorAll("tbody tr").length, payload("users").items.length);
  assert.equal(buttonNamed(t.el, "Invite a user"), null);
  assert.equal(buttonNamed(t.el, "Actions for ann@example.com"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("users: invite sends email and roles, keeps input on a rejected field, and reloads", async () => {
  let fail = true;
  const t = await open("users.js", Object.assign({}, USERS, { createUser: () => (fail ? rejects("error_user_duplicate")() : answers("user_invite")()) }));
  await click(t.el, "Invite a user");
  const d = dialog();
  assert.deepEqual(a11yProblems(document), []);
  fire(d.querySelector("form"), "submit");
  await tick(5);
  assert.equal(t.calls("createUser").length, 0, "an empty form is not sent");
  type(fieldNamed(d, "email"), "ann@example.com");
  type(fieldNamed(d, "name"), "Ann Again");
  const analyst = fieldNamed(d, "role:analyst");
  analyst.checked = true;
  fire(d.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("createUser")[0].args[0], { username: "ann@example.com", email: "ann@example.com", roles: ["analyst", "reader"], name: "Ann Again" });
  assert.ok(errorUnder(d, "email").length > 5, "a taken address is said under Email");
  assert.equal(fieldNamed(d, "name").value, "Ann Again");
  assert.deepEqual(a11yProblems(document), []);
  fail = false;
  type(fieldNamed(d, "email"), "new@example.com");
  fire(d.querySelector("form"), "submit");
  await tick(8);
  assert.equal(dialog(), null);
  assert.ok(toasts().includes("Invited new@example.com"));
  assert.equal(t.calls("listUsers").length, 2, "the list reloads");
});

test("users: change roles and deactivate; the last admin and yourself are refused in words", async () => {
  const users = payload("users").items;
  const ann = users.find((u) => u.username === "ann@example.com");
  const root = users.find((u) => u.username === "root@example.com");
  const t = await open("users.js", Object.assign({}, USERS, { updateUser: (id, body) => (id === root.id ? (body.roles ? rejects("error_user_last_admin")() : rejects("error_user_self")()) : answers("user_update")()) }));
  await choose(t.el, "root@example.com", "Change roles");
  const admin = fieldNamed(dialog(), "role:admin");
  assert.equal(admin.checked, true);
  admin.checked = false;
  fieldNamed(dialog(), "role:reader").checked = true;
  await click(dialog(), "Save roles");
  assert.ok(textOf(dialog()).includes("is the only administrator"));
  assert.deepEqual(a11yProblems(document), []);
  await click(dialog(), "Cancel");

  await choose(t.el, "ann@example.com", "Change roles");
  fieldNamed(dialog(), "role:reader").checked = true;
  await click(dialog(), "Save roles");
  assert.deepEqual(t.calls("updateUser").at(-1).args, [ann.id, { roles: ["analyst", "reader"] }]);
  assert.ok(toasts().includes("Roles of ann@example.com saved"));

  await choose(t.el, "ann@example.com", "Deactivate");
  assert.ok(textOf(dialog()).includes("signed out at once"));
  assert.deepEqual(a11yProblems(document), []);
  await click(dialog(), "Deactivate");
  assert.deepEqual(t.calls("updateUser").at(-1).args, [ann.id, { active: false }]);
  await choose(t.el, "root@example.com", "Deactivate");
  await click(dialog(), "Deactivate");
  assert.ok(toasts().includes("Could not deactivate root@example.com"));
});

test("users: failure and server-side refusal", async () => {
  const broken = await open("users.js", { listUsers: () => Promise.reject(Object.assign(new Error("The store is not reachable."), { status: 503, code: "unavailable" })), listRoles: answers("roles") });
  assert.ok(textOf(broken.el.querySelector(".error-panel")).includes("Could not load users"));
  assert.ok(buttonNamed(broken.el, "Retry"));
  const denied = await open("users.js", { listUsers: rejects("error_forbidden"), listRoles: answers("roles") });
  assert.ok(denied.el.querySelector('[data-state="forbidden"]'));
  assert.deepEqual(a11yProblems(document), []);
});

// --- Roles ----------------------------------------------------------------------------

const ROLE_API = { listRoles: answers("roles"), getPermissions: answers("permissions") };

test("roles: every role with a one-line summary; built-in roles cannot be deleted", async () => {
  const t = await open("roles.js", ROLE_API);
  const cards = t.el.querySelectorAll("li[data-role]");
  assert.equal(cards.length, payload("roles").items.length);
  const contractor = t.el.querySelector('li[data-role="contractor"]');
  assert.ok(textOf(contractor).includes("Custom"));
  assert.ok(textOf(contractor).includes("Read-only; indexes aws-*; with a restriction filter; 2 masked fields."));
  assert.ok(buttonNamed(contractor, "Delete the role contractor"));
  const admin = t.el.querySelector('li[data-role="admin"]');
  assert.ok(textOf(admin).includes("Built in"));
  assert.ok(textOf(admin).includes("Everything; all indexes."));
  assert.equal(buttonNamed(admin, "Delete the role admin"), null);
  assert.equal(buttonNamed(admin, "View the role admin").getAttribute("href"), "#/settings/roles/admin");
  assert.equal(buttonNamed(t.el, "New role").getAttribute("href"), "#/settings/roles/new");
  assert.deepEqual(a11yProblems(document), []);
});

test("roles: delete needs the name typed; a role in use is refused in the dialog", async () => {
  const t = await open("roles.js", Object.assign({}, ROLE_API, { deleteRole: rejects("error_role_in_use") }));
  await click(t.el, "Delete the role contractor");
  const d = dialog();
  assert.equal(buttonNamed(d, "Delete").disabled, true);
  type(d.querySelector("input"), "contractor");
  fire(d.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("deleteRole")[0].args, ["contractor"]);
  assert.ok(textOf(d).includes(payload("error_role_in_use").body.error.message.slice(0, 30)));
  assert.deepEqual(a11yProblems(document), []);
});

test("role editor: the matrix, the data scope and the plain-words panel that follows every change", async () => {
  const t = await open("role_edit.js", { getRole: answers("role"), getPermissions: answers("permissions"), updateRole: answers("role_update") }, { params: { id: "contractor" } });
  const boxes = t.el.querySelectorAll('.settings-matrix input[type="checkbox"]');
  assert.equal(boxes.length, payload("permissions").items.length);
  assert.deepEqual(boxes.filter((b) => b.checked).map((b) => b.getAttribute("name")).sort(), ["perm:alerts:read", "perm:cases:read", "perm:entities:read", "perm:query:run"]);
  assert.equal(fieldNamed(t.el, "indexes").value, "aws-*");
  assert.equal(fieldNamed(t.el, "restriction_filter").value, "cloud.account.id=111122223333");
  assert.equal(fieldNamed(t.el, "name").readOnly, true, "a role keeps its name");
  const words = () => textOf(t.el.querySelector(".settings-words"));
  assert.ok(words().includes("Sees events only in the indexes matching aws-*"));
  assert.ok(words().includes("only the events that match cloud.account.id=111122223333"));
  assert.ok(words().includes("userIdentity.accessKeyId and *.email are hidden"));
  assert.ok(textOf(t.el.querySelector('[data-words="cannot"]')).includes("Dashboards: read and write"));
  assert.deepEqual(a11yProblems(document), []);

  const dash = boxes.find((b) => b.getAttribute("aria-label") === "Dashboards: read");
  dash.checked = true;
  fire(dash, "change");
  assert.ok(textOf(t.el.querySelector('[data-words="can"]')).includes("Dashboards: read"));
  assert.ok(textOf(t.el.querySelector('[data-words="cannot"]')).includes("Dashboards: write"));
  type(fieldNamed(t.el, "restriction_filter"), "");
  assert.ok(words().includes("No restriction filter: it sees every event in those indexes."));
  type(fieldNamed(t.el, "indexes"), "aws-*\nokta-*");
  assert.ok(words().includes("aws-* and okta-*"));

  await click(t.el, "Save role");
  const [id, body] = t.calls("updateRole")[0].args;
  assert.equal(id, "contractor");
  assert.deepEqual(body.permissions.sort(), ["alerts:read", "cases:read", "dashboards:read", "entities:read", "query:run"]);
  assert.deepEqual(body.data_scope, { indexes: ["aws-*", "okta-*"], restriction_filter: null, masked_fields: ["userIdentity.accessKeyId", "*.email"] });
  assert.equal(body.version, 1);
  assert.deepEqual(t.ctx.navigations.at(-1), { kind: "navigate", path: "/settings/roles", query: {} });
});

test("role editor: a built-in role is read-only with the way to copy it; a new role is created; bad fields are named", async () => {
  const builtin = await open("role_edit.js", { getRole: answers("role_builtin"), getPermissions: answers("permissions") }, { params: { id: "analyst" } });
  assert.ok(textOf(builtin.el).includes("This is a built-in role and cannot be changed."));
  assert.ok(builtin.el.querySelectorAll('.settings-matrix input[type="checkbox"]').every((b) => b.disabled));
  assert.equal(buttonNamed(builtin.el, "Save role"), null);
  assert.equal(buttonNamed(builtin.el, "Duplicate").getAttribute("href"), "#/settings/roles/new?from=analyst");
  assert.deepEqual(a11yProblems(document), []);

  let answer = rejects("error_role_filter");
  const fresh = await open("role_edit.js", { getPermissions: answers("permissions"), createRole: () => answer() }, { params: { id: "new" } });
  assert.equal(fresh.calls("getRole").length, 0);
  await click(fresh.el, "Create role");
  assert.equal(errorUnder(fresh.el, "name"), "Give the role a name.");
  type(fieldNamed(fresh.el, "name"), "tier-1");
  type(fieldNamed(fresh.el, "restriction_filter"), "team=((");
  await click(fresh.el, "Create role");
  assert.ok(errorUnder(fresh.el, "restriction_filter").length > 5, "the bad filter is said under the filter");
  assert.equal(fieldNamed(fresh.el, "restriction_filter").value, "team=((");
  assert.deepEqual(a11yProblems(document), []);
  answer = rejects("error_role_duplicate");
  await click(fresh.el, "Create role");
  assert.ok(errorUnder(fresh.el, "name").length > 5, "a taken name is said under Name");
  answer = answers("role_create");
  await click(fresh.el, "Create role");
  assert.ok(toasts().includes("Created the role contractor"));

  const copy = await open("role_edit.js", { getRole: answers("role_builtin"), getPermissions: answers("permissions") }, { params: { id: "new" }, query: { from: "analyst" } });
  assert.deepEqual(copy.calls("getRole")[0].args, ["analyst"]);
  assert.equal(fieldNamed(copy.el, "name").value, "analyst-copy");
  assert.ok(copy.el.querySelectorAll('.settings-matrix input[type="checkbox"]').filter((b) => b.checked).length > 5);
  assert.ok(buttonNamed(copy.el, "Create role"));

  const reader = await open("role_edit.js", { getRole: answers("role"), getPermissions: answers("permissions") }, { params: { id: "contractor" }, me: ME.detection_engineer });
  assert.ok(textOf(reader.el).includes("Your role can view roles and cannot change them."));
  assert.equal(buttonNamed(reader.el, "Save role"), null);
});

// --- API keys ---------------------------------------------------------------------------

test("API keys: the list never shows a key; create shows it once with a copy button", async () => {
  const t = await open("apikeys.js", { listApiKeys: answers("api_keys"), createApiKey: answers("api_key_create") });
  const keys = payload("api_keys").items;
  assert.equal(t.el.querySelectorAll("tbody tr").length, keys.length);
  assert.ok(textOf(t.el).includes("tgk_5ddc\u2026"));
  assert.equal(/tgk_[0-9a-f]{20,}/.test(textOf(t.el)), false);
  assert.ok(buttonNamed(t.el, "Revoke the key CI rule sync"));
  assert.deepEqual(a11yProblems(document), []);

  await click(t.el, "Create API key");
  type(fieldNamed(dialog(), "name"), "CI rule sync");
  assert.deepEqual(a11yProblems(document), []);
  fire(dialog().querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("createApiKey")[0].args[0], { name: "CI rule sync", expires_in_days: 90 });
  const shown = dialog();
  const made = payload("api_key_create");
  assert.ok(textOf(shown).includes(made.key), "the key is shown");
  assert.ok(textOf(shown).includes("This is the only time the key is shown."));
  assert.ok(buttonNamed(shown, "Copy API key"));
  assert.equal(buttonNamed(shown, "Close"), null, "it cannot be dismissed by accident");
  assert.deepEqual(a11yProblems(document), []);
  await click(shown, "I have copied it");
  assert.equal(dialog(), null);
  assert.equal(t.calls("listApiKeys").length, 2);
  assert.equal(textOf(document.body).includes(made.key), false, "and nowhere after");
});

test("API keys: errors are named, revoke confirms, and a role without keys:read sees its own", async () => {
  const t = await open("apikeys.js", { listApiKeys: answers("api_keys"), createApiKey: rejects("error_api_key_name"), deleteApiKey: answers("api_key_delete") });
  await click(t.el, "Create API key");
  type(fieldNamed(dialog(), "name"), "x");
  fire(dialog().querySelector("form"), "submit");
  await tick(8);
  assert.ok(errorUnder(dialog(), "name").includes("name"));
  await click(dialog(), "Cancel");
  await click(t.el, "Revoke the key CI rule sync");
  assert.ok(textOf(dialog()).includes("stops working at once"));
  await click(dialog(), "Revoke");
  assert.deepEqual(t.calls("deleteApiKey")[0].args, [payload("api_keys").items[0].id]);
  assert.ok(toasts().includes("Revoked the key CI rule sync"));

  const own = await open("apikeys.js", { listApiKeys: answers("api_keys_own") }, { me: Object.assign({}, ME.analyst, { permissions: ME.analyst.permissions.concat(["keys:manage"]) }) });
  assert.ok(textOf(own.el).includes("You see the keys you own."));
  assert.equal(own.el.querySelectorAll("tbody tr").length, payload("api_keys_own").items.length);
  // A key someone else made says who (the server's `created_by_other` and the name it
  // sends: src/trailgrep/auth/apikeys.py `attribution`); a key its owner made says nothing.
  const first = payload("api_keys").items[0];
  const made = [
    Object.assign({}, first, { id: "key_a", name: "collector", owner: "svc-collector", created_by_id: "usr_1", created_by_name: "root@example.com", created_by_other: true, created_by_note: "created by root@example.com" }),
    Object.assign({}, first, { id: "key_b", name: "laptop", created_by_id: "usr_1", created_by_name: "root@example.com", created_by_other: false, created_by_note: null }),
  ];
  const by = await open("apikeys.js", { listApiKeys: async () => ({ items: made, next: null, total: 2 }) });
  const rows = by.el.querySelectorAll("tbody tr");
  assert.ok(textOf(rows[0]).includes("svc-collectorCreated by root@example.com"), textOf(rows[0]));
  assert.equal(textOf(rows[1]).includes("Created by"), false);
  assert.deepEqual(a11yProblems(document), []);
  const empty = await open("apikeys.js", { listApiKeys: answers("api_keys_reader") });
  assert.ok(textOf(empty.el).includes("No API keys"));
  assert.ok(buttonNamed(empty.el.querySelector(".empty"), "Create API key"));
  assert.deepEqual(a11yProblems(document), []);
});

// --- Single sign-on and SCIM --------------------------------------------------------------

const SSO = { listSsoConnections: answers("sso_connections"), listScimTokens: answers("scim_tokens") };

test("single sign-on: what is set up in words; the secret is never shown", async () => {
  const t = await open("sso.js", SSO);
  const card = t.el.querySelector("li[data-sso]");
  const text = textOf(card);
  for (const part of ["Okta", "Enabled", "https://example.okta.com", "Addresses at example.com", "Created at first sign-in with the roles reader", "security gets analyst"]) assert.ok(text.includes(part), part);
  assert.equal(text.includes("********"), false);
  assert.ok(text.includes("(hidden)"));
  assert.ok(textOf(t.el.querySelector("li[data-scim]")).includes("Okta provisioning"));
  assert.deepEqual(a11yProblems(document), []);
});

test("single sign-on: edit keeps the stored secret, sends the mapping, and names a bad field", async () => {
  let answer = rejects("error_sso_issuer");
  const t = await open("sso.js", Object.assign({}, SSO, { updateSsoConnection: () => answer() }));
  await click(t.el, "Edit Okta");
  const d = dialog();
  assert.equal(fieldNamed(d, "issuer").value, "https://example.okta.com");
  assert.equal(fieldNamed(d, "group_role_map").value, "detection = detection_engineer\nsecurity = analyst");
  assert.deepEqual(a11yProblems(document), []);
  type(fieldNamed(d, "issuer"), "http://example.okta.com");
  fire(d.querySelector("form"), "submit");
  await tick(8);
  assert.equal(errorUnder(d, "issuer"), "issuer must be an https URL");
  assert.equal(fieldNamed(d, "issuer").value, "http://example.okta.com");
  answer = answers("sso_update");
  type(fieldNamed(d, "issuer"), "https://example.okta.com");
  fire(d.querySelector("form"), "submit");
  await tick(8);
  const [id, body] = t.calls("updateSsoConnection").at(-1).args;
  assert.equal(id, payload("sso_connections").items[0].id);
  assert.deepEqual(body.client_secret, payload("sso_connections").items[0].client_secret, "the marker goes back untouched, so the server keeps the secret");
  assert.deepEqual(body.group_role_map, { detection: ["detection_engineer"], security: ["analyst"] });
  assert.deepEqual(body.allowed_domains, ["example.com"]);
  assert.equal(body.type, "oidc");
  assert.equal(dialog(), null);
});

test("SCIM: a token is shown once with the base URL; revoke confirms", async () => {
  const t = await open("sso.js", Object.assign({}, SSO, { createScimToken: answers("scim_token_create"), deleteScimToken: answers("scim_token_delete") }));
  await click(t.el, "Create a SCIM token");
  type(fieldNamed(dialog(), "name"), "Okta provisioning");
  fire(dialog().querySelector("form"), "submit");
  await tick(8);
  const made = payload("scim_token_create");
  assert.ok(textOf(dialog()).includes(made.token));
  assert.ok(textOf(dialog()).includes(made.base_url));
  assert.ok(buttonNamed(dialog(), "Copy SCIM token"));
  assert.deepEqual(a11yProblems(document), []);
  await click(dialog(), "I have copied it");
  await click(t.el, "Revoke Okta provisioning");
  await click(dialog(), "Revoke");
  assert.deepEqual(t.calls("deleteScimToken")[0].args, [payload("scim_tokens").items[0].id]);
});

test("single sign-on: empty, and read-only for a role without settings:write", async () => {
  const empty = await open("sso.js", { listSsoConnections: answers("sso_connections_empty"), listScimTokens: answers("scim_tokens_empty") });
  assert.ok(textOf(empty.el).includes("Single sign-on is not set up"));
  assert.ok(textOf(empty.el).includes("No SCIM token"));
  assert.ok(buttonNamed(empty.el.querySelector(".empty"), "Add a connection"));
  assert.deepEqual(a11yProblems(document), []);
  const viewer = await open("sso.js", SSO, { me: ME.detection_engineer });
  assert.ok(textOf(viewer.el).includes("Your role can view these settings and cannot change them."));
  for (const name of ["Edit Okta", "Delete Okta", "Add a connection", "Create a SCIM token", "Revoke Okta provisioning"]) assert.equal(buttonNamed(viewer.el, name), null, name);
  assert.deepEqual(a11yProblems(document), []);
});

test("users: end a person's sessions and reset a lost second step from the row's menu", async () => {
  const ann = payload("users").items.find((u) => u.username === "ann@example.com");
  const t = await open(
    "users.js",
    Object.assign({}, USERS, {
      endUserSessions: async () => ({ revoked: 2, user_id: ann.id }),
      resetUserMfa: async () => ({ reset: true, user_id: ann.id, mfa: { enabled: false, required: true } }),
    }),
  );
  await choose(t.el, "ann@example.com", "End sessions");
  assert.ok(textOf(dialog()).includes("signed out everywhere"));
  assert.deepEqual(a11yProblems(document), []);
  await click(dialog(), "End sessions");
  assert.deepEqual(t.calls("endUserSessions").at(-1).args, [ann.id]);
  assert.ok(toasts().includes("Ended 2 sessions of ann@example.com"));

  await choose(t.el, "ann@example.com", "Reset two-step sign-in");
  assert.ok(textOf(dialog()).includes("authenticator and recovery codes are removed"));
  assert.deepEqual(a11yProblems(document), []);
  type(fieldNamed(dialog(), "reason"), "lost phone");
  fire(dialog().querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("resetUserMfa").at(-1).args, [ann.id, { reason: "lost phone" }], "only the reason is sent, and only when given");
  assert.ok(toasts().includes("Two-step sign-in of ann@example.com was reset"));
  assert.equal(dialog(), null);
});
