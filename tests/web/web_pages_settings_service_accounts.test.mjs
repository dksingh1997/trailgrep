// pages/settings/service_accounts.js: the accounts, creating and changing one, turning
// one off, deleting one, and its keys. The payloads are built here in the shape the
// server answers (src/trailgrep/auth/serviceaccounts.py `view`, src/trailgrep/auth/apikeys.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, fieldNamed, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const overlays = () => document.getElementById("overlays");
const dialog = () => overlays().querySelectorAll('[role="dialog"]').at(-1) || null;
const toasts = () => textOf(document.getElementById("toasts"));
const errorUnder = (root, name) => textOf(fieldNamed(root, name).closest(".field").querySelector(".field-error"));
const refusal = (status, error) => () => Promise.reject(Object.assign(new Error(error.message), error, { status }));

function account(over) {
  return Object.assign(
    {
      id: "usr_01svc0collector",
      name: "collector",
      description: "Pushes firewall events from the edge",
      roles: ["ingest"],
      scope: null,
      enabled: true,
      created_by: "root@example.com",
      created_by_id: "usr_01makqwh80web2xg23y7ckr6ad",
      created_at: "2026-12-20T10:00:00.000000Z",
      updated_at: "2026-12-20T10:00:00.000000Z",
      version: 3,
      last_used_at: "2026-12-24T09:00:00.000000Z",
      last_used_from: "198.51.100.7",
      key_count: 2,
      permissions: ["health:read", "ingest:write"],
      data_scope: { indexes: [], restriction_filters: [], masked_fields: [], uniform: true, grants: [] },
    },
    over || {},
  );
}

const SCOPED = account({ id: "usr_01svc0reports", name: "ci-reports", description: "", roles: ["reader", "analyst"], scope: { indexes: ["aws-*"], restriction_filter: 'env="prod"', masked_fields: ["user.email"] }, enabled: false, version: 1, last_used_at: null, last_used_from: null, key_count: 0 });

function keyOf(over) {
  return Object.assign(
    {
      id: "key_01edge",
      name: "edge-01",
      prefix: "tgk_ab12",
      roles: ["ingest"],
      user_id: "usr_01svc0collector",
      owner: "collector",
      created_by: "root@example.com",
      created_at: "2026-12-20T10:05:00.000000Z",
      last_used_at: "2026-12-24T09:00:00.000000Z",
      last_used_ip: "198.51.100.7",
      expires_at: "2999-03-24T10:00:00.000000Z",
      created_by_id: "usr_01makqwh80web2xg23y7ckr6ad",
      created_by_name: "root@example.com",
      created_by_other: true,
      created_by_note: "created by root@example.com",
      last_used_from: "198.51.100.7",
      allowed_cidrs: ["198.51.100.0/24"],
      expired: false,
      service_account: true,
    },
    over || {},
  );
}

const LIST = () => Promise.resolve({ items: [account(), SCOPED], next: null, total: 2 });
const BASE = { listServiceAccounts: LIST, listRoles: answers("roles") };

async function open(api, options) {
  resetPage(document);
  const o = options || {};
  const module = await import(join(WEB, "pages", "settings", "service_accounts.js"));
  const ctx = await makeCtx({ api: Object.assign({}, BASE, api), me: o.me || ME.admin, path: "/settings/service-accounts" });
  const el = module.render(ctx);
  document.getElementById("app").appendChild(el);
  await tick(8);
  return { ctx, el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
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
const menuItems = () => overlays().querySelectorAll('[role="menuitem"]');
// The actions of an account are behind one menu: open it, read it, close it again.
const actionsOf = async (root, name) => {
  await click(root, "Actions for " + name);
  const labels = menuItems().map((item) => textOf(item.querySelector(".grow")));
  await click(root, "Actions for " + name);
  return labels;
};
const choose = async (root, name, label) => {
  await click(root, "Actions for " + name);
  const item = menuItems().filter((entry) => textOf(entry.querySelector(".grow")) === label).at(-1);
  assert.ok(item, label + " in the actions of " + name);
  fire(item, "click");
  await tick(8);
};
const tick_ = (root, name, on) => {
  const box = fieldNamed(root, name);
  box.checked = on;
  fire(box, "change");
};

test("service accounts: each with its roles, what it can see, its state, its keys and when it was last used", async () => {
  const t = await open({});
  assert.deepEqual(t.calls("listServiceAccounts")[0].args, [{ limit: 500 }]);
  const rows = t.el.querySelectorAll("tbody tr");
  assert.equal(rows.length, 2);
  for (const part of ["collector", "Pushes firewall events from the edge", "ingest", "As its roles allow", "Enabled", "from 198.51.100.7"]) assert.ok(textOf(rows[0]).includes(part), part);
  for (const part of ["ci-reports", "Narrower", "Only the indexes aws-*", 'only events where env="prod"', "1 more field masked: user.email", "Disabled", "Never"]) assert.ok(textOf(rows[1]).includes(part), part);
  assert.deepEqual(await actionsOf(t.el, "collector"), ["Keys", "Details", "Change", "Disable", "Delete"]);
  assert.deepEqual(a11yProblems(document), []);
  await choose(t.el, "ci-reports", "Details");
  assert.ok(textOf(dialog()).includes("reader, analyst"));
  assert.deepEqual(a11yProblems(document), []);

  const empty = await open({ listServiceAccounts: () => Promise.resolve({ items: [], next: null, total: 0 }) });
  assert.ok(textOf(empty.el).includes("No service account yet"));
  assert.ok(textOf(empty.el).includes("It never signs in."));
  assert.ok(buttonNamed(empty.el.querySelector(".empty"), "Create a service account"));
  const failed = await open({ listServiceAccounts: refusal(500, { code: "server_error", message: "The store did not answer." }) });
  assert.ok(textOf(failed.el).includes("The store did not answer."));
  assert.ok(buttonNamed(failed.el, "Retry"));
});

test("service accounts: create with roles and a narrower scope; each refusal is said where it belongs", async () => {
  let answer = refusal(400, { code: "invalid_resource", message: "indexes must be a list of index names or patterns", field: "scope.indexes" });
  const made = account({ id: "usr_01svc0new", name: "ci-rules", description: "Ships rules", roles: ["detection_engineer"], scope: { indexes: ["aws-*"], masked_fields: ["user.email"] }, key_count: 0, version: 1 });
  const t = await open({ createServiceAccount: (...args) => answer(...args), listServiceAccountKeys: () => Promise.resolve({ items: [], next: null }) });
  await click(t.el, "Create a service account");
  const d = dialog();
  assert.equal(document.activeElement, fieldNamed(d, "name"), "focus goes to the first field");
  assert.equal(fieldNamed(d, "indexes").closest(".field").hidden, true, "the scope is asked for only when wanted");
  type(fieldNamed(d, "name"), "ci-rules");
  type(fieldNamed(d, "description"), "Ships rules");
  await submit(d);
  assert.equal(t.calls("createServiceAccount").length, 0);
  assert.ok(textOf(d).includes("Choose at least one role."));
  tick_(d, "roles:detection_engineer", true);
  tick_(d, "narrow", true);
  assert.equal(fieldNamed(d, "indexes").closest(".field").hidden, false);
  type(fieldNamed(d, "indexes"), "aws-*");
  type(fieldNamed(d, "masked_fields"), "user.email");
  assert.deepEqual(a11yProblems(document), []);
  await submit(d);
  assert.deepEqual(t.calls("createServiceAccount")[0].args, [{ roles: ["detection_engineer"], name: "ci-rules", description: "Ships rules", scope: { indexes: ["aws-*"], masked_fields: ["user.email"] } }]);
  assert.equal(errorUnder(d, "indexes"), "indexes must be a list of index names or patterns");

  answer = refusal(409, { code: "duplicate", message: "A service account or a user named ci-rules exists already." });
  await submit(d);
  assert.equal(errorUnder(d, "name"), "A service account or a user named ci-rules exists already.");

  answer = refusal(403, { code: "grant_exceeds_own_rights", message: "The role detection_engineer gives rules:promote, which you do not hold." });
  await submit(d);
  assert.ok(textOf(d).includes("The role detection_engineer gives rules:promote, which you do not hold."));
  assert.ok(textOf(d).includes("You can give an account only roles and data that you hold yourself."));

  answer = () => Promise.resolve(made);
  await submit(d);
  assert.ok(toasts().includes("Created the service account ci-rules"));
  assert.ok(textOf(dialog()).includes("Keys of ci-rules"), "a new account is offered its first key");
  assert.ok(textOf(dialog()).includes("No key yet"));
  assert.equal(t.calls("listServiceAccounts").length, 2);
});

test("service accounts: a change replaces the account and carries its version; a stale version is explained", async () => {
  let answer = refusal(409, { code: "version_conflict", message: "The service account was changed since version 1; it is now at version 2." });
  const t = await open({ updateServiceAccount: (...args) => answer(...args) });
  await choose(t.el, "ci-reports", "Change");
  const d = dialog();
  assert.equal(fieldNamed(d, "name"), null, "the name cannot change");
  assert.ok(textOf(d).includes("The name, ci-reports, cannot change"));
  assert.equal(fieldNamed(d, "indexes").value, "aws-*");
  assert.equal(fieldNamed(d, "restriction_filter").value, 'env="prod"');
  assert.equal(fieldNamed(d, "enabled").checked, false);
  tick_(d, "roles:analyst", false);
  type(fieldNamed(d, "description"), "Nightly reports");
  tick_(d, "enabled", true);
  await submit(d);
  assert.deepEqual(t.calls("updateServiceAccount")[0].args, ["usr_01svc0reports", { roles: ["reader"], description: "Nightly reports", scope: { indexes: ["aws-*"], restriction_filter: 'env="prod"', masked_fields: ["user.email"] }, enabled: true, version: 1 }]);
  assert.ok(textOf(d).includes("it is now at version 2"));
  assert.ok(textOf(d).includes("Someone else changed this account while you had it open."));
  answer = () => Promise.resolve(Object.assign({}, SCOPED, { version: 2 }));
  tick_(d, "narrow", false);
  await submit(d);
  assert.equal("scope" in t.calls("updateServiceAccount")[1].args[1], false, "unticking the narrower scope clears it");
  assert.equal(dialog(), null);
  assert.ok(toasts().includes("Saved ci-reports"));
});

test("service accounts: disabling confirms in words and keeps the rest; deleting needs the name typed", async () => {
  const t = await open({ updateServiceAccount: () => Promise.resolve(account({ enabled: false })), deleteServiceAccount: () => Promise.resolve({ deleted: true, id: "usr_01svc0collector" }) });
  await choose(t.el, "collector", "Disable");
  assert.ok(textOf(dialog()).includes("Every key of the account is refused at once"));
  await click(dialog(), "Disable");
  assert.deepEqual(t.calls("updateServiceAccount")[0].args, ["usr_01svc0collector", { roles: ["ingest"], enabled: false, version: 3, description: "Pushes firewall events from the edge" }]);
  assert.ok(toasts().includes("Disabled collector"));
  assert.deepEqual(await actionsOf(t.el, "ci-reports"), ["Keys", "Details", "Change", "Enable", "Delete"]);

  await choose(t.el, "collector", "Delete");
  const d = dialog();
  assert.ok(textOf(d).includes("its 2 keys"));
  assert.equal(buttonNamed(d, "Delete").disabled, true);
  type(d.querySelector("input"), "collector");
  await submit(d);
  assert.deepEqual(t.calls("deleteServiceAccount")[0].args, ["usr_01svc0collector"]);
  assert.ok(toasts().includes("Deleted the service account collector"));
});

test("service account keys: listed with who made them and where they were used; a new key is shown once", async () => {
  const made = keyOf({ id: "key_01new", name: "edge-02", prefix: "tgk_cd34", last_used_at: null, last_used_ip: null, last_used_from: null, allowed_cidrs: ["203.0.113.0/24", "2001:db8::/32"], key: "tgk_cd34000000000000000000000000ffff" });
  const t = await open({ listServiceAccountKeys: () => Promise.resolve({ items: [keyOf(), keyOf({ id: "key_01old", name: "old-host", expires_at: "2026-01-01T00:00:00.000000Z", expired: true, allowed_cidrs: [] })], next: null }), createServiceAccountKey: () => Promise.resolve(made), revokeServiceAccountKey: () => Promise.resolve({ deleted: true, id: "key_01edge" }) });
  await choose(t.el, "collector", "Keys");
  const keys = dialog();
  assert.deepEqual(t.calls("listServiceAccountKeys")[0].args, ["usr_01svc0collector"]);
  const rows = keys.querySelectorAll("tbody tr");
  assert.equal(rows.length, 2);
  for (const part of ["edge-01", "tgk_ab12\u2026", "by root@example.com", "from 198.51.100.7", "198.51.100.0/24"]) assert.ok(textOf(rows[0]).includes(part), part);
  for (const part of ["old-host", "Expired", "Any address"]) assert.ok(textOf(rows[1]).includes(part), part);
  assert.deepEqual(a11yProblems(document), []);

  await click(keys, "Create a key");
  const d = dialog();
  type(fieldNamed(d, "name"), "edge-02");
  type(fieldNamed(d, "allowed_cidrs"), "203.0.113.0/24\n300.1.1.1/24");
  await submit(d);
  assert.equal(t.calls("createServiceAccountKey").length, 0, "a bad range is caught before it is sent");
  assert.ok(errorUnder(d, "allowed_cidrs").includes("300.1.1.1/24 is not a network range"));
  type(fieldNamed(d, "allowed_cidrs"), "203.0.113.0/24\n2001:db8::/32");
  await submit(d);
  assert.deepEqual(t.calls("createServiceAccountKey")[0].args, ["usr_01svc0collector", { name: "edge-02", expires_in_days: 90, allowed_cidrs: ["203.0.113.0/24", "2001:db8::/32"] }]);
  const shown = dialog();
  assert.ok(textOf(shown).includes(made.key));
  assert.ok(textOf(shown).includes("This is the only time the key is shown."));
  assert.ok(buttonNamed(shown, "Copy API key"));
  assert.equal(buttonNamed(shown, "Close"), null);
  await click(shown, "I have copied it");
  assert.equal(textOf(document.body).includes(made.key), false, "and nowhere after");
  assert.equal(t.calls("listServiceAccountKeys").length, 2);

  await click(dialog(), "Revoke the key edge-01");
  assert.ok(textOf(dialog()).includes("refused at once"));
  await click(dialog(), "Revoke");
  assert.deepEqual(t.calls("revokeServiceAccountKey")[0].args, ["usr_01svc0collector", "key_01edge"]);
  assert.ok(toasts().includes("Revoked the key edge-01"));
});

test("service account keys: a refusal of a new key lands under its field", async () => {
  const t = await open({ listServiceAccountKeys: () => Promise.resolve({ items: [], next: null }), createServiceAccountKey: refusal(400, { code: "invalid_resource", message: "expires_in_days must be positive", field: "expires_in_days" }) });
  await choose(t.el, "collector", "Keys");
  await click(dialog(), "Create a key");
  const d = dialog();
  type(fieldNamed(d, "name"), "edge-03");
  await submit(d);
  assert.equal(errorUnder(d, "expires"), "expires_in_days must be positive");
});

test("service accounts: users:read alone sees the list and the keys, and is offered no change", async () => {
  const t = await open({ listServiceAccountKeys: () => Promise.resolve({ items: [keyOf()], next: null }) }, { me: ME.detection_engineer });
  assert.equal(t.el.querySelectorAll("tbody tr").length, 2);
  assert.equal(buttonNamed(t.el, "Create a service account"), null);
  assert.ok(textOf(t.el).includes("Creating or changing one needs the permission users:manage."));
  assert.deepEqual(await actionsOf(t.el, "collector"), ["Keys", "Details"]);
  await choose(t.el, "collector", "Keys");
  assert.equal(dialog().querySelectorAll("tbody tr").length, 1);
  assert.equal(buttonNamed(dialog(), "Create a key"), null);
  assert.equal(buttonNamed(dialog(), "Revoke the key edge-01"), null);
  assert.ok(textOf(dialog()).includes("needs the permission keys:manage"));
  assert.deepEqual(a11yProblems(document), []);
});
