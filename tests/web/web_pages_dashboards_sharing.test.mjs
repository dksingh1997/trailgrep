// pages/dashboards: who can see and who can change a dashboard. The list says who sees
// each one, the page says whose it is, and its owner changes the sharing. The payloads
// are written here in the shape the server answers (src/trailgrep/dashboards/model.py
// `brief` and `view`, sharing.py `shown`), then the same path runs against the real server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, key, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";
import { boot, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "dashboards", "index.js"));
const view = await import(join(WEB, "pages", "dashboards", "view.js"));
const sharing = await import(join(WEB, "pages", "dashboards", "sharing.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

// GET /v1/me, as far as these pages read it.
function person(permissions, id, username) {
  return { user: { id: id || "usr_0001", username: username || "ana@example.com", name: "Ana" }, roles: [{ id: "analyst", name: "analyst" }], permissions, csrf_token: "token" };
}
const OWNER = ["dashboards:read", "dashboards:write", "query:run", "users:read"];
const WRITER = ["dashboards:read", "dashboards:write", "query:run"];
const READER = ["dashboards:read", "query:run"];

// GET /v1/dashboards/{id}
function dashboard(more) {
  return Object.assign(
    {
      id: "dsh_0007", name: "Sign-in review", description: "For the Monday review.", panel_count: 0, owner: "ana@example.com", owner_id: "usr_0001", tags: ["identity"], builtin: null,
      created_at: "2026-12-01T10:00:00.000000Z", updated_at: "2026-12-20T10:00:00.000000Z", visibility: "workspace", shared_with_roles: [], editors: [], is_owner: true, can_edit: true,
      version: 3, range: { start: "-24h", end: "now" }, refresh_seconds: null, variables: [], panels: [],
    },
    more || {},
  );
}
const RUN = { panels: [], variables: [], errors: 0 };
// GET /v1/roles
const ROLES = { items: ["admin", "analyst", "detection_engineer", "reader"].map((name) => ({ id: name, name, builtin: true, description: "", permissions: [], users: 1 })), total: 4, next: null };
const refuse = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "PATCH", "/v1/dashboards/dsh_0007"));
const names = (el) => el.querySelectorAll(".page-actions button, .page-actions a").map((b) => textOf(b));
const dialogOf = () => overlays(document).querySelectorAll('[role="dialog"]').at(-1) || null;
const groupOf = (root, label) => root.querySelectorAll('[role="group"]').find((g) => textOf(g.querySelector(".field-label")) === label) || null;
const tick_ = (group, name) => { const box = group.querySelectorAll('input[type="checkbox"]').find((b) => b.value === name); box.checked = !box.checked; fire(box, "change"); };

async function open(dash, api, permissions, who) {
  const out = await mount(document, view, {
    path: "/dashboards/" + dash.id, params: { id: dash.id }, me: person(permissions || OWNER, who && who.id, who && who.username),
    api: Object.assign({ getDashboard: async () => dash, runDashboard: async () => RUN, listRoles: async () => ROLES }, api || {}),
  });
  await tick(8);
  return out;
}

test("the model says who sees and who changes a thing, and what a request carries", () => {
  assert.deepEqual(sharing.seenBy({ visibility: "workspace" }), { label: "Workspace", tone: "info", text: "Everyone in the workspace can see it." });
  assert.equal(sharing.seenBy({ visibility: "roles", shared_with_roles: ["analyst"], editors: [], is_owner: true }).text, "You and people with the role analyst can see it.");
  assert.equal(sharing.seenBy({ visibility: "roles", shared_with_roles: ["analyst", "reader"], editors: ["soc"], is_owner: false }).text, "Its owner and people with the roles analyst, reader, soc can see it.");
  assert.equal(sharing.seenBy({ visibility: "roles", shared_with_roles: ["analyst", "reader"], is_owner: false }).label, "Roles: analyst, reader");
  assert.equal(sharing.seenBy({ visibility: "private", shared_with_roles: ["stale"], editors: [], is_owner: true }).label, "Only you", "the list of roles means nothing unless visibility is roles");
  assert.equal(sharing.seenBy({ visibility: "private", editors: [], is_owner: false }).label, "Only its owner");
  assert.equal(sharing.seenBy({ visibility: "private", editors: [], is_owner: false }, { admin: true }).text, "Only its owner can see it. You see it because you administer the workspace.");
  assert.deepEqual(sharing.seenBy({ visibility: "private", editors: ["soc"], is_owner: true }), { label: "Roles: soc", tone: "accent", text: "You and people with the role soc, who may change it, can see it." });
  assert.equal(sharing.seenBy({}).label, "Workspace", "a dashboard stored before sharing existed reads as shared with the workspace");
  assert.equal(sharing.seenBy({ sharing: "private", shared: false }, { fallback: "private" }).label, "Only you", "a saved query of an older answer");
  assert.equal(sharing.visibilityOf({ shared: true }, "private"), "workspace");
  assert.equal(sharing.changedBy({ owner: "ana@example.com", editors: [], is_owner: false }), "ana@example.com can change it. Anyone else who may write takes ownership first.");
  assert.equal(sharing.changedBy({ owner: "ana@example.com", editors: ["soc", "analyst"], is_owner: true }), "You and people with the roles soc or analyst can change it.");
  assert.deepEqual(sharing.roleList(" analyst, soc ,analyst,, "), ["analyst", "soc"]);
  assert.deepEqual(sharing.sharingBody({ visibility: "workspace", shared_with_roles: ["analyst"], editors: "soc, analyst" }), { visibility: "workspace", shared_with_roles: [], editors: ["soc", "analyst"] });
  assert.deepEqual(sharing.sharingBody({ visibility: "roles", shared_with_roles: "analyst", editors: [] }), { visibility: "roles", shared_with_roles: ["analyst"], editors: [] });
  assert.deepEqual(sharing.sharingProblems({ visibility: "roles", shared_with_roles: [] }), { shared_with_roles: "Name at least one role that may see it." });
  assert.equal(sharing.sharingProblems({ visibility: "private" }), null);
});

test("the list says whose each dashboard is and who can see it", async () => {
  const items = [
    dashboard({ id: "dsh_1", name: "Mine, for everyone" }),
    dashboard({ id: "dsh_2", name: "Mine, for two roles", visibility: "roles", shared_with_roles: ["analyst", "reader"] }),
    dashboard({ id: "dsh_3", name: "Mine alone", visibility: "private" }),
    dashboard({ id: "dsh_4", name: "Hers, with editors", owner: "maya@example.com", owner_id: "usr_0002", visibility: "private", editors: ["analyst"], is_owner: false, can_edit: true }),
  ];
  const { el } = await mount(document, index, { path: "/dashboards", me: person(WRITER), api: { listDashboards: async () => ({ items, total: 4, next: null }), listBuiltinDashboards: async () => ({ items: [], total: 0, next: null }) } });
  await tick(8);
  assert.ok(el.querySelectorAll("thead th").some((th) => textOf(th) === "Seen by"));
  const rows = el.querySelectorAll("tbody tr[data-index]");
  assert.match(textOf(rows[0]), /Mine, for everyone.*You\s*Workspace/);
  assert.match(textOf(rows[1]), /You\s*Roles: analyst, reader/);
  assert.equal(rows[1].querySelector(".sharing-seen").getAttribute("title"), "You and people with the roles analyst or reader can see it.");
  assert.match(textOf(rows[2]), /You\s*Only you/);
  assert.match(textOf(rows[3]), /maya@example\.com\s*Roles: analyst/);
  assert.deepEqual(a11yProblems(document), []);
});

test("the owner changes who can see and change a dashboard; a refusal lands under the roles it names", async () => {
  const sent = [];
  let answer = (body) => Promise.resolve(dashboard(Object.assign({ version: 4 }, body)));
  const { el } = await open(dashboard(), { patchDashboard: (id, body) => { sent.push([id, body]); return answer(body); } });
  const bar = el.querySelector(".sharing-bar");
  assert.match(textOf(bar), /Owner\s*You \(ana@example\.com\)\s*Seen by\s*Workspace\s*Everyone in the workspace can see it\.\s*Changed by\s*You can change it\./);
  assert.deepEqual(names(el), ["Refresh", "Edit", "Clone", "Delete"], "sharing is not one more button in the head");
  fire(findByText(bar, "Change sharing", "button"), "click");
  await tick(5);
  let dialog = dialogOf();
  assert.match(textOf(dialog.querySelector("h2")), /Sharing of Sign-in review/);
  const visibility = dialog.querySelector('select[name="visibility"]');
  assert.equal(visibility.value, "workspace");
  assert.deepEqual(visibility.querySelectorAll("option").map((o) => o.value), ["private", "workspace", "roles"]);
  const seers = groupOf(dialog, "Roles that can see it");
  assert.equal(seers.hidden, true, "the roles are asked for only when it is shared with roles");
  assert.deepEqual(seers.querySelectorAll('input[type="checkbox"]').map((b) => b.value), ["admin", "analyst", "detection_engineer", "reader"], "the roles of the workspace");
  assert.deepEqual(a11yProblems(document), []);

  visibility.value = "roles";
  fire(visibility, "change");
  assert.equal(seers.hidden, false);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0, "nothing is sent without a role");
  assert.match(textOf(seers.querySelector(".field-error")), /Name at least one role that may see it/);
  tick_(seers, "analyst");
  tick_(groupOf(dialog, "Roles that can change it"), "detection_engineer");
  answer = refuse(400, "validation_error", "shared_with_roles names a role that does not exist: analyst. The roles are: admin, reader.", { field: "shared_with_roles" });
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["dsh_0007", { visibility: "roles", shared_with_roles: ["analyst"], editors: ["detection_engineer"], version: 3 }]);
  assert.match(textOf(seers.querySelector(".field-error")), /shared_with_roles names a role that does not exist: analyst\. The roles are: admin, reader\./);
  assert.equal(textOf(dialog.querySelector(".form-error")), "");
  answer = refuse(403, "forbidden", "Only the owner of this dashboard can change who may see or change it. Take ownership of it first.");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(dialog.querySelector(".form-error")), /Could not change the sharing.*Only the owner of this dashboard can change who may see or change it/);
  assert.deepEqual(a11yProblems(document), []);

  answer = (body) => Promise.resolve(dashboard(Object.assign({ version: 4 }, body)));
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(dialogOf(), null);
  assert.match(textOf(toasts(document)), /Sharing of Sign-in review saved\. You and people with the roles analyst or detection_engineer can see it\./);
  assert.match(textOf(el.querySelector(".sharing-bar")), /Seen by\s*Roles: analyst, detection_engineer.*Changed by\s*You and people with the role detection_engineer can change it\./);

  // The dialog opens with what was saved, sends the new version, and Escape closes it.
  fire(findByText(el.querySelector(".sharing-bar"), "Change sharing", "button"), "click");
  await tick(5);
  dialog = dialogOf();
  assert.equal(dialog.querySelector('select[name="visibility"]').value, "roles");
  assert.deepEqual(groupOf(dialog, "Roles that can see it").querySelectorAll('input[type="checkbox"]').filter((b) => b.checked).map((b) => b.value), ["analyst"]);
  key(dialog, "Escape");
  await tick(3);
  assert.equal(dialogOf(), null);
  assert.equal(sent.length, 3);
});

test("without the permission to list roles their names are typed, and the server's refusal lands under the box", async () => {
  const sent = [];
  let answer = refuse(400, "validation_error", "editors names a role that does not exist: soc. The roles are: admin, analyst, reader.", { field: "editors" });
  const stored = dashboard({ visibility: "roles", shared_with_roles: ["analyst"], editors: ["retired"] });
  const { el, names: called } = await open(stored, { patchDashboard: (id, body) => { sent.push(body); return answer(body); } }, WRITER);
  fire(findByText(el, "Change sharing", "button"), "click");
  await tick(5);
  const dialog = dialogOf();
  assert.ok(!called().includes("listRoles"), "the roles are not asked for without users:read");
  const seers = dialog.querySelector('input[name="shared_with_roles"]');
  assert.equal(seers.value, "analyst");
  assert.match(textOf(seers.closest(".field")), /Type the role names, separated by commas/);
  const editors = dialog.querySelector('input[name="editors"]');
  assert.equal(editors.value, "retired");
  type(editors, "soc, analyst");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], { visibility: "roles", shared_with_roles: ["analyst"], editors: ["soc", "analyst"], version: 3 });
  assert.match(textOf(editors.closest(".field").querySelector(".field-error")), /editors names a role that does not exist: soc/);
  assert.deepEqual(a11yProblems(document), []);
  answer = (body) => Promise.resolve(dashboard(Object.assign({ version: 4 }, body)));
  type(editors, "analyst");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(dialogOf(), null);

  // A role that is stored and no longer exists stays listed, so its owner can take it out.
  const withRoles = await open(stored, { patchDashboard: async (id, body) => dashboard(body) });
  fire(findByText(withRoles.el, "Change sharing", "button"), "click");
  await tick(5);
  const group = groupOf(dialogOf(), "Roles that can change it");
  assert.match(textOf(group), /retired \(no longer a role\)/);
  assert.deepEqual(group.querySelectorAll('input[type="checkbox"]').filter((b) => b.checked).map((b) => b.value), ["retired"]);
  assert.deepEqual(a11yProblems(document), []);
});

test("only the owner changes the sharing or deletes; an editor edits; anyone else who may write takes ownership", async () => {
  const hers = { owner: "maya@example.com", owner_id: "usr_0002", is_owner: false };
  const editor = await open(dashboard(Object.assign({ visibility: "private", editors: ["analyst"], can_edit: true }, hers)), {}, WRITER, { id: "usr_0009", username: "ben@example.com" });
  assert.deepEqual(names(editor.el), ["Refresh", "Edit", "Take ownership", "Clone"], "an editor changes the panels and does not delete");
  const bar = editor.el.querySelector(".sharing-bar");
  assert.match(textOf(bar), /Owner\s*maya@example\.com\s*Seen by\s*Roles: analyst.*Changed by\s*maya@example\.com and people with the role analyst can change it\./);
  assert.equal(findByText(bar, "Change sharing", "button"), null);
  assert.match(textOf(bar), /Only its owner changes who can see or change it\. Take ownership to change it\./);

  const sent = [];
  const other = await open(dashboard(Object.assign({ can_edit: false }, hers)), { takeDashboardOwnership: async (id) => (sent.push(id), dashboard({ owner: "ben@example.com", owner_id: "usr_0009" })) }, WRITER, { id: "usr_0009", username: "ben@example.com" });
  assert.deepEqual(names(other.el), ["Refresh", "Take ownership", "Clone"]);
  assert.equal(findByText(other.el, "Change sharing", "button"), null);
  fire(findByText(other.el, "Take ownership", "button"), "click");
  await tick(5);
  assert.match(textOf(overlays(document)), /maya@example\.com stops being the owner\. The audit log records who took it/);
  fire(findByText(overlays(document), "Take ownership", "button"), "click");
  await tick(8);
  assert.deepEqual(sent, ["dsh_0007"]);
  assert.deepEqual(names(other.el), ["Refresh", "Edit", "Clone", "Delete"]);
  assert.ok(findByText(other.el.querySelector(".sharing-bar"), "Change sharing", "button"), "the new owner changes the sharing");
  assert.match(textOf(other.el.querySelector(".sharing-bar")), /Owner\s*You \(ben@example\.com\)/);

  const reader = await open(dashboard(Object.assign({ can_edit: false }, hers)), {}, READER, { id: "usr_0010", username: "ren@example.com" });
  assert.deepEqual(names(reader.el), ["Refresh"]);
  const plain = reader.el.querySelector(".sharing-bar");
  assert.match(textOf(plain), /Owner\s*maya@example\.com\s*Seen by\s*Workspace/);
  assert.equal(findByText(plain, "Change sharing", "button"), null);
  assert.doesNotMatch(textOf(plain), /Take ownership/, "nothing is said about an action the role cannot take");
  assert.deepEqual(a11yProblems(document), []);

  const missing = await open(dashboard(), { getDashboard: () => Promise.reject(errorFromResponse(404, { error: { code: "not_found", message: "no dashboard with id 'dsh_0007'" } }, "GET", "/v1/dashboards/dsh_0007")) });
  assert.equal(missing.el.querySelector(".dashboards-sharing").hidden, true, "no sharing is shown for a dashboard that did not load");
});

test("inside the app, against the real server: the owner shares a dashboard with a role", async (t) => {
  const app = await boot(t, { hash: "#/dashboards" });
  await app.until(() => app.sent("GET", "/v1/dashboards").some((r) => r.status === 200), "the list");
  // A dashboard of this test's own, so the demo's stay as they are.
  findByText(app.main(), "New dashboard", "button").click();
  const made = await app.until(() => app.document.getElementById("overlays").querySelector('[role="dialog"] input[name="name"]'), "the dialog");
  type(made, "Shared with analysts");
  fire(made.closest("form"), "submit");
  await app.until(() => /^#\/dashboards\/[^/]+\/edit/.test(app.hash()), "the editor", SERVER_WORK_WAIT_MS);
  const id = app.hash().split("/")[2];
  app.go("#/dashboards/" + id);
  const change = await app.until(() => findByText(app.main(), "Change sharing", "button"), "the sharing bar");
  assert.match(textOf(app.main().querySelector(".sharing-bar")), /Owner\s*You.*Seen by\s*Workspace/);
  change.click();
  const dialog = await app.until(() => app.document.getElementById("overlays").querySelector('[role="dialog"] select[name="visibility"]'), "the sharing dialog").then((el) => el.closest('[role="dialog"]'));
  const visibility = dialog.querySelector('select[name="visibility"]');
  visibility.value = "roles";
  fire(visibility, "change");
  const group = dialog.querySelectorAll('[role="group"]').find((g) => textOf(g.querySelector(".field-label")) === "Roles that can see it");
  const analyst = group.querySelectorAll('input[type="checkbox"]').find((b) => b.value === "analyst");
  assert.ok(analyst, "the server's roles are offered");
  analyst.checked = true;
  fire(analyst, "change");
  assert.deepEqual(a11yProblems(app.document), []);
  fire(dialog.querySelector("form"), "submit");
  await app.until(() => /Roles: analyst/.test(textOf(app.main().querySelector(".sharing-bar"))), "the new sharing");
  const patch = app.sent("PATCH", "/v1/dashboards/" + id).at(-1);
  assert.equal(patch.status, 200);
  const body = JSON.parse(patch.body);
  assert.deepEqual({ visibility: body.visibility, shared_with_roles: body.shared_with_roles, editors: body.editors }, { visibility: "roles", shared_with_roles: ["analyst"], editors: [] });
  const reply = JSON.parse(patch.reply);
  assert.deepEqual([reply.visibility, reply.shared_with_roles, reply.is_owner], ["roles", ["analyst"], true]);

  app.go("#/dashboards");
  await app.until(() => app.main().querySelectorAll("tbody tr[data-index]").some((row) => /Shared with analysts.*You\s*Roles: analyst/.test(textOf(row))), "the row of the list");
  assert.deepEqual(app.errors, []);
});
