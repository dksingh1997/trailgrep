// pages/library, saved queries: who can see and who can change one. A row says who sees
// it; its owner shares it with the workspace or with roles and names editor roles; an
// editor changes it and nothing about its sharing. The payloads are written here in the
// shape the server answers (src/trailgrep/dashboards/savedsharing.py `_shown`), then the
// same path runs against the real server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";
import { boot } from "./appkit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "library", "index.js"));
const queries = await import(join(WEB, "pages", "library", "queries.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

// GET /v1/me, as far as this page reads it.
function person(permissions, id, username) {
  return { user: { id: id || "usr_0001", username: username || "ana@example.com", name: "Ana" }, roles: [{ id: "analyst", name: "analyst" }], permissions, csrf_token: "token" };
}
const OWNER = ["dashboards:read", "dashboards:write", "query:run", "users:read"];
const WRITER = ["dashboards:read", "dashboards:write", "query:run"];
const READER = ["dashboards:read", "query:run"];

// One row of GET /v1/saved-queries.
function saved(more) {
  const out = Object.assign(
    {
      id: "sq_0007", name: "Console sign-ins", description: "Who signed in.", query: "ecs.event.action=ConsoleLogin | stats count() by ecs.user.name", start: "-24h", end: "now",
      owner: "ana@example.com", owner_id: "usr_0001", tags: ["aws"], version: 2, created_at: "2026-12-01T10:00:00.000000Z", updated_at: "2026-12-20T10:00:00.000000Z",
      visibility: "private", shared_with_roles: [], editors: [], is_owner: true, can_edit: true,
    },
    more || {},
  );
  out.shared = out.visibility === "workspace";
  out.sharing = out.shared ? "workspace" : "private";
  return out;
}
const listing = (items) => ({ items, total: items.length, next: null });
const ROLES = listing(["admin", "analyst", "detection_engineer", "reader"].map((name) => ({ id: name, name, builtin: true, description: "", permissions: [], users: 1 })));
const refuse = (status, code, message, more) => () => Promise.reject(errorFromResponse(status, { error: Object.assign({ code, message }, more || {}) }, "PUT", "/v1/saved-queries/sq_0007"));
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");
const dialogOf = () => overlays(document).querySelectorAll('[role="dialog"], [role="alertdialog"]').at(-1) || null;
const groupOf = (root, label) => root.querySelectorAll('[role="group"]').find((g) => textOf(g.querySelector(".field-label")) === label) || null;
const check = (group, name) => { const box = group.querySelectorAll('input[type="checkbox"]').find((b) => b.value === name); box.checked = !box.checked; fire(box, "change"); };
const menuOf = (row) => { fire(row.querySelector('button[aria-haspopup="menu"]'), "click"); return document.body.querySelectorAll('[role="menuitem"]'); };
const labels = (items) => items.map((i) => textOf(i).trim());

async function open(items, api, permissions, who) {
  const out = await mount(document, index, { path: "/library", me: person(permissions || OWNER, who && who.id, who && who.username), api: Object.assign({ listSavedQueries: async () => listing(items), listRoles: async () => ROLES }, api || {}) });
  await tick(8);
  return out;
}

test("a saved query goes back to the server shared the way it came", () => {
  const roles = saved({ visibility: "roles", shared_with_roles: ["analyst"], editors: ["detection_engineer"] });
  assert.deepEqual(queries.queryBody(roles, { name: "Renamed" }), {
    name: "Renamed", description: roles.description, query: roles.query, start: "-24h", end: "now", tags: ["aws"], visibility: "roles", shared_with_roles: ["analyst"], editors: ["detection_engineer"], version: 2,
  }, "an edit does not turn a query shared with roles private");
  assert.equal(queries.queryBody(roles, { visibility: "private", shared_with_roles: [] }).sharing, undefined);
  // An answer of an older server carries only `sharing`.
  const older = { id: "sq_1", name: "Old", query: "*", sharing: "workspace", shared: true, version: 1 };
  assert.deepEqual(queries.queryBody(older, {}), { name: "Old", description: "", query: "*", start: null, end: null, tags: [], sharing: "workspace", version: 1 });
  assert.deepEqual(queries.queryBody(older, { visibility: "roles", shared_with_roles: ["analyst"], editors: [] }), { name: "Old", description: "", query: "*", start: null, end: null, tags: [], visibility: "roles", shared_with_roles: ["analyst"], editors: [], version: 1 });
  assert.deepEqual(queries.sharingChanges({ sharing: "workspace", shared_with_roles: [], editors: [] }, null), { sharing: "workspace" }, "two states are sent the way every server reads them");
  assert.deepEqual(queries.sharingChanges({ sharing: "private", shared_with_roles: [], editors: ["analyst"] }, null), { visibility: "private", shared_with_roles: [], editors: ["analyst"] });
  assert.deepEqual(queries.sharingChanges({ sharing: "workspace", shared_with_roles: ["analyst"], editors: [] }, roles), { visibility: "workspace", shared_with_roles: [], editors: [] });
});

test("a row says whose a saved query is and who can see it", async () => {
  const { el } = await open([
    saved({ id: "sq_1", name: "A mine alone" }),
    saved({ id: "sq_2", name: "B mine for everyone", visibility: "workspace" }),
    saved({ id: "sq_3", name: "C mine for roles", visibility: "roles", shared_with_roles: ["analyst", "reader"] }),
    saved({ id: "sq_4", name: "D hers for roles", owner: "maya@example.com", owner_id: "usr_0002", visibility: "roles", shared_with_roles: ["analyst"], is_owner: false, can_edit: false }),
  ]);
  const rows = rowsOf(el);
  assert.match(textOf(rows[0]), /You\s*Only you/);
  assert.match(textOf(rows[1]), /You\s*Workspace/);
  assert.match(textOf(rows[2]), /You\s*Roles: analyst, reader/);
  assert.equal(rows[2].querySelector(".sharing-seen").getAttribute("title"), "You and people with the roles analyst or reader can see it.");
  assert.match(textOf(rows[3]), /maya@example\.com\s*Roles: analyst/);
  assert.equal(rows[3].querySelector(".sharing-seen").getAttribute("title"), "Its owner and people with the role analyst can see it.");
  assert.deepEqual(a11yProblems(document), []);
});

test("the owner shares a saved query with roles and names editors; a refusal lands under the field it names", async () => {
  const sent = [];
  let answer = async () => saved();
  const mine = saved();
  const { el, calls } = await open([mine], { updateSavedQuery: (id, body) => { sent.push([id, body]); return answer(); } });
  assert.deepEqual(labels(menuOf(rowsOf(el)[0])), ["Edit", "Share with the workspace", "Delete"]);
  fire(document.body.querySelectorAll('[role="menuitem"]')[0], "click");
  const dialog = dialogOf();
  const sharing = dialog.querySelector('select[name="sharing"]');
  assert.equal(sharing.value, "private");
  assert.equal(sharing.disabled, false);
  assert.deepEqual(sharing.querySelectorAll("option").map((o) => o.value), ["private", "workspace", "roles"]);
  const seers = groupOf(dialog, "Roles that can see it");
  assert.equal(seers.hidden, true);
  assert.deepEqual(seers.querySelectorAll('input[type="checkbox"]').map((b) => b.value), ["admin", "analyst", "detection_engineer", "reader"]);
  sharing.value = "roles";
  fire(sharing, "change");
  assert.equal(seers.hidden, false);
  assert.deepEqual(a11yProblems(document), []);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0);
  assert.match(textOf(seers.querySelector(".field-error")), /Name at least one role that may see it/);

  check(seers, "analyst");
  check(groupOf(dialog, "Roles that can change it"), "detection_engineer");
  answer = refuse(400, "invalid_request", "editors names a role that does not exist: detection_engineer. The roles are: admin, analyst, reader.", { field: "editors" });
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["sq_0007", { name: mine.name, description: mine.description, query: mine.query, start: "-24h", end: "now", tags: ["aws"], visibility: "roles", shared_with_roles: ["analyst"], editors: ["detection_engineer"], version: 2 }]);
  assert.match(textOf(groupOf(dialog, "Roles that can change it").querySelector(".field-error")), /editors names a role that does not exist: detection_engineer/);
  answer = refuse(400, "invalid_request", "`visibility` must be private, workspace or roles.", { field: "visibility" });
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(sharing.closest(".field").querySelector(".field-error")), /`visibility` must be private, workspace or roles\./, "under Who can see it");
  assert.equal(textOf(dialog.querySelector(".form-error")), "");
  assert.deepEqual(a11yProblems(document), []);
  answer = async () => saved({ visibility: "roles", shared_with_roles: ["analyst"], editors: ["detection_engineer"] });
  const n = calls("listSavedQueries").length;
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(dialogOf(), null);
  assert.equal(calls("listSavedQueries").length, n + 1, "the list is read again");
});

test("the menu of a shared query: its owner makes it private; the answer's fields go back, not the older one", async () => {
  const sent = [];
  const shared = saved({ visibility: "roles", shared_with_roles: ["analyst"], editors: ["reader"] });
  const { el } = await open([shared], { updateSavedQuery: async (id, body) => { sent.push(body); return saved({ editors: ["reader"] }); }, deleteSavedQuery: async (id) => (sent.push(["delete", id]), { deleted: true, id }) });
  assert.deepEqual(labels(menuOf(rowsOf(el)[0])), ["Edit", "Make private", "Delete"]);
  fire(document.body.querySelectorAll('[role="menuitem"]')[1], "click");
  await tick(5);
  assert.deepEqual(sent[0], { name: shared.name, description: shared.description, query: shared.query, start: "-24h", end: "now", tags: ["aws"], visibility: "private", shared_with_roles: [], editors: ["reader"], version: 2 });
  assert.match(textOf(toasts(document)), /Console sign-ins is now private\./);

  fire(menuOf(rowsOf(el)[0]).find((i) => /Delete/.test(textOf(i))), "click");
  assert.match(textOf(dialogOf()), /Delete Console sign-ins\?.*shared with roles, so it disappears for everyone who holds one of them\. This cannot be undone\./);
  fire(findByText(dialogOf(), "Delete the query", "button"), "click");
  await tick(5);
  assert.deepEqual(sent.at(-1), ["delete", "sq_0007"]);
});

test("an editor changes a query and not its sharing, cannot delete it, and may take ownership", async () => {
  const sent = [];
  const hers = saved({ owner: "maya@example.com", owner_id: "usr_0002", visibility: "roles", shared_with_roles: ["reader"], editors: ["analyst"], is_owner: false, can_edit: true });
  const { el } = await open([hers], { updateSavedQuery: async (id, body) => (sent.push(body), hers), takeSavedQueryOwnership: async (id) => (sent.push(["take", id]), saved()) }, WRITER, { id: "usr_0009", username: "ben@example.com" });
  assert.deepEqual(labels(menuOf(rowsOf(el)[0])), ["Edit", "Take ownership"], "no Delete, no Make private: those are the owner's");
  fire(document.body.querySelectorAll('[role="menuitem"]')[0], "click");
  const dialog = dialogOf();
  const sharing = dialog.querySelector('select[name="sharing"]');
  assert.equal(sharing.value, "roles");
  assert.equal(sharing.disabled, true);
  assert.match(textOf(sharing.closest(".field")), /Only its owner changes who can see or change it\. Take ownership to change it\./);
  assert.equal(dialog.querySelector('input[name="shared_with_roles"]').disabled, true, "typed, because this role cannot list roles; locked, because it is not the owner");
  assert.equal(dialog.querySelector('input[name="editors"]').value, "analyst");
  assert.deepEqual(a11yProblems(document), []);
  type(dialog.querySelector('input[name="name"]'), "Console sign-ins by user");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], { name: "Console sign-ins by user", description: hers.description, query: hers.query, start: "-24h", end: "now", tags: ["aws"], visibility: "roles", shared_with_roles: ["reader"], editors: ["analyst"], version: 2 }, "the sharing goes back as it is stored");

  fire(menuOf(rowsOf(el)[0]).find((i) => /Take ownership/.test(textOf(i))), "click");
  await tick(5);
  assert.match(textOf(overlays(document)), /maya@example\.com stops being the owner/);
  fire(findByText(overlays(document), "Take ownership", "button"), "click");
  await tick(8);
  assert.deepEqual(sent.at(-1), ["take", "sq_0007"]);

  // Without the permission to write there is no menu at all; the query still runs.
  const reader = await open([hers], {}, READER, { id: "usr_0010", username: "ren@example.com" });
  assert.equal(rowsOf(reader.el)[0].querySelector("button"), null);
  assert.ok(rowsOf(reader.el)[0].querySelector("a.library-name"));
  assert.equal(findByText(reader.el, "New saved query", "button"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("a new saved query can be shared with roles from the start", async () => {
  const sent = [];
  const { el } = await open([], { createSavedQuery: async (body) => (sent.push(body), saved(body)) });
  fire(findByText(el, "New saved query", "button"), "click");
  const dialog = dialogOf();
  type(dialog.querySelector('input[name="name"]'), "Root activity");
  type(dialog.querySelector('textarea[name="query"]'), "userIdentity.type=Root");
  const sharing = dialog.querySelector('select[name="sharing"]');
  assert.equal(sharing.value, "private");
  sharing.value = "roles";
  fire(sharing, "change");
  check(groupOf(dialog, "Roles that can see it"), "reader");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], { name: "Root activity", query: "userIdentity.type=Root", description: "", start: "-24h", end: "now", tags: [], visibility: "roles", shared_with_roles: ["reader"], editors: [] });
  assert.equal(dialogOf(), null);
});

test("inside the app, against the real server: a saved query is shared with a role and keeps that through an edit", async (t) => {
  const app = await boot(t, { hash: "#/library" });
  await app.until(() => app.sent("GET", "/v1/saved-queries").some((r) => r.status === 200) && findByText(app.main(), "New saved query", "button"), "the list");
  await app.until(() => app.sent("GET", "/v1/roles").some((r) => r.status === 200), "the roles");
  await tick(5);
  findByText(app.main(), "New saved query", "button").click();
  const overlaysEl = app.document.getElementById("overlays");
  let dialog = await app.until(() => overlaysEl.querySelector('[role="dialog"]'), "the dialog");
  type(dialog.querySelector('input[name="name"]'), "Zz shared with analysts");
  type(dialog.querySelector('textarea[name="query"]'), "* | stats count() as events");
  const sharing = dialog.querySelector('select[name="sharing"]');
  sharing.value = "roles";
  fire(sharing, "change");
  const group = dialog.querySelectorAll('[role="group"]').find((g) => textOf(g.querySelector(".field-label")) === "Roles that can see it");
  const analyst = group.querySelectorAll('input[type="checkbox"]').find((b) => b.value === "analyst");
  assert.ok(analyst, "the server's roles are offered");
  analyst.checked = true;
  fire(analyst, "change");
  assert.deepEqual(a11yProblems(app.document), []);
  fire(dialog.querySelector("form"), "submit");
  const row = () => app.main().querySelectorAll("tbody tr[data-index]").find((r) => /Zz shared with analysts/.test(textOf(r)));
  await app.until(() => row() && /You\s*Roles: analyst/.test(textOf(row())), "the new row");
  const made = JSON.parse(app.sent("POST", "/v1/saved-queries").at(-1).reply);
  assert.deepEqual([made.visibility, made.shared_with_roles, made.sharing, made.is_owner], ["roles", ["analyst"], "private", true]);

  // An edit that says nothing new about sharing leaves it shared with the role.
  row().querySelector('button[aria-haspopup="menu"]').click();
  const edit = await app.until(() => app.document.body.querySelectorAll('[role="menuitem"]').find((i) => /Edit/.test(textOf(i))), "the menu");
  edit.click();
  dialog = await app.until(() => overlaysEl.querySelector('[role="dialog"]'), "the edit dialog");
  assert.equal(dialog.querySelector('select[name="sharing"]').value, "roles");
  type(dialog.querySelector('input[name="tags"]'), "shared");
  fire(dialog.querySelector("form"), "submit");
  await app.until(() => app.sent("PUT", "/v1/saved-queries/" + made.id).length > 0 && !overlaysEl.querySelector('[role="dialog"]'), "the change");
  const put = app.sent("PUT", "/v1/saved-queries/" + made.id).at(-1);
  assert.equal(put.status, 200);
  const changed = JSON.parse(put.reply);
  assert.deepEqual([changed.visibility, changed.shared_with_roles, changed.tags], ["roles", ["analyst"], ["shared"]]);
  assert.deepEqual(app.errors, []);
});
