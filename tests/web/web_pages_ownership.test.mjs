// A dashboard or a saved query that belongs to someone else: the server says whether the
// caller may change it (`can_edit`), and the page offers "Take ownership" instead of an
// Edit the server would refuse. Over fixtures captured from the server, then for real.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";
import { boot, SERVER_WORK_WAIT_MS } from "./appkit.mjs";

const { document } = installDom();
const dashboard = await import(join(WEB, "pages", "dashboards", "view.js"));
const library = await import(join(WEB, "pages", "library", "index.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const DASH = fixture("GET_v1_dashboards_ID.json");
const RUN = fixture("POST_v1_dashboards_ID_run.json");
const TAKEN = fixture("POST_v1_dashboards_ID_take-ownership.json");
const QUERIES = fixture("GET_v1_saved-queries.json");
const names = (el) => el.querySelectorAll(".page-actions button, .page-actions a").map((b) => textOf(b));

async function openDashboard(dash, api) {
  const out = await mount(document, dashboard, { path: "/dashboards/" + dash.id, params: { id: dash.id }, api: Object.assign({ getDashboard: async () => dash, runDashboard: async () => RUN }, api || {}) });
  await tick(8);
  return out;
}

test("a dashboard someone else owns offers Take ownership, not Edit or Delete", async () => {
  const own = await openDashboard(DASH);
  assert.equal(DASH.can_edit, true);
  assert.deepEqual(names(own.el), ["Refresh", "Edit", "Clone", "Delete"]);

  const theirs = Object.assign({}, DASH, { owner: "maya.patel@example.com", is_owner: false, can_edit: false });
  const sent = [];
  const t = await openDashboard(theirs, { takeDashboardOwnership: async (id) => (sent.push(id), Object.assign({}, TAKEN, { id: DASH.id, name: DASH.name, is_owner: true, can_edit: true })) });
  assert.deepEqual(names(t.el), ["Refresh", "Take ownership", "Clone"]);
  fire(findByText(t.el, "Take ownership", "button"), "click");
  await tick(5);
  assert.match(textOf(overlays(document)), /maya\.patel@example\.com stops being the owner\. The audit log records who took it/);
  fire(findByText(overlays(document), "Take ownership", "button"), "click");
  await tick(8);
  assert.deepEqual(sent, [DASH.id]);
  assert.deepEqual(names(t.el), ["Refresh", "Edit", "Clone", "Delete"], "the owner's actions, once it is theirs");
  assert.ok(textOf(toasts(document)).includes("You own " + DASH.name + " now."));
  assert.deepEqual(a11yProblems(document), []);

  // The server's refusal is said as it came.
  const refused = await openDashboard(theirs, { takeDashboardOwnership: () => Promise.reject(errorFromResponse(403, { error: { code: "forbidden", message: "Taking ownership needs the permission dashboards:write." } }, "POST", "/v1/dashboards/x/take-ownership")) });
  fire(findByText(refused.el, "Take ownership", "button"), "click");
  await tick(5);
  fire(findByText(overlays(document), "Take ownership", "button"), "click");
  await tick(8);
  assert.ok(textOf(document.body).includes("Taking ownership needs the permission dashboards:write."));
  assert.deepEqual(names(refused.el), ["Refresh", "Take ownership", "Clone"]);
});

test("a saved query that is not the caller's to change can be taken over from its menu", async () => {
  const theirs = QUERIES.items.find((item) => item.can_edit === false);
  assert.ok(theirs, "the fixture holds a query the administrator does not own");
  const sent = [];
  const t = await mount(document, library, { path: "/library", query: { tab: "queries" }, api: { listSavedQueries: async () => QUERIES, takeSavedQueryOwnership: async (id) => (sent.push(id), Object.assign({}, theirs, { is_owner: true, can_edit: true })) } });
  await tick(8);
  const button = t.el.querySelectorAll("button").find((b) => b.getAttribute("aria-label") === "Actions for " + theirs.name);
  assert.ok(button, "the row has a menu");
  fire(button, "click");
  await tick(3);
  const items = overlays(document).querySelectorAll('[role="menuitem"]');
  assert.equal(items.length, 1, "nothing else is offered for someone else's query");
  assert.ok(textOf(items[0]).endsWith("Take ownership"));
  fire(overlays(document).querySelector('[role="menuitem"]'), "click");
  await tick(5);
  fire(findByText(overlays(document), "Take ownership", "button"), "click");
  await tick(8);
  assert.deepEqual(sent, [theirs.id]);
  assert.equal(t.calls("listSavedQueries").length, 2, "the list is read again");
  assert.deepEqual(a11yProblems(document), []);
});

test("against the real server: an analyst takes over the administrator's dashboard", async (t) => {
  const app = await boot(t, { hash: "#/dashboards", role: "detection_engineer" });
  await app.until(() => app.sent("GET", "/v1/dashboards").some((r) => r.status === 200), "the list", SERVER_WORK_WAIT_MS);
  const list = JSON.parse(app.sent("GET", "/v1/dashboards").at(-1).reply).items;
  const theirs = list.find((item) => item.can_edit === false);
  if (!theirs) {
    t.diagnostic("every dashboard of the demo can be changed by this role; nothing to take over");
    return;
  }
  app.go("#/dashboards/" + theirs.id);
  const take = await app.until(() => findByText(app.main(), "Take ownership", "button"), "Take ownership", SERVER_WORK_WAIT_MS);
  assert.equal(findByText(app.main().querySelector(".page-actions"), "Edit", "a"), null);
  fire(take, "click");
  await tick(20);
  fire(findByText(app.document.getElementById("overlays"), "Take ownership", "button"), "click");
  await app.until(() => findByText(app.main().querySelector(".page-actions"), "Edit", "a"), "the owner's actions");
  const sent = app.sent("POST", "/v1/dashboards/" + theirs.id + "/take-ownership").at(-1);
  assert.equal(sent.status, 200);
  assert.equal(JSON.parse(sent.reply).can_edit, true);
  assert.deepEqual(app.errors, []);
});
