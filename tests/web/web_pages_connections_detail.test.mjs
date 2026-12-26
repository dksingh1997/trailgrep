// pages/connections/detail.js: health now, settings, backfills, pause, resume, rotate
// credentials and delete with a typed confirmation, over captured server answers.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, deferred, fieldNamed, payload, rejects, resetPage } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "connections", "detail.js"));
const overlays = () => document.getElementById("overlays");
const toasts = () => textOf(document.getElementById("toasts"));

async function open(api, options) {
  resetPage(document);
  const o = options || {};
  const ctx = await makeCtx({ api, me: o.me || ME.admin, query: o.query || {}, params: { id: o.id || payload("connection_s3").id }, path: "/connections/x" });
  const view = page.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(8);
  return { ctx, view, el: view.el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

const S3 = { getConnection: answers("connection_s3"), getConnectionHealth: answers("health_s3"), listBackfills: answers("backfills") };

test("health: a skeleton, then last event, lag, events and bytes per hour, and no errors", async () => {
  const wait = deferred();
  const loading = await open({ getConnection: () => wait.promise, getConnectionHealth: answers("health_s3") });
  assert.ok(loading.el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  wait.resolve(payload("connection_s3"));
  await tick(8);
  const el = loading.el;
  const health = payload("health_s3");
  assert.equal(textOf(el.querySelector("h1")), "Production CloudTrail");
  assert.ok(textOf(el).includes("AWS CloudTrail, by bucket, into the index aws-cloudtrail"));
  assert.ok(textOf(el.querySelector(".conn-detail-status")).includes("Healthy"));
  const tiles = textOf(el.querySelector(".conn-tiles"));
  for (const part of ["Last event", "Lag, typical", "56m", "95% arrive within 57m", "Events, last hour", String(health.events_1h), health.events_24h + " in 24 hours", "Volume, 24 hours", "Errors, 24 hours"]) assert.ok(tiles.includes(part), part);
  const figures = el.querySelectorAll("figure");
  assert.equal(figures.length, 2);
  assert.ok(textOf(figures[0]).includes("Events per hour"));
  assert.ok(textOf(figures[1]).includes("Bytes per hour"));
  assert.ok(textOf(el).includes("No errors in the last 24 hours."));
  assert.equal(el.querySelector('a[href^="#/search"]').getAttribute("href"), "#/search?q=_index%3Daws-cloudtrail");
  assert.deepEqual(loading.calls("getConnectionHealth")[0].args, [payload("connection_s3").id]);
  assert.deepEqual(a11yProblems(document), []);
  fire(buttonNamed(el, "7 days"), "click");
  assert.ok(textOf(el.querySelector("figure")).includes("Last 7 days"));
  assert.deepEqual(loading.ctx.navigations.at(-1).patch, { range: "7d" });
  assert.deepEqual(a11yProblems(document), []);
});

test("health: a failing connection shows the error with its fix", async () => {
  const { el } = await open({ getConnection: answers("connection_pull_failing"), getConnectionHealth: answers("health_pull_failing") });
  assert.ok(textOf(el.querySelector(".conn-detail-status")).includes("Failing"));
  const panel = el.querySelector(".conn-health .error-panel");
  assert.ok(textOf(panel).includes("Last error (auth)"));
  assert.ok(textOf(panel).includes("The vendor rejected the credentials (HTTP 401)"));
  assert.ok(textOf(panel).includes("Rotate the credentials of this connection."));
  assert.ok(textOf(el).includes("It has failed 3 times in a row."));
  assert.deepEqual(a11yProblems(document), []);
});

test("health: a new push source is waiting, not broken; a paused one can be resumed", async () => {
  const waiting = await open({ getConnection: answers("connection_push_waiting"), getConnectionHealth: answers("health_push_waiting") }, { query: { created: "1" } });
  assert.ok(textOf(waiting.el).includes("Waiting for the first event"));
  assert.ok(textOf(waiting.el).includes("Send a first event with the token you copied"));
  assert.equal(waiting.el.querySelector(".conn-wait").dataset.state, "waiting", "the page watches for the first event");
  assert.ok(textOf(waiting.el).includes("Connected. The first events usually show here"));
  assert.ok(textOf(waiting.el.querySelector(".conn-tiles")).includes("Never"));
  assert.deepEqual(waiting.el.querySelectorAll('[role="tab"]').map((t) => textOf(t)), ["Health", "Sending", "Skipped events", "Settings"], "only a bucket has backfills");
  waiting.view.destroy();
  assert.deepEqual(a11yProblems(document), []);

  let paused = true;
  const t = await open({ getConnection: () => Promise.resolve(paused ? payload("pause") : payload("resume")), getConnectionHealth: answers("health_s3_paused"), resumeConnection: () => ((paused = false), Promise.resolve(payload("resume"))) });
  assert.ok(textOf(t.el.querySelector(".conn-detail-status")).includes("Paused"));
  assert.equal(buttonNamed(t.el, "Pause"), null);
  fire(buttonNamed(t.el, "Resume"), "click");
  await tick(8);
  assert.equal(t.calls("resumeConnection").length, 1);
  assert.ok(toasts().includes("Resumed Production CloudTrail"));
  assert.ok(buttonNamed(t.el, "Pause"), "the page reloads into the new state");
  assert.deepEqual(a11yProblems(document), []);
});

test("pause asks first, and says what pausing does", async () => {
  const t = await open(Object.assign({}, S3, { pauseConnection: answers("pause") }));
  fire(buttonNamed(t.el, "Pause"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  assert.ok(textOf(dialog).includes("Resuming continues from where it stopped"));
  assert.deepEqual(a11yProblems(document), []);
  fire(buttonNamed(dialog, "Cancel"), "click");
  await tick(2);
  assert.equal(t.calls("pauseConnection").length, 0);
  fire(buttonNamed(t.el, "Pause"), "click");
  await tick(2);
  fire(buttonNamed(overlays().querySelector('[role="dialog"]'), "Pause"), "click");
  await tick(8);
  assert.deepEqual(t.calls("pauseConnection")[0].args, [payload("connection_s3").id]);
  assert.ok(toasts().includes("Paused Production CloudTrail"));
});

test("a role without connections:write sees health and settings and no actions", async () => {
  const t = await open(S3, { me: ME.analyst, query: { tab: "settings" } });
  for (const name of ["Pause", "Rotate credentials", "Delete", "Save changes"]) assert.equal(buttonNamed(t.el, name), null, name);
  assert.ok(textOf(t.el).includes("Your role can view this connection and cannot change it."));
  assert.ok(textOf(t.el).includes("arn:aws:iam::111122223333:role/trailgrep-logs-example-a7ea"));
  assert.deepEqual(a11yProblems(document), []);
});

test("not found and no permission are said plainly", async () => {
  const missing = await open({ getConnection: rejects("error_not_found") });
  assert.ok(textOf(missing.el.querySelector(".error-panel")).includes("Could not load the connection"));
  assert.ok(buttonNamed(missing.el, "All connections"));
  assert.deepEqual(a11yProblems(document), []);
  const denied = await open({ getConnection: () => Promise.reject(Object.assign(new Error("Your role does not allow reading connections."), { status: 403, code: "forbidden", needs: ["connections:read"] })) });
  assert.ok(textOf(denied.el.querySelector('[data-state="forbidden"]')).includes("connections:read"));
  assert.deepEqual(a11yProblems(document), []);
  const sick = await open({ getConnection: answers("connection_s3"), getConnectionHealth: () => Promise.reject(Object.assign(new Error("Metering is not available."), { status: 503, code: "unavailable" })) });
  assert.ok(textOf(sick.el).includes("Could not load the health of this connection"), "the page still shows the connection");
  assert.equal(textOf(sick.el.querySelector("h1")), "Production CloudTrail");
});

test("settings: save sends what changed with the version; fixed facts are shown", async () => {
  const t = await open(Object.assign({}, S3, { updateConnection: answers("update") }), { query: { tab: "settings" } });
  const panel = t.el.querySelectorAll('[role="tabpanel"]').find((p) => !p.hidden);
  assert.equal(fieldNamed(panel, "name").value, "Production CloudTrail");
  assert.equal(fieldNamed(panel, "prefix").value, "AWSLogs/");
  assert.ok(textOf(panel).includes("The source, the method and the index cannot change."));
  assert.ok(textOf(panel).includes("Read within seconds, from the notification queue"));
  type(fieldNamed(panel, "expected_cadence"), "15m");
  fire(panel.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("updateConnection")[0].args, [payload("connection_s3").id, { name: "Production CloudTrail", expected_cadence: "15m", version: 1, prefix: "AWSLogs/" }]);
  assert.ok(toasts().includes("Saved Production CloudTrail"));
  assert.deepEqual(a11yProblems(document), []);
});

test("settings: a rejected field is named under it and the input is kept", async () => {
  const taken = () => Promise.reject(Object.assign(new Error("A connection named Okta already exists. Choose another name."), { status: 409, code: "conflict", field: "name" }));
  const t = await open(Object.assign({}, S3, { updateConnection: taken }), { query: { tab: "settings" } });
  const panel = t.el.querySelectorAll('[role="tabpanel"]').find((p) => !p.hidden);
  type(fieldNamed(panel, "name"), "Okta");
  fire(panel.querySelector("form"), "submit");
  await tick(8);
  assert.ok(textOf(fieldNamed(panel, "name").closest(".field").querySelector(".field-error")).includes("already exists"));
  assert.equal(fieldNamed(panel, "name").value, "Okta");
  assert.deepEqual(a11yProblems(document), []);
});

test("rotate: a push token is replaced and the new one is shown once", async () => {
  const t = await open({ getConnection: answers("connection_push_waiting"), getConnectionHealth: answers("health_push_waiting"), rotateConnection: answers("rotate_push") });
  fire(buttonNamed(t.el, "Rotate credentials"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  assert.ok(textOf(dialog).includes("both tokens work until the new one is first used"));
  assert.deepEqual(a11yProblems(document), []);
  fire(buttonNamed(dialog, "Rotate"), "click");
  await tick(8);
  assert.deepEqual(t.calls("rotateConnection")[0].args, [payload("connection_push_waiting").id, { revoke_old: false }]);
  assert.ok(textOf(dialog).includes(payload("rotate_push").secret));
  assert.ok(buttonNamed(dialog, "Copy New token"));
  assert.ok(textOf(dialog).includes("shown only this once"));
  assert.ok(buttonNamed(dialog, "Done"));
  assert.deepEqual(a11yProblems(document), []);
});

test("rotate: a rejected credential changes nothing, shows the failed check and keeps the input", async () => {
  let reject = true;
  const t = await open({ getConnection: answers("connection_pull"), getConnectionHealth: answers("health_pull"), rotateConnection: () => (reject ? Promise.reject(Object.assign(new Error(payload("error_rotate_pull_rejected").body.error.message), payload("error_rotate_pull_rejected").body.error, { status: 422 })) : Promise.resolve(payload("rotate_pull"))) });
  fire(buttonNamed(t.el, "Rotate credentials"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  const token = fieldNamed(dialog, "api_token");
  assert.equal(token.getAttribute("type"), "password");
  type(token, "00wrong");
  fire(buttonNamed(dialog, "Rotate"), "click");
  await tick(8);
  assert.deepEqual(t.calls("rotateConnection")[0].args[1], { config: { api_token: "00wrong" } });
  assert.ok(textOf(dialog).includes("The connection still uses the old ones."));
  assert.ok(textOf(dialog.querySelector(".conn-check.is-fail")).includes("Fix:"));
  assert.equal(token.value, "00wrong");
  assert.deepEqual(a11yProblems(document), []);
  reject = false;
  type(token, "00right");
  fire(buttonNamed(dialog, "Rotate"), "click");
  await tick(8);
  assert.equal(overlays().querySelector('[role="dialog"]'), null, "the dialog closes once the new credential is in use");
  assert.ok(toasts().includes("Credentials rotated for Okta"));
});

test("delete needs the name typed, sends it in the body, and says what stays", async () => {
  const t = await open(Object.assign({}, S3, { deleteConnection: answers("delete") }));
  fire(buttonNamed(t.el, "Delete"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  assert.ok(textOf(dialog).includes("The events already indexed stay in the index aws-cloudtrail."));
  const confirm = buttonNamed(dialog, "Delete");
  assert.equal(confirm.disabled, true);
  assert.deepEqual(a11yProblems(document), []);
  type(dialog.querySelector("input"), "production cloudtrail");
  assert.equal(confirm.disabled, true, "the name must match exactly");
  type(dialog.querySelector("input"), "Production CloudTrail");
  assert.equal(confirm.disabled, false);
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("deleteConnection")[0].args, [payload("connection_s3").id, null, { body: { name: "Production CloudTrail" } }]);
  assert.deepEqual(t.ctx.navigations.at(-1), { kind: "navigate", path: "/connections", query: {} });
  assert.ok(toasts().includes("Deleted Production CloudTrail."));
});

test("delete: a refusal stays in the dialog", async () => {
  const t = await open(Object.assign({}, S3, { deleteConnection: rejects("error_delete_wrong_name") }));
  fire(buttonNamed(t.el, "Delete"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  type(dialog.querySelector("input"), "Production CloudTrail");
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.ok(textOf(dialog).includes("nothing was deleted"));
  assert.equal(t.ctx.navigations.length, 0);
});

test("backfills: progress of each, an estimate, start with a window, cancel with a confirmation", async () => {
  const running = payload("backfill_start");
  let items = payload("backfills").items;
  const t = await open(
    Object.assign({}, S3, {
      listBackfills: () => Promise.resolve({ items, next: null }),
      estimateConnection: answers("estimate"),
      createBackfill: () => ((items = [running].concat(items)), Promise.resolve(running)),
      cancelBackfill: () => ((items = items.map((i) => (i.id === running.id ? Object.assign({}, i, { status: "cancelled" }) : i))), Promise.resolve({ deleted: true, id: running.id })),
    }),
    { query: { tab: "backfills" } },
  );
  const panel = t.el.querySelectorAll('[role="tabpanel"]').find((p) => !p.hidden);
  assert.deepEqual(t.calls("listBackfills")[0].args[0], { connection_id: payload("connection_s3").id, limit: 100 });
  const done = panel.querySelector("li[data-backfill]");
  assert.ok(textOf(done).includes("Done"));
  assert.equal(done.querySelector('[role="progressbar"]').getAttribute("aria-valuenow"), "100");
  assert.ok(textOf(done).includes("2 of 2 files, 5 events"));
  assert.deepEqual(a11yProblems(document), []);

  fire(buttonNamed(panel, "Estimate first"), "click");
  await tick(8);
  assert.deepEqual(t.calls("estimateConnection")[0].args[0], { connection_id: payload("connection_s3").id });
  assert.ok(textOf(panel).includes("About 2 files"));

  const since = fieldNamed(panel, "since");
  since.value = "2026-12-01";
  fire(panel.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("createBackfill")[0].args[0], { connection_id: payload("connection_s3").id, since: "2026-12-01T00:00:00Z" });
  assert.ok(toasts().includes("Backfill started"));
  const first = panel.querySelector("li[data-backfill]");
  assert.equal(first.dataset.backfill, running.id);
  assert.ok(textOf(first).includes("Waiting to start"));
  assert.ok(textOf(first).includes("an unknown number of files"));
  fire(buttonNamed(first, "Cancel this backfill"), "click");
  await tick(2);
  const dialog = overlays().querySelector('[role="dialog"]');
  assert.ok(textOf(dialog).includes("files already read are not read twice"));
  fire(buttonNamed(dialog, "Cancel the backfill"), "click");
  await tick(8);
  assert.deepEqual(t.calls("cancelBackfill")[0].args, [running.id]);
  assert.ok(textOf(panel.querySelector("li[data-backfill]")).includes("Cancelled"));
  assert.deepEqual(a11yProblems(document), []);
});
