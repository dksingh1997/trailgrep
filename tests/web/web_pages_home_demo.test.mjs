// pages/home: the line that says demo data is loaded and removes it. Shown only to a
// caller who may remove it (settings:write, as DELETE /v1/demo asks) and only when
// GET /v1/demo says the demo is there. The answers are the real server's
// (web/mock/GET_v1_demo.json, web/mock/DELETE_v1_demo.json); the refusal is the one
// src/trailgrep/api/routes/demo.py sends while a load is running.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire } from "./fakedom.mjs";
import { WEB, fixture, makeCtx, a11yProblems } from "./helpers.mjs";

const { document } = installDom();
const home = await import(join(WEB, "pages", "home", "index.js"));
const demo = await import(join(WEB, "pages", "home", "demo.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const HOME = fixture("GET_v1_home.json");
const DEMO = fixture("GET_v1_demo.json");
const REMOVED = fixture("DELETE_v1_demo.json");
const ME = fixture("_me.json");
const ABSENT = { present: false, state: "absent", summary: null, progress: null, error: null };
const BUSY = { error: { code: "demo_busy", message: "The demo is being loaded right now. Remove it when that has finished." } };

function reset() {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
}

async function open(api, role) {
  reset();
  const calls = { getHome: 0, getDemo: 0, removeDemoData: 0 };
  const count = (name, answer) => async (...args) => { calls[name] += 1; return answer(...args); };
  const ctx = await makeCtx({
    me: ME[role || "admin"],
    api: {
      getHome: count("getHome", async () => HOME),
      getDemo: count("getDemo", api.getDemo || (async () => DEMO)),
      removeDemoData: count("removeDemoData", api.removeDemoData || (async () => REMOVED)),
    },
  });
  const page = home.render(ctx);
  document.getElementById("app").appendChild(page.el);
  await tick(6);
  const line = page.el.querySelector(".home-demo");
  const button = () => Array.from(line.querySelectorAll("button")).find((b) => textOf(b) === "Remove demo data") || null;
  return { ctx, page, calls, line, button };
}

const dialog = () => document.getElementById("overlays").querySelector('[role="dialog"]');
const press = (label) => fire(Array.from(dialog().querySelectorAll("button")).find((b) => textOf(b) === label), "click");

test("the fixtures are the server's: a loaded demo and what removing it answers", () => {
  assert.equal(DEMO.state, "ready");
  assert.equal(DEMO.present, true);
  assert.ok(typeof REMOVED.line === "string" && REMOVED.line.startsWith("Demo data removed"));
  assert.ok(Array.isArray(REMOVED.left) && REMOVED.removed);
  assert.ok(ME.admin.permissions.includes("*") || ME.admin.permissions.includes(demo.DEMO_PERMISSION));
  const holds = demo.demoHolds(DEMO.summary);
  assert.ok(holds[0].startsWith(DEMO.summary.indexes.length + " indexes with their "), holds[0]);
  assert.ok(holds.includes(DEMO.summary.connections + " connections"));
  assert.ok(holds.includes(DEMO.summary.cases.length + " cases"));
  assert.deepEqual(demo.demoHolds(null), []);
});

test("an administrator with demo data sees one line and a button", async () => {
  const t = await open({});
  assert.equal(t.line.hidden, false);
  assert.match(textOf(t.line), /^Demo data is loaded\.\s*Remove demo data$/);
  assert.ok(t.button());
  assert.equal(t.calls.getDemo, 1);
  assert.deepEqual(a11yProblems(document), []);
  t.page.destroy();
});

test("nothing is shown without demo data, while it is being loaded, or when the state cannot be read", async () => {
  for (const answer of [async () => ABSENT, async () => Object.assign({}, ABSENT, { state: "seeding", progress: { step: "events" } }), async () => { throw errorFromResponse(500, { error: { code: "internal", message: "Something went wrong." } }, "GET", "/v1/demo"); }]) {
    const t = await open({ getDemo: answer });
    assert.equal(t.line.hidden, true);
    assert.equal(textOf(t.line), "");
    assert.equal(t.button(), null);
    assert.ok(t.page.el.querySelector("section[data-panel]"), "Home itself is drawn");
    assert.deepEqual(a11yProblems(document), []);
    t.page.destroy();
  }
});

test("a reader is shown nothing and the server is not asked", async () => {
  for (const role of ["reader", "analyst"]) {
    const t = await open({}, role);
    assert.equal(t.line.hidden, true);
    assert.equal(textOf(t.line), "");
    assert.equal(t.calls.getDemo, 0, role + " cannot remove the demo, so its state is not read");
    t.page.destroy();
  }
});

test("the button asks first; cancel changes nothing", async () => {
  const t = await open({});
  fire(t.button(), "click");
  await tick(2);
  const asked = dialog();
  assert.match(textOf(asked.querySelector("h2")), /Remove the demo data\?/);
  const text = textOf(asked);
  assert.ok(text.includes(DEMO.summary.indexes.length + " indexes with their "), text);
  assert.ok(text.includes(DEMO.summary.connections + " connections"));
  assert.ok(text.includes(DEMO.summary.rules.toLocaleString("en-US") + " rules") || text.includes(DEMO.summary.rules + " rules"));
  assert.ok(text.includes(DEMO.summary.alerts.total + " alerts"));
  assert.ok(text.includes(DEMO.summary.cases.length + " cases"));
  assert.match(text, /Nothing you added yourself is touched\./);
  assert.match(text, /built-in indexes \(detections, usage and the audit log\) stay until the retention of each index removes them/);
  assert.deepEqual(a11yProblems(document), []);
  press("Cancel");
  await tick(4);
  assert.equal(t.calls.removeDemoData, 0);
  assert.equal(Boolean(dialog()), false);
  assert.ok(t.button(), "the line is still there");
  t.page.destroy();
});

test("confirming removes the demo, says the server's line and reads Home again", async () => {
  const t = await open({});
  assert.equal(t.calls.getHome, 1);
  fire(t.button(), "click");
  await tick(2);
  press("Remove demo data");
  await tick(8);
  assert.equal(t.calls.removeDemoData, 1);
  assert.ok(textOf(document.getElementById("toasts")).includes(REMOVED.line), "the toast is the server's sentence");
  assert.equal(t.line.hidden, true);
  assert.equal(textOf(t.line), "");
  assert.equal(t.calls.getHome, 2, "Home is read again");
  assert.deepEqual(a11yProblems(document), []);
  t.page.destroy();
});

test("a refusal shows the server's message and leaves the line", async () => {
  const t = await open({ removeDemoData: async () => { throw errorFromResponse(409, BUSY, "DELETE", "/v1/demo"); } });
  fire(t.button(), "click");
  await tick(2);
  press("Remove demo data");
  await tick(8);
  assert.equal(t.calls.removeDemoData, 1);
  assert.match(textOf(t.line), /Could not remove the demo data: The demo is being loaded right now\. Remove it when that has finished\./);
  assert.ok(t.button(), "it can be tried again");
  assert.equal(t.line.hidden, false);
  assert.equal(t.calls.getHome, 1, "Home is not read again");
  assert.equal(textOf(document.getElementById("toasts")), "");
  assert.deepEqual(a11yProblems(document), []);
  t.page.destroy();
});
