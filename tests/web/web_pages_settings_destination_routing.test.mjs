// pages/settings/sinks.js: an edit must not take away what the form does not show.
//
// A destination has five routing restrictions and a dozen delivery options. The form
// shows two restrictions. The server replaces a destination with what it is sent, so
// the form sends the others back as they are, and says which restrictions it keeps.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, fieldNamed, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "settings", "sinks.js"));
const panel = () => document.getElementById("overlays").querySelectorAll('[role="dialog"]').at(-1) || null;

const HIDDEN = { exclude_tags: ["drill"], rule_ids: ["aws-*"], exclude_rule_ids: ["aws-noisy"], digest_seconds: 300, rate_limit_per_minute: 30, send_resolved: true, allow_private: true, description: "The on-call channel" };

function sinks(change) {
  const all = JSON.parse(JSON.stringify(payload("sinks")));
  Object.assign(all.items[1], change);
  return all;
}

async function open(listed) {
  resetPage(document);
  const ctx = await makeCtx({ api: { listSinks: () => Promise.resolve(listed), listSinkTypes: answers("sink_types"), updateSink: answers("sink_update") }, me: ME.admin, path: "/settings/sinks" });
  const el = page.render(ctx);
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

test("an edit sends back the restrictions and options the form does not show", async () => {
  const t = await open(sinks(Object.assign({ min_severity: "high" }, HIDDEN)));
  await click(t.el, "Edit SOAR intake");
  await click(panel(), "Save");
  const [, body] = t.calls("updateSink")[0].args;
  for (const key of Object.keys(HIDDEN)) assert.deepEqual(body[key], HIDDEN[key], key + " goes back as it was");
  assert.equal(body.min_severity, "high");
  assert.deepEqual(body.include_tags, ["attack.*"]);
  for (const key of ["id", "kind", "status", "routes", "breaker", "failures_24h", "last_error"]) assert.equal(key in body, false, key + " is the server's to say");
});

test("the form says which restrictions it keeps, and nothing when there are none", async () => {
  const t = await open(sinks(HIDDEN));
  await click(t.el, "Edit SOAR intake");
  const said = textOf(panel());
  assert.match(said, /kept when you save: never alerts tagged drill; only the rules aws-\*; never the rules aws-noisy\./);
  assert.deepEqual(a11yProblems(document), []);
  assert.deepEqual(page.keptRouting({ exclude_tags: [], rule_ids: null }), []);

  const plain = await open(sinks({}));
  await click(plain.el, "Edit SOAR intake");
  assert.doesNotMatch(textOf(panel()), /kept when you save/);
});

test("every severity is sent as null, so that the server does not keep the old one", async () => {
  const t = await open(sinks({ min_severity: "high" }));
  await click(t.el, "Edit SOAR intake");
  const d = panel();
  const severity = fieldNamed(d, "min_severity");
  assert.equal(severity.value, "high");
  // The fake DOM reads a select from its options, as a browser does after a pick.
  for (const option of severity.querySelectorAll("option")) option.selected = option.getAttribute("value") === "";
  fire(severity, "change");
  await click(d, "Save");
  const [, body] = t.calls("updateSink")[0].args;
  assert.equal("min_severity" in body, true);
  assert.equal(body.min_severity, null);
});

test("a new destination names no option it was not given", async () => {
  resetPage(document);
  const ctx = await makeCtx({ api: { listSinks: answers("sinks_empty"), listSinkTypes: answers("sink_types"), createSink: answers("sink_update") }, me: ME.admin, path: "/settings/sinks" });
  const el = page.render(ctx);
  document.getElementById("app").appendChild(el);
  await tick(8);
  assert.deepEqual(page.keptRouting(null), []);
});
