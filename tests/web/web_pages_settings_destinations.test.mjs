// pages/settings/sinks.js: alert destinations. The list with delivery state, the type
// gallery, a form drawn from each type's schema, test send and preview.
//
// sink_types.json and sink_preview*.json are marked "_handwritten": the server has no
// route that returns them yet; capture.py builds them from trailgrep.sinks.base.sink_schemas()
// and trailgrep.sinks.preview.render_preview(), the code such a route would call.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, fieldNamed, payload, rejects, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "settings", "sinks.js"));
const overlays = () => document.getElementById("overlays");
const panel = () => overlays().querySelectorAll('[role="dialog"]').at(-1) || null;
const toasts = () => textOf(document.getElementById("toasts"));
const TYPES = payload("sink_types").items;

async function open(api, me) {
  resetPage(document);
  const ctx = await makeCtx({ api: Object.assign({ listSinks: answers("sinks"), listSinkTypes: answers("sink_types") }, api), me: me || ME.admin, path: "/settings/sinks" });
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

test("destinations: each with its type and whether it delivers; a failing one says why and what to do", async () => {
  const t = await open({});
  const sinks = payload("sinks").items;
  assert.equal(t.el.querySelectorAll("li[data-sink]").length, sinks.length);
  const slack = t.el.querySelector('li[data-sink="' + sinks[0].id + '"]');
  assert.ok(textOf(slack).includes("Security alerts"));
  assert.ok(textOf(slack).includes("Slack"));
  assert.ok(textOf(slack).includes("Delivering"));
  assert.ok(textOf(slack).includes("Alerts of medium severity and above"));
  const soar = t.el.querySelector('li[data-sink="' + sinks[1].id + '"]');
  assert.ok(textOf(soar).includes("Failing"));
  assert.ok(textOf(soar.querySelector(".error-panel")).includes("HTTP 403"));
  assert.ok(textOf(soar).includes("1 failed in 24 hours"));
  assert.equal(textOf(t.el).includes("********"), false, "a stored secret is never printed");
  assert.deepEqual(a11yProblems(document), []);
});

test("the gallery offers every type the server lists", async () => {
  const t = await open({});
  const cards = t.el.querySelectorAll("button[data-type]");
  assert.deepEqual(cards.map((c) => c.dataset.type), TYPES.map((x) => x.type));
  assert.equal(cards.length, 14);
  assert.ok(textOf(cards.find((c) => c.dataset.type === "pagerduty")).includes(TYPES.find((x) => x.type === "pagerduty").summary));
  assert.deepEqual(a11yProblems(document), []);
});

test("every type's form is drawn from its schema, with a control and a label for each field", async () => {
  const t = await open({});
  for (const type of TYPES) {
    fire(t.el.querySelector('button[data-type="' + type.type + '"]'), "click");
    await tick(3);
    const d = panel();
    assert.ok(textOf(d).includes(type.label), type.type);
    for (const field of type.fields) {
      const control = fieldNamed(d, field.name);
      assert.ok(control, type.type + "." + field.name);
      if (field.secret || field.type === "secret") assert.equal(control.getAttribute("type"), "password", type.type + "." + field.name + " is a secret");
      if (field.type === "boolean") assert.equal(control.getAttribute("type"), "checkbox");
      if (field.type === "enum") assert.equal(control.localName, "select");
      if (field.type === "integer") assert.equal(control.getAttribute("type"), "number");
    }
    assert.deepEqual(a11yProblems(document), [], type.type);
    await click(d, "Cancel");
  }
});

test("add a Slack destination: the schema's fields become the config that is sent", async () => {
  const t = await open({ createSink: answers("sink_create") });
  fire(t.el.querySelector('button[data-type="slack"]'), "click");
  await tick(3);
  const d = panel();
  await click(d, "Add destination");
  assert.equal(t.calls("createSink").length, 0);
  assert.equal(textOf(fieldNamed(d, "name").closest(".field").querySelector(".field-error")), "Give the destination a name.");
  type(fieldNamed(d, "name"), "Security alerts");
  type(fieldNamed(d, "webhook_url"), "https://hooks.slack.com/services/T000/B000/XXXX");
  const sev = fieldNamed(d, "min_severity");
  sev.value = "medium";
  await click(d, "Add destination");
  const body = t.calls("createSink")[0].args[0];
  assert.equal(body.name, "Security alerts");
  assert.equal(body.type, "slack");
  assert.equal(body.config.webhook_url, "https://hooks.slack.com/services/T000/B000/XXXX");
  assert.equal(body.min_severity, "medium");
  assert.equal(body.enabled, true);
  assert.equal(panel(), null);
  assert.ok(toasts().includes("Saved the destination Security alerts"));
  assert.equal(t.calls("listSinks").length, 2);
});

test("a rejected field is named under it and the form keeps what was typed", async () => {
  const t = await open({ createSink: rejects("error_sink_url") });
  fire(t.el.querySelector('button[data-type="webhook"]'), "click");
  await tick(3);
  const d = panel();
  type(fieldNamed(d, "name"), "SOAR intake");
  type(fieldNamed(d, "url"), "http://soar.example.com/intake");
  await click(d, "Add destination");
  assert.equal(textOf(fieldNamed(d, "url").closest(".field").querySelector(".field-error")), payload("error_sink_url").body.error.message);
  assert.equal(fieldNamed(d, "url").value, "http://soar.example.com/intake");
  assert.equal(fieldNamed(d, "name").value, "SOAR intake");
  assert.ok(panel(), "the form stays open");
  assert.deepEqual(a11yProblems(document), []);
});

test("edit keeps a stored secret as it is, and sends the rest", async () => {
  const sinks = payload("sinks").items;
  const t = await open({ updateSink: answers("sink_update") });
  await click(t.el, "Edit SOAR intake");
  const d = panel();
  assert.equal(fieldNamed(d, "url").value, "https://soar.example.com/refused/intake");
  assert.equal(fieldNamed(d, "include_tags").value, "attack.*");
  assert.deepEqual(a11yProblems(document), []);
  await click(d, "Save");
  const [id, body] = t.calls("updateSink")[0].args;
  assert.equal(id, sinks[1].id);
  assert.deepEqual(body.config.hmac_secret, sinks[1].config.hmac_secret, "the marker goes back untouched");
  assert.deepEqual(body.include_tags, ["attack.*"]);
});

test("test send: delivered, and not delivered with the destination's answer and the fix", async () => {
  const sinks = payload("sinks").items;
  let answer = payload("sink_test");
  const t = await open({ testSink: () => Promise.resolve(answer) });
  await click(t.el, "Send a test message to Security alerts");
  assert.deepEqual(t.calls("testSink")[0].args, [sinks[0].id]);
  assert.ok(textOf(t.el.querySelector('li[data-sink="' + sinks[0].id + '"]')).includes("Security alerts accepted the test message."));
  assert.ok(toasts().includes("Test message delivered to Security alerts"));
  answer = payload("sink_test_failed");
  await click(t.el, "Send a test message to SOAR intake");
  const result = t.el.querySelector('li[data-sink="' + sinks[1].id + '"] .settings-sink-result');
  assert.ok(textOf(result).includes("was not delivered: HTTP 403"));
  assert.ok(textOf(result).includes("The destination rejected the credentials. Enter the secret again."));
  assert.deepEqual(a11yProblems(document), []);
});

test("preview shows the message as it will be sent; a server without the route says so", async () => {
  const t = await open({ previewSink: answers("sink_preview") });
  fire(t.el.querySelector('button[data-type="slack"]'), "click");
  await tick(3);
  let d = panel();
  type(fieldNamed(d, "webhook_url"), "https://hooks.slack.com/services/T000/B000/XXXX");
  await click(d, "Preview the message");
  assert.deepEqual(Object.keys(t.calls("previewSink")[0].args[0]), ["type", "config"]);
  const shown = d.querySelector("[data-preview]");
  const preview = payload("sink_preview");
  assert.ok(textOf(shown).includes(preview.title));
  assert.ok(textOf(shown).includes(preview.body_plain));
  assert.ok(textOf(shown).includes("198.51.100.7"));
  assert.ok(textOf(shown).includes("hooks.slack.com/[redacted]"), "the address is shown without its secret part");
  assert.deepEqual(a11yProblems(document), []);
  await click(d, "Cancel");

  const old = await open({ previewSink: () => Promise.reject(Object.assign(new Error("Not found"), { status: 404, code: "not_found" })) });
  fire(old.el.querySelector('button[data-type="slack"]'), "click");
  await tick(3);
  d = panel();
  await click(d, "Preview the message");
  assert.ok(textOf(d).includes("This server cannot draw a preview yet."));
  await click(d, "Cancel");
});

test("delete confirms; nothing yet says where alerts still show; a read-only role cannot change anything", async () => {
  const sinks = payload("sinks").items;
  const t = await open({ deleteSink: answers("sink_delete") });
  await click(t.el, "Delete Security alerts");
  assert.ok(textOf(panel()).includes("Alerts are no longer sent there."));
  await click(panel(), "Delete");
  assert.deepEqual(t.calls("deleteSink")[0].args, [sinks[0].id]);

  const empty = await open({ listSinks: answers("sinks_empty") });
  assert.ok(textOf(empty.el).includes("Alerts are not sent anywhere yet"));
  // One primary action: it leads to the types below, where the first one takes the focus.
  await click(empty.el.querySelector(".empty"), "Add a destination");
  assert.equal(document.activeElement, empty.el.querySelector("#settings-sink-types button"));
  assert.deepEqual(a11yProblems(document), []);

  const reader = await open({}, ME.analyst);
  assert.equal(reader.el.querySelectorAll("li[data-sink]").length, sinks.length);
  assert.ok(textOf(reader.el).includes("Your role can view destinations and cannot change them."));
  assert.equal(reader.el.querySelectorAll("button[data-type]").length, 0);
  assert.equal(reader.calls("listSinkTypes").length, 0);
  for (const name of ["Edit Security alerts", "Delete Security alerts", "Send a test message to Security alerts"]) assert.equal(buttonNamed(reader.el, name), null, name);
  assert.deepEqual(a11yProblems(document), []);
});

test("a server that does not list types still shows the destinations", async () => {
  const t = await open({ listSinkTypes: () => Promise.reject(Object.assign(new Error("Not found"), { status: 404, code: "not_found" })) });
  assert.equal(t.el.querySelectorAll("li[data-sink]").length, payload("sinks").items.length);
  assert.ok(textOf(t.el).includes("Could not load the destination types"));
  assert.deepEqual(a11yProblems(document), []);
});
