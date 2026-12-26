// A push source from "How will you send it?" to its first event: the tool picker and its
// snippet (pages/connections/senders.js, setup_send.js), the snippet filled with the real
// receiver and the token once the connection exists, and the live wait for the first
// event (first_event.js). Over the server's own answers, captured by
// tests/web/payloads/connections/capture_intake.py.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, fieldNamed, payload, rejects, resetPage, settingsPayload } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "connections", "setup.js"));
const detail = await import(join(WEB, "pages", "connections", "detail.js"));
const im = await import(join(WEB, "pages", "connections", "intake_model.js"));

// GET /v1/intake/endpoints as the server answers it: bare, for a receiver, for a listener.
const doors = (query) => Promise.resolve(payload(query && query.listener_id ? "intake_endpoints_listener" : query && query.receiver_id ? "intake_endpoints_receiver" : "intake_endpoints"));

const BASE = {
  listSources: answers("sources"),
  listIndexes: () => Promise.resolve({ items: [], next: null }),
  getSetting: () => Promise.resolve(settingsPayload("setting_pricing")),
  listIntakeEndpoints: doors,
};

async function open(api, query, me) {
  resetPage(document);
  const ctx = await makeCtx({ api: Object.assign({}, BASE, api), me: me || ME.admin, query: query || {}, path: "/connections/new" });
  const view = page.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(8);
  const el = view.el;
  return {
    ctx,
    view,
    el,
    step: () => el.querySelector(".conn-step").dataset.step,
    field: (name) => fieldNamed(el, name),
    click: async (name) => {
      const b = buttonNamed(el, name);
      assert.ok(b, "a control named " + name);
      fire(b, "click");
      await tick(8);
    },
    fill: (name, value) => type(fieldNamed(el, name), value),
    errorOf: (name) => textOf(fieldNamed(el, name).closest(".field").querySelector(".field-error")),
    calls: (name) => ctx.calls.filter((c) => c.name === name),
    tool: (id) => el.querySelector('label[data-tool="' + id + '"] input'),
    snippet: () => textOf(el.querySelector(".conn-sender .code-pre")),
  };
}

const JSON_PUSH = { source: "custom:json", method: "push", step: "access" };
const SYSLOG_PUSH = { source: "syslog:rfc5424", method: "push", step: "access" };

test("the doors become tools; a snippet is filled with what is known and says what is left", () => {
  const items = payload("intake_endpoints").items;
  const tools = im.toolChoices(items);
  assert.deepEqual(tools.map((t) => t.id), ["fluent_bit", "vector", "otel_collector", "filebeat", "logstash", "rsyslog", "syslog_ng", "splunk", "shell"]);
  assert.deepEqual(tools.find((t) => t.id === "vector").routes.map((r) => r.door.id), ["http", "splunk_hec", "otlp", "elastic", "syslog"]);
  assert.equal(im.isSyslogSource("syslog:rfc5424", items), true);
  assert.equal(im.isSyslogSource("custom:json", items), false);
  assert.equal(im.defaultTool(tools, true), "rsyslog");
  const curl = items[0].snippets[0].text;
  const filled = im.fillSnippet(curl, { token: "trailgrep_push_example", receiverId: "cr_1" });
  assert.ok(filled.includes("/v1/collect/http/cr_1'") && filled.includes("Bearer trailgrep_push_example"));
  assert.deepEqual(im.leftToFill(filled), []);
  assert.equal(im.leftToFill(curl).length, 2, "the token and the receiver are named until they are known");
  assert.equal(im.fillSnippet("http://<host>:8280/x", { host: "siem.example.com" }), "http://siem.example.com:8280/x");
  assert.equal(im.pageHost({ protocol: "https:", hostname: "siem.example.com" }), "siem.example.com");
  assert.equal(im.pageHost({ protocol: "file:", hostname: "" }), null);
});

test("how will you send it: pick a tool and see its settings; a JSON source is not offered syslog", async () => {
  const t = await open({}, JSON_PUSH);
  assert.equal(t.step(), "access");
  assert.ok(textOf(t.el).includes("How will you send it?"));
  assert.deepEqual(t.calls("listIntakeEndpoints")[0].args, []);
  const tools = t.el.querySelectorAll("label[data-tool]").map((l) => l.dataset.tool);
  assert.deepEqual(tools, ["fluent_bit", "vector", "otel_collector", "filebeat", "logstash", "splunk", "shell"], "rsyslog and syslog-ng are for a syslog source");
  assert.equal(t.tool("fluent_bit").checked, true, "the first tool is chosen");
  assert.ok(t.snippet().includes("URI /v1/collect/http/<receiver_id>"));
  assert.ok(textOf(t.el.querySelector(".conn-left")).includes("<token>: the connection's token"));
  assert.equal(fieldNamed(t.el, "listener_wanted"), null, "no listener for a source that is not syslog");

  t.tool("vector").checked = true;
  fire(t.tool("vector"), "change");
  assert.ok(t.snippet().includes("[sinks.trailgrep]"));
  assert.ok(textOf(t.el.querySelector(".conn-left")).includes("<your source or transform>"));
  const door = t.field("door");
  assert.deepEqual(door.querySelectorAll("option").map((o) => o.value), ["http", "splunk_hec", "otlp", "elastic"]);
  door.value = "splunk_hec";
  fire(door, "change");
  assert.ok(t.snippet().includes('type = "splunk_hec_logs"'));
  assert.ok(buttonNamed(t.el, "Copy Vector (splunk_hec_logs sink)"), "the settings can be copied");
  assert.deepEqual(a11yProblems(document), []);

  await t.click("Continue");
  assert.equal(t.step(), "index", "a push source has no access to test");
  assert.ok(globalThis.sessionStorage.getItem("trailgrep.connections.setup").includes('"tool":"vector"'), "the choice is kept for the next steps");
});

test("how will you send it: a pasted sample shows what would be skipped; a refusal lands under the sample", async () => {
  const t = await open({ previewConnection: answers("rejects_preview") }, JSON_PUSH);
  await t.click("Check the sample");
  assert.equal(t.errorOf("samples"), "Paste one or more events first.");
  assert.equal(t.calls("previewConnection").length, 0);
  t.fill("samples", '{"timestamp": "2026-12-20T11:00:01Z", "n": 1}\n[1, 2]');
  await t.click("Check the sample");
  assert.deepEqual(t.calls("previewConnection")[0].args[0], { source_type: "custom:json", method: "push", samples: [{ timestamp: "2026-12-20T11:00:01Z", n: 1 }, "[1, 2]"], index: "custom-json", limit: 5 });
  const notes = t.el.querySelector(".conn-skip-notes");
  assert.ok(textOf(notes).includes("What would be skipped, and why"));
  assert.ok(textOf(notes).includes("2 records could not be split into fields"));
  assert.ok(textOf(notes).includes("under Skipped events on the connection's page"));
  assert.ok(textOf(t.el).includes("2 not split into fields"));
  assert.equal(t.el.querySelectorAll(".conn-pane").length, 3, "the first event is shown raw, parsed and normalised");
  assert.deepEqual(a11yProblems(document), []);

  const bad = await open({ previewConnection: rejects("error_preview_nothing_yet") }, JSON_PUSH);
  bad.fill("samples", "x");
  await bad.click("Check the sample");
  assert.ok(bad.errorOf("samples").includes("Nothing has arrived for this push source yet"));
  assert.equal(bad.field("samples").value, "x", "the input is kept");
  assert.deepEqual(a11yProblems(document), []);
});

test("the sender settings failing to load is said, with Retry, and does not block the flow", async () => {
  let fail = true;
  const t = await open({ listIntakeEndpoints: (q) => (fail ? Promise.reject(Object.assign(new Error("The intake service is not running."), { status: 503, code: "unavailable" })) : doors(q)) }, JSON_PUSH);
  assert.ok(textOf(t.el.querySelector(".error-panel")).includes("Could not load the sender settings"));
  assert.ok(textOf(t.el).includes("You can continue without them"));
  assert.deepEqual(a11yProblems(document), []);
  fail = false;
  await t.click("Retry");
  assert.equal(t.el.querySelector(".error-panel"), null);
  assert.ok(t.tool("fluent_bit"));
});

test("a syslog source: the listener is offered, checked in the page, and made with the connection", async () => {
  const created = payload("intake_create_push_syslog");
  let arrived = false;
  const t = await open(
    {
      createIndex: () => Promise.resolve({}),
      createConnection: () => Promise.resolve(created),
      createIntakeListener: answers("intake_listener_create"),
      getConnection: () => Promise.resolve(arrived ? payload("rejects_connection") : payload("intake_connection_syslog")),
      previewConnection: answers("rejects_first_event"),
    },
    SYSLOG_PUSH,
  );
  assert.equal(t.tool("rsyslog").checked, true, "a syslog source starts on rsyslog");
  assert.ok(t.snippet().includes('action(type="omfwd"'));
  assert.equal(t.field("listener_wanted").checked, true);
  assert.equal(t.field("port").value, "5514");
  assert.deepEqual(a11yProblems(document), []);

  t.fill("port", "99999");
  await t.click("Continue");
  assert.equal(t.step(), "access", "a port that cannot be is caught before anything is created");
  assert.equal(t.errorOf("port"), "Enter a port from 1 to 65535, for example 5514.");
  t.fill("port", "5514");
  t.fill("allow", "10.0.0.0/8");
  await t.click("Continue");
  assert.equal(t.step(), "index");
  await t.click("Continue");
  assert.equal(t.step(), "review");
  assert.ok(textOf(t.el).includes("UDP port 5514, opened when the connection is made"));
  assert.ok(textOf(t.el).includes("rsyslog"), "the review names the tool");
  assert.equal(t.el.querySelectorAll(".stepper-item").length, 4, "four steps");
  t.fill("name", "Firewall syslog");
  await t.click("Create connection");

  assert.deepEqual(t.calls("createConnection")[0].args[0], { source_type: "syslog:rfc5424", method: "push", index: "syslog-rfc5424", name: "Firewall syslog", retention_days: 90 });
  assert.deepEqual(t.calls("createIntakeListener")[0].args[0], { name: "Firewall syslog", protocol: "udp", port: 5514, receiver_id: created.receiver.id, allow: ["10.0.0.0/8"], enabled: true });
  const panel = t.el.querySelector("[data-created]");
  assert.ok(textOf(panel).includes(created.receiver.token), "the token is shown");
  assert.ok(buttonNamed(panel, "Copy Token"));
  assert.ok(textOf(panel).includes("shown only this once"));
  assert.ok(panel.querySelector('li[data-listener="' + payload("intake_listener_create").id + '"]'), "the listener that was made");
  // The settings are asked again for this receiver and this listener, and filled in.
  assert.deepEqual(t.calls("listIntakeEndpoints").at(-1).args[0], { receiver_id: created.receiver.id, listener_id: payload("intake_listener_create").id });
  assert.ok(t.snippet().includes('port="5514" protocol="udp"'), "the listener's own port and protocol");
  fire(t.tool("shell"), "change");
  t.tool("shell").checked = true;
  const door = fieldNamed(panel, "door");
  door.value = "http";
  fire(door, "change");
  assert.ok(t.snippet().includes("/v1/collect/http/" + created.receiver.id));
  assert.ok(t.snippet().includes("Bearer " + created.receiver.token), "the fresh token is in the snippet");
  assert.equal(panel.querySelector(".conn-left"), null, "nothing is left to fill in by hand");
  assert.deepEqual(a11yProblems(document), []);

  // The wait: still nothing, then the first event as Trailgrep read it.
  const wait = panel.querySelector(".conn-wait");
  assert.equal(wait.dataset.state, "waiting");
  await wait.check();
  assert.equal(wait.dataset.state, "waiting");
  assert.ok(textOf(wait).includes("Looked 1 time"));
  arrived = true;
  await wait.check();
  await tick(5);
  assert.equal(wait.dataset.state, "arrived");
  assert.ok(textOf(wait).includes("The first event arrived"));
  assert.deepEqual(t.calls("previewConnection").at(-1).args[0], { connection_id: created.id, limit: 1 });
  assert.equal(wait.querySelectorAll(".conn-pane").length, 3);
  assert.ok(textOf(wait).includes("alice@example.com"));
  assert.deepEqual(a11yProblems(document), []);

  // Leaving: nothing looks any more, and the token is gone from the page.
  const looked = t.calls("getConnection").length;
  t.view.destroy();
  await wait.check();
  assert.equal(t.calls("getConnection").length, looked);
  assert.equal(textOf(t.el).includes(created.receiver.token), false);
  assert.equal(globalThis.sessionStorage.getItem("trailgrep.connections.setup"), null);
});

test("a listener the server refuses is corrected right there, under the field it names", async () => {
  const created = payload("intake_create_push_syslog");
  let refuse = true;
  const t = await open(
    {
      createIndex: () => Promise.resolve({}),
      createConnection: () => Promise.resolve(created),
      createIntakeListener: (body) => (refuse ? rejects("error_listener_port_in_use")() : Promise.resolve(Object.assign({}, payload("intake_listener_create"), { port: body.port }))),
      getConnection: answers("intake_connection_syslog"),
    },
    SYSLOG_PUSH,
  );
  await t.click("Continue"); // index
  await t.click("Continue"); // review
  t.fill("name", "Firewall syslog");
  await t.click("Create connection");
  const panel = t.el.querySelector("[data-created]");
  assert.ok(textOf(panel).includes("its syslog listener could not be added"));
  assert.ok(textOf(fieldNamed(panel, "port").closest(".field").querySelector(".field-error")).includes("UDP port 5514 is already used by the listener"));
  assert.equal(fieldNamed(panel, "port").getAttribute("aria-invalid"), "true");
  assert.ok(textOf(panel).includes(created.receiver.token), "the token is still shown: the connection exists");
  assert.deepEqual(a11yProblems(document), []);

  refuse = false;
  type(fieldNamed(panel, "port"), "5515");
  fire(panel.querySelector("form"), "submit");
  await tick(8);
  assert.equal(t.calls("createIntakeListener").at(-1).args[0].port, 5515);
  assert.ok(panel.querySelector("li[data-listener]"));
  assert.equal(panel.querySelector("form"), null);
  t.view.destroy();
});

test("a connection's page: a waiting push source is watched, and Sending has its settings without the token", async () => {
  resetPage(document);
  const connection = payload("intake_connection_syslog");
  const ctx = await makeCtx({
    api: { getConnection: () => Promise.resolve(connection), getConnectionHealth: answers("health_push_waiting"), listIntakeEndpoints: doors, listIntakeListeners: answers("intake_listeners"), listConnectionRejects: answers("rejects_none") },
    me: ME.analyst,
    query: { tab: "sending" },
    params: { id: connection.id },
    path: "/connections/x",
  });
  const view = detail.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(10);
  const el = view.el;
  assert.equal(el.querySelector(".conn-wait").dataset.state, "waiting");
  const sending = el.querySelector(".conn-sending");
  assert.deepEqual(ctx.calls.filter((c) => c.name === "listIntakeEndpoints")[0].args[0], { receiver_id: connection.receiver.id, listener_id: payload("intake_listeners").items[0].id });
  assert.ok(textOf(sending).includes("Trailgrep keeps only a hash of the token"));
  assert.ok(textOf(sending.querySelector(".conn-sender .code-pre")).includes('port="5514" protocol="udp"'), "a syslog line needs no token");
  const vector = sending.querySelector('label[data-tool="vector"] input');
  vector.checked = true;
  fire(vector, "change");
  const door = fieldNamed(sending, "door");
  door.value = "http";
  fire(door, "change");
  assert.ok(textOf(sending.querySelector(".conn-sender .code-pre")).includes("/v1/collect/http/" + connection.receiver.id));
  assert.ok(textOf(sending.querySelector(".conn-left")).includes("<token>"), "the token is the one thing Trailgrep cannot fill in");
  assert.equal(textOf(sending.querySelector(".conn-sender")).includes("<receiver_id>"), false);
  assert.equal(sending.querySelectorAll("li[data-listener]").length, 2, "its listeners");
  assert.ok(textOf(sending).includes("Why it failed: The server is not allowed to listen on TCP port 6010"));
  assert.equal(buttonNamed(sending, "Add a syslog listener"), null, "an analyst reads and cannot add");
  assert.equal(buttonNamed(sending, "Delete Switches"), null);
  assert.deepEqual(a11yProblems(document), []);
  view.destroy();
});
