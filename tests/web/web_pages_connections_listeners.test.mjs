// Syslog listeners (pages/connections/listeners.js): the tab of the Connections page with
// each listener's status and counters, add, change, turn on and off, delete, what the
// server refuses under the field it names, and what a role without connections:write
// sees. Over the server's own answers (payloads/connections/capture_intake.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire, key } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, fieldNamed, payload, rejects, resetPage } from "./payloads/connections/kit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "connections", "index.js"));
const im = await import(join(WEB, "pages", "connections", "intake_model.js"));
const overlays = () => document.getElementById("overlays");
const dialogNow = () => overlays().querySelector('[role="dialog"]');
const toasts = () => textOf(document.getElementById("toasts"));

const LISTED = payload("intake_listeners");
const FIRST = LISTED.items[0];
// The push connections a listener can hand its lines to: the syslog one is among them.
const pushed = () => Promise.resolve({ items: [payload("intake_connection_syslog")], next: null });

async function open(api, options) {
  resetPage(document);
  const o = options || {};
  const ctx = await makeCtx({ api: Object.assign({ listIntakeListeners: answers("intake_listeners"), listConnections: pushed }, api), me: o.me || ME.admin, query: { tab: "listeners" }, path: "/connections" });
  const view = page.render(ctx);
  document.getElementById("app").appendChild(view.el);
  await tick(8);
  return { ctx, view, el: view.el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

const errorOf = (root, name) => textOf(fieldNamed(root, name).closest(".field").querySelector(".field-error"));

test("the form's values become the body the server takes, and its answers become words", () => {
  const values = Object.assign(im.listenerValues(null), { name: " Firewall syslog ", port: "6514", protocol: "tls", receiver_id: "cr_1", allow: "10.0.0.0/8, 192.0.2.10\n", cert: "/etc/trailgrep/tls/fullchain.crt", key: "/etc/trailgrep/tls/private.key" });
  assert.deepEqual(im.listenerBody(values), { name: "Firewall syslog", protocol: "tls", port: 6514, receiver_id: "cr_1", allow: ["10.0.0.0/8", "192.0.2.10"], enabled: true, tls: { cert: "/etc/trailgrep/tls/fullchain.crt", key: "/etc/trailgrep/tls/private.key" } });
  assert.deepEqual(Object.keys(im.listenerProblems({ name: "", port: "0", protocol: "tls" })), ["name", "port", "receiver_id", "cert", "key"]);
  assert.deepEqual(im.listenerProblems(values), {});
  assert.equal(im.listenerField("tls"), "cert");
  assert.equal(im.listenerStatus(LISTED.items[1]).word, "Failed");
  assert.equal(im.listenerAddress(FIRST), "UDP port 5514 on every address");
  assert.deepEqual(im.droppedReasons({ dropped: { too_large: 0, not_allowed: 7, malformed: 2 } }).map((r) => r.reason), ["not_allowed", "malformed"]);
});

test("the tab lists every listener: where it listens, whether it does, where its lines go", async () => {
  const t = await open({});
  assert.deepEqual(t.calls("listConnections")[0].args[0], { method: "push", limit: 500 });
  const cards = t.el.querySelectorAll("li[data-listener]");
  assert.equal(cards.length, 2);
  const first = textOf(cards[0]);
  for (const part of ["Firewall syslog", "Listening", "UDP port 5514 on every address", "10.0.0.0/8", "0 lines, 0 accepted", "Never"]) assert.ok(first.includes(part), part);
  assert.equal(cards[0].querySelector("a").getAttribute("href"), "#/connections/" + payload("intake_connection_syslog").id, "the connection it feeds is a link");
  const second = textOf(cards[1]);
  assert.ok(second.includes("Failed"));
  assert.ok(second.includes("Why it failed: The server is not allowed to listen on TCP port 6010"), "a failure says why");
  assert.ok(textOf(t.el).includes("2 listeners, 1 failed to start"));
  assert.deepEqual(a11yProblems(document), []);
});

test("add a listener: Enter sends the form, the right request goes out, Escape closes the dialog", async () => {
  const t = await open({ createIntakeListener: answers("intake_listener_create") });
  fire(buttonNamed(t.el, "Add a syslog listener"), "click");
  await tick(2);
  const dialog = dialogNow();
  assert.ok(textOf(dialog).includes("Add a syslog listener"));
  assert.deepEqual(a11yProblems(document), []);
  fire(dialog.querySelector("form"), "submit");
  await tick(4);
  assert.equal(errorOf(dialog, "name"), "Give the listener a name.");
  assert.equal(errorOf(dialog, "receiver_id"), "Choose the connection the lines go to.");
  assert.equal(t.calls("createIntakeListener").length, 0, "nothing is sent while the form is not complete");

  type(fieldNamed(dialog, "name"), "Core switches");
  const receiver = fieldNamed(dialog, "receiver_id");
  receiver.value = FIRST.receiver_id;
  fire(receiver, "change");
  const protocol = fieldNamed(dialog, "protocol");
  protocol.value = "tcp";
  fire(protocol, "change");
  type(fieldNamed(dialog, "port"), "6010");
  type(fieldNamed(dialog, "allow"), "10.0.0.0/8\n192.0.2.0/24");
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("createIntakeListener")[0].args[0], { name: "Core switches", protocol: "tcp", port: 6010, receiver_id: FIRST.receiver_id, allow: ["10.0.0.0/8", "192.0.2.0/24"], enabled: true });
  assert.equal(dialogNow(), null, "the dialog closes once it is saved");
  assert.ok(toasts().includes("Added the listener"));
  assert.equal(t.calls("listIntakeListeners").length, 2, "the list is read again");

  fire(buttonNamed(t.el, "Add a syslog listener"), "click");
  await tick(2);
  key(dialogNow(), "Escape");
  await tick(2);
  assert.equal(dialogNow(), null);
});

test("what the server refuses lands under the field it names, and the input is kept", async () => {
  const cases = [
    ["error_listener_port_in_use", "port", "UDP port 5514 is already used by the listener"],
    ["error_listener_cannot_listen", "port", "The server is not allowed to listen on TCP port 6010"],
    ["error_listener_name_taken", "name", "A listener named 'Firewall syslog' already exists"],
    ["error_listener_allow", "allow", "is not a CIDR block"],
  ];
  for (const [name, field, words] of cases) {
    const t = await open({ createIntakeListener: rejects(name) });
    fire(buttonNamed(t.el, "Add a syslog listener"), "click");
    await tick(2);
    const dialog = dialogNow();
    type(fieldNamed(dialog, "name"), "Firewall syslog");
    const receiver = fieldNamed(dialog, "receiver_id");
    receiver.value = FIRST.receiver_id;
    fire(receiver, "change");
    type(fieldNamed(dialog, "allow"), "ten dot zero");
    fire(dialog.querySelector("form"), "submit");
    await tick(8);
    assert.ok(errorOf(dialog, field).includes(words), name);
    assert.equal(fieldNamed(dialog, field).getAttribute("aria-invalid"), "true");
    assert.equal(fieldNamed(dialog, "name").value, "Firewall syslog");
    assert.ok(dialogNow(), "the dialog stays open");
    assert.deepEqual(a11yProblems(document), []);
  }

  // A TLS listener: the page asks for the two files before the server has to.
  const tls = await open({ createIntakeListener: rejects("error_listener_tls") });
  fire(buttonNamed(tls.el, "Add a syslog listener"), "click");
  await tick(2);
  const dialog = dialogNow();
  assert.equal(fieldNamed(dialog, "cert").closest(".field").hidden, true, "no certificate fields for UDP");
  const protocol = fieldNamed(dialog, "protocol");
  protocol.value = "tls";
  fire(protocol, "change");
  assert.equal(fieldNamed(dialog, "cert").closest(".field").hidden, false);
  type(fieldNamed(dialog, "name"), "Encrypted syslog");
  const receiver = fieldNamed(dialog, "receiver_id");
  receiver.value = FIRST.receiver_id;
  fire(receiver, "change");
  fire(dialog.querySelector("form"), "submit");
  await tick(4);
  assert.ok(errorOf(dialog, "cert").includes("needs the path of its certificate file"));
  assert.equal(tls.calls("createIntakeListener").length, 0);
  type(fieldNamed(dialog, "cert"), "/etc/trailgrep/tls/fullchain.crt");
  type(fieldNamed(dialog, "key"), "/etc/trailgrep/tls/private.key");
  fire(dialog.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(tls.calls("createIntakeListener")[0].args[0].tls, { cert: "/etc/trailgrep/tls/fullchain.crt", key: "/etc/trailgrep/tls/private.key" });
  assert.ok(errorOf(dialog, "cert").includes("A tls listener needs"), "the server's refusal of `tls` is under the certificate");
});

test("turn off asks first and sends the whole listener back; delete says what stays", async () => {
  const t = await open({ updateIntakeListener: answers("intake_listener_disabled"), deleteIntakeListener: () => Promise.resolve(null) });
  fire(buttonNamed(t.el, "Turn off Firewall syslog"), "click");
  await tick(2);
  assert.ok(textOf(dialogNow()).includes("Its port closes. Lines that senders send while it is off are lost"));
  assert.deepEqual(a11yProblems(document), []);
  fire(buttonNamed(dialogNow(), "Turn off"), "click");
  await tick(8);
  assert.deepEqual(t.calls("updateIntakeListener")[0].args, [FIRST.id, { name: "Firewall syslog", protocol: "udp", port: 5514, receiver_id: FIRST.receiver_id, allow: ["10.0.0.0/8"], enabled: false, host: "0.0.0.0" }]);
  assert.ok(toasts().includes("Firewall syslog is off"));

  fire(buttonNamed(t.el, "Delete Switches"), "click");
  await tick(2);
  assert.ok(textOf(dialogNow()).includes("The connection it fed and the events already stored stay."));
  fire(buttonNamed(dialogNow(), "Cancel"), "click");
  await tick(2);
  assert.equal(t.calls("deleteIntakeListener").length, 0, "Cancel deletes nothing");
  fire(buttonNamed(t.el, "Delete Switches"), "click");
  await tick(2);
  fire(buttonNamed(dialogNow(), "Delete the listener"), "click");
  await tick(8);
  assert.deepEqual(t.calls("deleteIntakeListener")[0].args, [LISTED.items[1].id]);
  assert.ok(toasts().includes("Deleted the listener Switches"));
});

test("a listener that is off can be turned on; a failed change is said", async () => {
  const off = Object.assign({}, payload("intake_listener_disabled"));
  const t = await open({ listIntakeListeners: () => Promise.resolve({ items: [off], next: null, total: 1 }), updateIntakeListener: rejects("error_listener_port_in_use") });
  assert.ok(textOf(t.el.querySelector("li[data-listener]")).includes("Off"));
  fire(buttonNamed(t.el, "Turn on Firewall syslog"), "click");
  await tick(8);
  assert.equal(t.calls("updateIntakeListener")[0].args[1].enabled, true);
  assert.ok(toasts().includes("Could not turn on Firewall syslog: UDP port 5514 is already used"));
  assert.deepEqual(a11yProblems(document), []);
});

test("without connections:write the listeners are shown and nothing can be changed", async () => {
  const t = await open({}, { me: ME.analyst });
  assert.equal(t.el.querySelectorAll("li[data-listener]").length, 2);
  for (const name of ["Add a syslog listener", "Turn off Firewall syslog", "Change Firewall syslog", "Delete Firewall syslog"]) assert.equal(buttonNamed(t.el, name), null, name);
  assert.deepEqual(a11yProblems(document), []);

  const none = await open({ listIntakeListeners: answers("intake_listeners_empty") }, { me: ME.analyst });
  assert.ok(textOf(none.el).includes("No syslog listener yet"));
  assert.ok(textOf(none.el).includes("Your role can view listeners and cannot add one."));
  assert.deepEqual(a11yProblems(document), []);
});

test("empty: someone who can add is led to a syslog source first, then to the form; a failure has Retry", async () => {
  const first = await open({ listIntakeListeners: answers("intake_listeners_empty"), listConnections: () => Promise.resolve({ items: [], next: null }) });
  assert.equal(buttonNamed(first.el.querySelector(".empty"), "Connect a syslog source").getAttribute("href"), "#/connections?tab=catalog&q=syslog&method=push");
  assert.ok(textOf(first.el).includes("A listener needs a push connection to hand its lines to"));
  assert.deepEqual(a11yProblems(document), []);

  const ready = await open({ listIntakeListeners: answers("intake_listeners_empty") });
  assert.ok(buttonNamed(ready.el.querySelector(".empty"), "Add a syslog listener"));

  let fail = true;
  const broken = await open({ listIntakeListeners: () => (fail ? Promise.reject(Object.assign(new Error("The intake service is not running."), { status: 503, code: "unavailable" })) : Promise.resolve(LISTED)) });
  assert.ok(textOf(broken.el.querySelector(".error-panel")).includes("Could not load the syslog listeners"));
  fail = false;
  fire(buttonNamed(broken.el, "Retry"), "click");
  await tick(8);
  assert.equal(broken.el.querySelectorAll("li[data-listener]").length, 2);
});
