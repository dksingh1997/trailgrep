// components/: table, navigation, overlays, forms and feedback, driven through the fake
// DOM the way a keyboard and a pointer would drive them.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { installDom, textOf, tick, fire, key, type, findByText, same } from "./fakedom.mjs";
import { WEB } from "./helpers.mjs";

const { document, clipboard } = installDom();
const C = await import(join(WEB, "components", "index.js"));
const { h, focusable } = await import(join(WEB, "lib", "dom.js"));
const { placePopover } = await import(join(WEB, "components", "popover.js"));

test("the app mark matches the site and favicon geometry", async () => {
  const { logoMark } = await import(join(WEB, "components", "icons.js"));
  const mark = logoMark(32);
  const favicon = readFileSync(join(WEB, "favicon.svg"), "utf8");
  for (const part of ["wing", "body", "eye"]) {
    const shape = mark.querySelector(".logo-" + part);
    assert.ok(favicon.includes('d="' + shape.getAttribute("d") + '"'));
  }
});

const overlays = () => document.getElementById("overlays");
const toasts = () => document.getElementById("toasts");
function reset() {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el.firstChild) el.removeChild(el.firstChild);
  }
}
function mount(node) {
  document.getElementById("app").appendChild(node);
  return node;
}

const BIG = Array.from({ length: 10000 }, (_, i) => ({ id: "r" + i, name: "row " + i, hits: i % 97 }));
const COLUMNS = [{ key: "name", label: "Name", sortable: true }, { key: "hits", label: "Hits", align: "right", sortable: true }];

test("a 10,000 row table draws a window of rows and keeps the scroll height honest", async () => {
  reset();
  const tbl = C.table({ columns: COLUMNS, rows: BIG, label: "Rows", height: 480 });
  tbl.clientHeight = 480;
  mount(tbl);
  await tick(5);
  const drawn = () => tbl.querySelectorAll("tr[data-index]");
  const heights = () => tbl.querySelectorAll("tr.table-spacer td").map((td) => parseInt(td.style.getPropertyValue("height"), 10));
  assert.equal(tbl.style.getPropertyValue("--table-row-h"), "48px");
  assert.equal(drawn().length, 19, "a screenful plus overscan, not 10,000");
  assert.equal(drawn()[0].dataset.index, "0");
  assert.equal(tbl.querySelector("table").getAttribute("aria-rowcount"), "10001", "assistive technology is told the real size");
  assert.equal(drawn()[3].getAttribute("aria-rowindex"), "5");
  assert.deepEqual(heights(), [(10000 - 19) * 48]);

  tbl.scrollTop = (5000 + 1) * 48;
  fire(tbl, "scroll");
  await tick(5);
  assert.equal(drawn().length, 27);
  assert.equal(drawn()[0].dataset.index, "4992");
  assert.equal(textOf(drawn()[8]), "row 5000" + String(5000 % 97));
  assert.deepEqual(heights(), [4992 * 48, (10000 - 5019) * 48]);
  assert.equal(heights()[0] + heights()[1] + drawn().length * 48, 10000 * 48);

  tbl.scrollTop = 1e9;
  fire(tbl, "scroll");
  await tick(5);
  assert.equal(drawn()[drawn().length - 1].dataset.index, "9999");
  assert.ok(drawn().length <= 40);
});

test("table headers sort, flip and say so", async () => {
  reset();
  const tbl = mount(C.table({ columns: COLUMNS, rows: BIG, label: "Rows" }));
  const first = () => textOf(tbl.querySelector("tr[data-index] td"));
  const header = (label) => tbl.querySelectorAll("th").find((th) => textOf(th) === label);
  assert.equal(first(), "row 0");
  assert.equal(header("Hits").getAttribute("aria-sort"), "none");
  header("Hits").querySelector("button").click();
  assert.equal(header("Hits").getAttribute("aria-sort"), "ascending");
  assert.equal(first(), "row 0", "ties keep their order");
  assert.equal(textOf(tbl.querySelectorAll("tr[data-index]")[1].querySelector("td")), "row 97");
  header("Hits").querySelector("button").click();
  assert.equal(header("Hits").getAttribute("aria-sort"), "descending");
  assert.equal(first(), "row 96");
  header("Name").querySelector("button").click();
  assert.equal(header("Hits").getAttribute("aria-sort"), "none");
  assert.equal(header("Name").getAttribute("aria-sort"), "ascending");
  assert.equal(textOf(tbl.querySelectorAll("tr[data-index]")[2].querySelector("td")), "row 2", "row 2 sorts before row 10");

  const asked = [];
  const remote = mount(C.table({ columns: COLUMNS, rows: BIG.slice(0, 3), onSort: (sort) => asked.push(sort) }));
  remote.querySelector(".table-sort").click();
  assert.deepEqual(asked, [{ key: "name", dir: "asc" }], "with onSort the caller sorts");
});

test("table rows are reachable and usable from the keyboard", () => {
  reset();
  const clicks = [];
  const inner = [];
  const columns = COLUMNS.concat([{ key: "go", label: "Action", render: (row) => C.button({ label: "Open " + row.id, size: "sm", onClick: () => inner.push(row.id) }) }]);
  const tbl = mount(C.table({ columns, rows: BIG.slice(0, 5), label: "Rows", onRowClick: (row, index) => clicks.push(row.id + "@" + index) }));
  const rows = () => tbl.querySelectorAll("tr[data-index]");
  assert.deepEqual(rows().map((tr) => tr.getAttribute("tabindex")), ["0", "-1", "-1", "-1", "-1"], "one tab stop for the whole table");
  rows()[0].focus();
  key(rows()[0], "ArrowDown");
  assert.equal(document.activeElement.dataset.index, "1");
  assert.equal(document.activeElement.getAttribute("tabindex"), "0");
  key(document.activeElement, "End");
  assert.equal(document.activeElement.dataset.index, "4");
  key(document.activeElement, "ArrowDown");
  assert.equal(document.activeElement.dataset.index, "4", "the last row is the end");
  key(document.activeElement, "Home");
  key(document.activeElement, "Enter");
  key(document.activeElement, " ");
  rows()[2].click();
  assert.deepEqual(clicks, ["r0@0", "r0@0", "r2@2"]);
  rows()[3].querySelector("button").click();
  assert.deepEqual(inner, ["r3"]);
  assert.equal(clicks.length, 3, "a button inside a row is its own action, not a row click");
});

test("table columns can be hidden, cells are text, and empty says so", () => {
  reset();
  const long = "x".repeat(40);
  const rows = [{ id: 1, name: long, hits: null, obj: { a: [1, "<b>"] } }];
  const tbl = mount(C.table({ columns: COLUMNS.concat([{ key: "obj", label: "Object" }]), rows, label: "Rows" }));
  const cells = () => tbl.querySelectorAll("tr[data-index] td");
  assert.equal(cells().length, 3);
  assert.equal(cells()[0].getAttribute("title"), long, "cut text is available in full");
  assert.equal(textOf(cells()[1]), "", "a missing value is blank, never the word null");
  assert.equal(textOf(cells()[2]), '{"a":[1,"<b>"]}');
  assert.equal(cells()[2].children.length, 0);
  tbl.setVisible(["hits", "name"]);
  assert.deepEqual(tbl.querySelectorAll("th").map(textOf), ["Hits", "Name"], "visible columns keep the order given");
  tbl.setVisible(null);
  assert.equal(tbl.querySelectorAll("th").length, 3);
  assert.equal(tbl.querySelector(".table-empty").hidden, true);
  tbl.setRows([]);
  assert.equal(tbl.querySelector(".table-empty").hidden, false);
  assert.equal(textOf(tbl.querySelector(".table-empty")), "No rows.");
  assert.equal(tbl.getRows().length, 0);
});

test("pagination, tabs and the stepper", () => {
  reset();
  const pages = [];
  const pager = mount(C.pagination({ page: 1, pageSize: 50, total: 120, onChange: (p) => pages.push(p) }));
  const [prev, next] = pager.querySelectorAll("button");
  assert.equal(textOf(pager.querySelector(".pagination-summary")), "1\u201350 of 120");
  assert.equal(prev.disabled, true);
  next.click();
  next.click();
  assert.equal(textOf(pager.querySelector(".pagination-summary")), "101\u2013120 of 120");
  assert.equal(next.disabled, true);
  next.click();
  prev.click();
  assert.deepEqual(pages, [2, 3, 2]);
  pager.update({ total: 0 });
  assert.equal(textOf(pager.querySelector(".pagination-summary")), "0 results");

  const renders = { a: 0, b: 0 };
  const changes = [];
  const tabs = mount(C.tabs({ label: "Views", active: "a", onChange: (id) => changes.push(id), tabs: [{ id: "a", label: "Alpha", render: () => { renders.a += 1; return h("p", null, "AAA"); } }, { id: "b", label: "Beta", count: 1200, render: () => { renders.b += 1; return h("p", null, "BBB"); } }] }));
  const [ta, tb] = tabs.querySelectorAll('[role="tab"]');
  assert.deepEqual([ta.getAttribute("aria-selected"), tb.getAttribute("aria-selected")], ["true", "false"]);
  assert.deepEqual([ta.getAttribute("tabindex"), tb.getAttribute("tabindex")], ["0", "-1"], "one tab stop; arrows move inside");
  assert.deepEqual(renders, { a: 1, b: 0 }, "a panel is built when first shown");
  assert.equal(textOf(tb), "Beta1,200");
  key(ta, "ArrowRight");
  same(document.activeElement, tb);
  assert.equal(tabs.panel("a").hidden, true);
  assert.equal(textOf(tabs.panel("b")), "BBB");
  key(tb, "ArrowRight");
  key(ta, "End");
  key(tb, "Home");
  assert.deepEqual(changes, ["b", "a", "b", "a"]);
  assert.deepEqual(renders, { a: 1, b: 1 }, "and kept afterwards");
  tabs.select("b");
  assert.equal(changes.length, 4, "select() from code does not notify");
  tabs.setCount("b", null);
  assert.equal(tb.querySelector(".tabs-count").hidden, true);

  const picked = [];
  const steps = mount(C.stepper({ steps: [{ id: "a", label: "Choose" }, { id: "b", label: "Authorize" }, { id: "c", label: "Verify" }], current: "b", onSelect: (id) => picked.push(id) }));
  const items = steps.querySelectorAll(".stepper-item");
  assert.deepEqual(items.map((li) => li.className), ["stepper-item is-done", "stepper-item is-current", "stepper-item is-todo"]);
  assert.equal(items[1].getAttribute("aria-current"), "step");
  assert.deepEqual(items.map((li) => textOf(li.querySelector(".sr-only"))), ["(done)", "(current step)", "(not started)"], "state is in words, not only in colour");
  assert.equal(items[2].querySelector("button"), null, "a later step cannot be jumped to");
  items[0].querySelector("button").click();
  assert.deepEqual(picked, ["a"]);
  assert.equal(steps.querySelector('[role="progressbar"]').getAttribute("aria-valuenow"), "2");
  steps.setCurrent("c");
  assert.equal(steps.querySelector('[role="progressbar"]').getAttribute("aria-label"), "Step 3 of 3");
});

test("the column picker lists, filters and reports columns in table order", () => {
  reset();
  const seen = [];
  const columns = [{ key: "_time", label: "_time" }, { key: "eventName", label: "eventName" }, { key: "ecs.user.name", label: "ecs.user.name" }];
  const trigger = mount(C.columnPicker({ columns, visible: ["_time", "ecs.user.name"], onChange: (keys) => seen.push(keys.join(",")) }));
  trigger.click();
  assert.equal(trigger.getAttribute("aria-expanded"), "true");
  const panel = overlays().querySelector(".colpicker");
  const boxes = () => panel.querySelectorAll('input[type="checkbox"]');
  assert.deepEqual(boxes().map((b) => b.checked), [true, false, true]);
  boxes()[1].checked = true;
  fire(boxes()[1], "change");
  boxes()[0].checked = false;
  fire(boxes()[0], "change");
  assert.deepEqual(seen, ["_time,eventName,ecs.user.name", "eventName,ecs.user.name"]);
  type(panel.querySelector('input[type="search"]'), "USER");
  assert.equal(boxes().length, 1);
  type(panel.querySelector('input[type="search"]'), "zzz");
  assert.equal(textOf(panel.querySelector(".colpicker-list")), "No column matches.");
  findByText(panel, "Show all", "button").click();
  assert.equal(seen[2], "_time,eventName,ecs.user.name");
  key(panel, "Escape");
  assert.equal(overlays().querySelector(".colpicker"), null);
  assert.equal(trigger.getAttribute("aria-expanded"), "false");
  same(document.activeElement, trigger, "focus returns to the button");
});

test("a modal takes focus, traps Tab, closes on Escape and gives focus back", () => {
  reset();
  const opener = mount(C.button({ label: "Open" }));
  opener.focus();
  let closed = 0;
  const modal = C.modal({ title: "Save query", body: C.input({ label: "Name", name: "name" }), footer: [C.button({ label: "Cancel" }), C.button({ label: "Save", variant: "primary" })], onClose: () => (closed += 1) });
  assert.equal(modal.getAttribute("role"), "dialog");
  assert.equal(modal.getAttribute("aria-modal"), "true");
  assert.equal(textOf(document.getElementById(modal.getAttribute("aria-labelledby"))), "Save query");
  same(document.activeElement, modal.querySelector("input"), "focus starts on the first control of the body");
  const items = focusable(modal);
  assert.equal(items.length, 4);
  items[3].focus();
  key(items[3], "Tab");
  same(document.activeElement, items[0], "Tab on the last control wraps to the first");
  key(items[0], "Tab", { shiftKey: true });
  same(document.activeElement, items[3], "Shift+Tab on the first wraps to the last");
  key(items[1], "Escape");
  assert.equal(overlays().children.length, 0);
  same(document.activeElement, opener);
  modal.close();
  assert.equal(closed, 1, "closing twice reports once");

  const sticky = C.modal({ title: "Working", body: h("p", null, "Wait."), dismissable: false });
  key(sticky, "Escape");
  fire(sticky.parentNode, "pointerdown");
  assert.equal(overlays().children.length, 1, "a modal that is not dismissable stays");
  assert.equal(sticky.querySelector('[aria-label="Close"]'), null);
  sticky.close();

  const byBackdrop = C.modal({ title: "Click away", body: h("p", null, "x") });
  fire(byBackdrop, "pointerdown");
  assert.equal(overlays().children.length, 1, "a press inside the dialog does not close it");
  fire(byBackdrop.parentNode, "pointerdown");
  assert.equal(overlays().children.length, 0);
});

test("closeOverlays closes what Escape would close, and leaves a dialog that is not dismissable", () => {
  reset();
  let closed = 0;
  C.modal({ title: "Invite a user", body: h("p", null, "x"), onClose: () => (closed += 1) });
  C.drawer({ title: "Event", body: h("p", null, "x"), onClose: () => (closed += 1) });
  const sticky = C.modal({ title: "Working", body: h("p", null, "Wait."), dismissable: false });
  C.closeOverlays();
  assert.equal(closed, 2, "the modal and the drawer are closed, each once");
  assert.equal(overlays().querySelectorAll('[role="dialog"]').length, 1, "the one that is not dismissable stays");
  C.closeOverlays();
  assert.equal(closed, 2, "what is closed is not closed again");
  sticky.close();
  assert.equal(overlays().children.length, 0);
  C.closeOverlays();
  assert.equal(overlays().children.length, 0, "with nothing open nothing happens");
});

test("a drawer opens beside the page, updates and closes", () => {
  reset();
  const opener = mount(C.button({ label: "Row" }));
  opener.focus();
  let closed = 0;
  const drawer = C.drawer({ title: "Event", body: h("p", null, "first"), onClose: () => (closed += 1) });
  assert.equal(drawer.getAttribute("role"), "dialog");
  same(document.activeElement, drawer);
  drawer.setTitle("ConsoleLogin by alice");
  drawer.setBody(h("p", null, "second"));
  assert.equal(textOf(drawer.querySelector("h2")), "ConsoleLogin by alice");
  assert.equal(textOf(drawer.querySelector(".drawer-body")), "second");
  key(drawer, "Escape");
  assert.equal(overlays().children.length, 0);
  same(document.activeElement, opener);
  const again = C.drawer({ title: "Event", body: h("p", null, "x"), onClose: () => (closed += 1) });
  fire(overlays().querySelector(".drawer-backdrop"), "pointerdown");
  again.close();
  assert.equal(closed, 2);
});

test("confirm dialogs answer once; destructive ones start on Cancel and need the name typed", async () => {
  reset();
  const yes = C.confirmDialog({ title: "Pause rule?", body: "It stops raising alerts.", actionLabel: "Pause" });
  assert.equal(textOf(document.activeElement), "Pause");
  findByText(overlays(), "Pause", "button").click();
  assert.equal(await yes, true);
  const no = C.confirmDialog({ title: "Pause rule?", body: "x", actionLabel: "Pause" });
  findByText(overlays(), "Cancel", "button").click();
  assert.equal(await no, false);
  const escaped = C.confirmDialog({ title: "Delete rule?", body: "x", actionLabel: "Delete", danger: true });
  assert.equal(textOf(document.activeElement), "Cancel", "the safe choice has focus when the action destroys something");
  key(document.activeElement, "Escape");
  assert.equal(await escaped, false);
  assert.equal(overlays().children.length, 0);

  let attempts = 0;
  const dialog = C.confirmByTyping({ title: "Delete connection", body: "Events already indexed stay searchable.", expected: "prod-cloudtrail", actionLabel: "Delete", onConfirm: async () => { attempts += 1; if (attempts === 1) throw Object.assign(new Error("The connection is in use by 3 rules."), { code: "conflict", status: 409 }); } });
  const input = dialog.querySelector("input");
  const act = findByText(dialog, "Delete", "button");
  same(document.activeElement, input);
  assert.equal(act.disabled, true);
  type(input, "prod-cloudtrai");
  assert.equal(act.disabled, true);
  type(input, "PROD-CLOUDTRAIL");
  assert.equal(act.disabled, true, "the name must match exactly");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(attempts, 0, "submitting with the wrong text does nothing");
  type(input, "prod-cloudtrail");
  assert.equal(act.disabled, false);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(attempts, 1);
  assert.ok(textOf(dialog).includes("The connection is in use by 3 rules."), "a failure is shown and the dialog stays");
  assert.equal(act.disabled, false);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(attempts, 2);
  assert.equal(overlays().children.length, 0);
});

test("form fields are labelled, validated and wired to their messages", async () => {
  reset();
  const name = C.input({ label: "Name", name: "name", required: true, hint: "Shown in the list." });
  const email = C.input({ label: "Email", name: "email", type: "email" });
  const role = C.select({ label: "Role", name: "role", value: "analyst", options: [{ value: "reader", label: "Reader" }, { value: "analyst", label: "Analyst" }] });
  const notify = C.checkbox({ label: "Send an invitation", name: "notify", checked: true });
  const submitted = [];
  let fail = null;
  const form = mount(C.form({ fields: [name, email, role, notify], submitLabel: "Invite", failLabel: "Could not invite", validate: (v) => (v.email.includes("@") ? null : { email: "Enter an email address, like dana@example.com." }), onSubmit: async (values) => { if (fail) throw fail; submitted.push(values); } }));
  assert.equal(form.querySelector('label[for="' + name.control.id + '"]').textContent, "Name *");
  assert.deepEqual(name.control.getAttribute("aria-describedby").split(" ").map((id) => Boolean(document.getElementById(id))), [true, true], "hint and message are announced with the field");
  assert.deepEqual(form.getValues(), { name: "", email: "", role: "analyst", notify: true });

  fire(form, "submit");
  await tick(2);
  assert.equal(submitted.length, 0);
  assert.equal(textOf(name.querySelector(".field-error")), "This is required.");
  assert.equal(textOf(email.querySelector(".field-error")), "Enter an email address, like dana@example.com.");
  assert.equal(name.control.getAttribute("aria-invalid"), "true");
  same(document.activeElement, name.control, "focus goes to the first field with a problem");

  name.setValue("Dana Okafor");
  email.setValue("dana@example.com");
  fire(form, "submit");
  assert.equal(form.submitButton.disabled, true, "no double submit while the request is out");
  await tick(2);
  assert.equal(form.submitButton.disabled, false);
  assert.deepEqual(submitted, [{ name: "Dana Okafor", email: "dana@example.com", role: "analyst", notify: true }]);
  assert.equal(name.querySelector(".field-error").hidden, true);
  assert.equal(name.control.hasAttribute("aria-invalid"), false);

  fail = Object.assign(new Error("Validation failed."), { code: "invalid", details: { fields: { email: "This address is already a user." } } });
  fire(form, "submit");
  await tick(2);
  assert.equal(textOf(email.querySelector(".field-error")), "This address is already a user.", "the server's field message goes under the field");
  assert.equal(form.querySelector(".error-panel"), null);
  fail = Object.assign(new Error("A user with this name exists."), { code: "conflict", details: { field: "name" } });
  fire(form, "submit");
  await tick(2);
  assert.equal(textOf(name.querySelector(".field-error")), "A user with this name exists.");
  fail = Object.assign(new Error("Could not reach the server."), { code: "network" });
  fire(form, "submit");
  await tick(2);
  const panel = form.querySelector(".error-panel");
  assert.ok(textOf(panel).includes("Could not invite"));
  assert.ok(textOf(panel).includes("Could not reach the server."));
  assert.ok(textOf(panel).includes("Check that the Trailgrep server is running"));
});

test("empty states carry a next action and errors say what, why and the fix", () => {
  reset();
  assert.throws(() => C.emptyState({ title: "Nothing here" }), /needs an action/);
  const empty = mount(C.emptyState({ icon: "plug", title: "No data yet", body: "Connect a source to see events.", action: { label: "Connect a source", href: "#/connections" } }));
  assert.equal(empty.querySelector("a").getAttribute("href"), "#/connections");
  assert.ok(C.emptyState({ title: "All quiet", note: "Nothing needs you right now." }));
  let retried = 0;
  const failed = mount(C.errorPanel({ what: "Could not load alerts", error: Object.assign(new Error("The index is not reachable."), { code: "timeout", status: 504 }), onRetry: () => (retried += 1) }));
  assert.equal(failed.getAttribute("role"), "alert");
  const said = textOf(failed);
  assert.ok(said.includes("Could not load alerts") && said.includes("The index is not reachable.") && said.includes("(timeout, HTTP 504)"));
  assert.ok(said.includes("Narrow the time range"), "the fix for the code is given");
  findByText(failed, "Retry", "button").click();
  assert.equal(retried, 1);
  assert.equal(C.fixFor({ code: "x", details: { fix: "Add s3:ListBucket to the role." } }), "Add s3:ListBucket to the role.");
  assert.ok(C.fixFor(null).startsWith("Retry."));
  // What the server sends beside the code: `needs` on a 403, `retry_after` on a lockout.
  assert.equal(C.fixFor({ code: "forbidden", details: { needs: ["rules:write", "rules:read"] } }), "Ask an administrator for a role that includes rules:write or rules:read.");
  assert.equal(C.fixFor({ code: "forbidden", details: { needs: [7, ""] } }), C.fixFor({ code: "forbidden" }), "a list with no names falls back to the general advice");
  assert.equal(C.fixFor({ code: "account_locked", details: { retry_after: 61 } }), "Wait 2 minutes, or ask an administrator to unlock the account.");
  assert.equal(C.fixFor({ code: "account_locked", details: { retry_after: 45 } }), "Wait 1 minute, or ask an administrator to unlock the account.");
  assert.ok(textOf(C.errorPanel({ what: "x" })).includes("The server did not say why."));
});

test("a secret field shows that a value is saved and gives the marker back untouched", () => {
  reset();
  const marker = { redacted: "********", has_secret: true, source: "env", ref: "TRAILGREP_SLACK_TOKEN" };
  const changes = [];
  const field = mount(C.secretInput({ label: "Token", name: "token", value: marker, required: true, onChange: (v) => changes.push(v) }));
  const box = field.querySelector('input[type="password"]');
  assert.equal(box.value, "", "the marker is never put in the box");
  assert.equal(box.hidden, true);
  assert.equal(box.required, false, "a hidden box cannot block the form: the saved value satisfies it");
  assert.equal(field.isSaved(), true);
  assert.ok(textOf(field).includes("Saved: read from the environment (TRAILGREP_SLACK_TOKEN)"));
  assert.ok(!textOf(field).includes("********"));
  assert.equal(field.getValue(), marker, "sent back exactly as it came, so the server keeps what it has");

  findByText(field, "Replace", "button").click();
  assert.equal(box.hidden, false);
  assert.equal(box.required, true);
  same(document.activeElement, box, "Replace moves focus into the box");
  assert.equal(field.isSaved(), false);
  type(box, "xoxb-new-token");
  assert.equal(field.getValue(), "xoxb-new-token");
  findByText(field, "Keep the saved value", "button").click();
  assert.equal(box.value, "", "what was typed is dropped");
  assert.equal(field.getValue(), marker);
  assert.deepEqual(changes.filter((v) => v === marker).length, 1);

  // The text form of the marker, and a field with nothing saved.
  const text = mount(C.secretInput({ label: "Password", name: "password", value: "********" }));
  assert.equal(text.getValue(), "********");
  assert.ok(textOf(text).includes("Saved"));
  const fresh = mount(C.secretInput({ label: "Signing key", name: "key", required: true }));
  const freshBox = fresh.querySelector('input[type="password"]');
  assert.deepEqual([freshBox.hidden, freshBox.required, fresh.isSaved(), fresh.getValue()], [false, true, false, ""]);
  assert.equal(findByText(fresh, "Keep the saved value", "button").parentNode.hidden, true, "nothing saved, nothing to keep");
  fresh.setValue(marker);
  assert.equal(fresh.getValue(), marker);
  fresh.setValue(null);
  assert.deepEqual([fresh.getValue(), fresh.isSaved()], ["", false]);

  // In a read-only list a stored secret is words, with no copy button.
  const list = mount(C.kvList([{ key: "Token", value: marker, copy: true }, { key: "URL", value: "https://hooks.example.com/a", copy: true }]));
  assert.ok(textOf(list).includes("Saved: read from the environment (TRAILGREP_SLACK_TOKEN) (hidden)"));
  assert.ok(!textOf(list).includes("********"));
  assert.equal(list.querySelectorAll("button").length, 1, "only the URL can be copied");
});

test("severity and status are never colour alone", () => {
  for (const severity of C.SEVERITIES) {
    const pill = C.severityPill(severity);
    assert.equal(textOf(pill), severity[0].toUpperCase() + severity.slice(1));
    assert.equal(pill.querySelectorAll(".sev-bar-on").length, { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[severity], "the glyph differs by shape");
  }
  assert.equal(textOf(C.severityPill("urgent")), "Urgent", "an unknown level still shows its word");
  const shapes = new Set();
  for (const status of ["healthy", "quiet", "failing", "paused"]) {
    const dot = C.statusDot(status);
    assert.equal(textOf(dot), C.statusInfo(status).label);
    shapes.add(C.statusInfo(status).shape);
  }
  assert.equal(shapes.size, 4, "each state has its own shape");
  const quiet = C.statusDot("failing", { hideLabel: true, label: "Sink failing" });
  assert.equal(textOf(quiet.querySelector(".sr-only")), "Sink failing", "the word is kept for screen readers");
  assert.equal(quiet.getAttribute("title"), "Sink failing");
  assert.equal(C.statusInfo("brand-new-state").label, "Brand new state");
  assert.throws(() => C.iconButton({ icon: "x" }), /needs a label/);
});

test("toasts, tooltips, the copy button and popover placement", async () => {
  reset();
  const brief = C.toast("Saved", { timeout: 20 });
  const error = C.toast("Could not save", { kind: "error" });
  let undone = 0;
  const action = C.toast("Rule paused", { timeout: 0, action: { label: "Undo", onClick: () => (undone += 1) } });
  assert.equal(toasts().children.length, 3);
  assert.equal(error.getAttribute("role"), "alert");
  await tick(40);
  same(brief.parentNode, null, "an info toast leaves by itself");
  same(error.parentNode, toasts(), "an error stays until dismissed");
  error.querySelector('[aria-label="Dismiss"]').click();
  findByText(action, "Undo", "button").click();
  assert.equal(undone, 1);
  assert.equal(toasts().children.length, 0);

  const target = mount(C.tooltip(C.button({ label: "Health" }), "All systems normal"));
  target.focus();
  const tip = overlays().querySelector('[role="tooltip"]');
  assert.equal(textOf(tip), "All systems normal");
  assert.equal(target.getAttribute("aria-describedby"), tip.id);
  key(target, "Escape");
  assert.equal(overlays().querySelector('[role="tooltip"]'), null);
  assert.equal(target.hasAttribute("aria-describedby"), false);

  const copy = mount(C.copyButton(() => "eventName=ConsoleLogin", { label: "Copy query" }));
  assert.equal(copy.getAttribute("aria-label"), "Copy query");
  copy.click();
  await tick(2);
  assert.equal(clipboard.text, "eventName=ConsoleLogin");
  assert.equal(textOf(toasts()), "Copied");
  toasts().firstChild.dismiss();

  const view = { width: 1000, height: 600 };
  assert.deepEqual(placePopover({ left: 100, top: 50, width: 80, height: 30 }, { width: 200, height: 150 }, view, "start"), { left: 100, top: 84 });
  assert.deepEqual(placePopover({ left: 900, top: 50, width: 80, height: 30 }, { width: 200, height: 150 }, view, "end"), { left: 780, top: 84 });
  assert.deepEqual(placePopover({ left: 950, top: 50, width: 80, height: 30 }, { width: 200, height: 150 }, view, "start"), { left: 796, top: 84 }, "kept inside the right edge");
  assert.deepEqual(placePopover({ left: 100, top: 500, width: 80, height: 30 }, { width: 200, height: 150 }, view, "start"), { left: 100, top: 346 }, "flips above when there is no room below");
  assert.deepEqual(placePopover({ left: -50, top: 50, width: 80, height: 30 }, { width: 200, height: 580 }, view, "start"), { left: 4, top: 16 }, "never leaves the viewport");
});

test("menus move with arrows, skip disabled items and close on choice or a press outside", () => {
  reset();
  const chosen = [];
  const anchor = mount(C.button({ label: "Actions" }));
  C.menuButton(anchor, () => [{ heading: "Query" }, { label: "Save", onSelect: () => chosen.push("save") }, { label: "Export", disabled: true, onSelect: () => chosen.push("export") }, "divider", { label: "Delete", danger: true, onSelect: () => chosen.push("delete") }]);
  anchor.click();
  assert.equal(anchor.getAttribute("aria-expanded"), "true");
  const items = () => overlays().querySelectorAll('[role="menuitem"]');
  assert.equal(items().length, 3);
  same(document.activeElement, items()[0]);
  key(items()[0], "ArrowDown");
  assert.equal(textOf(document.activeElement), "Export");
  document.activeElement.click();
  assert.deepEqual(chosen, [], "a disabled item does nothing and keeps the menu open");
  assert.equal(items().length, 3);
  key(document.activeElement, "End");
  document.activeElement.click();
  assert.deepEqual(chosen, ["delete"]);
  assert.equal(overlays().children.length, 0);
  assert.equal(anchor.getAttribute("aria-expanded"), "false");
  anchor.click();
  fire(document.body, "pointerdown");
  assert.equal(overlays().children.length, 0, "a press outside closes the menu");
  anchor.click();
  anchor.click();
  assert.equal(overlays().children.length, 0, "the button toggles");
});

test("narrow tables keep flexible headings readable and respect explicit row sizing", () => {
  reset();
  const grid = mount(C.table({
    label: "Activity",
    columns: [{ key: "name", label: "Account identifier" }, { key: "event", label: "Event" }, { key: "id", label: "ID", width: 64 }],
    rows: [{ name: "example", event: "session.start", id: 23 }],
    rowHeight: 56,
  }));
  const min = parseInt(grid.querySelector("table").style.getPropertyValue("min-width"), 10);
  assert.ok(min >= 64 + 2 * 160);
  assert.equal(grid.style.getPropertyValue("--table-row-h"), "56px");
  assert.equal(grid.querySelectorAll("td.table-narrow").length, 1);
  assert.equal(grid.querySelectorAll("th.table-narrow").length, 1);
});
