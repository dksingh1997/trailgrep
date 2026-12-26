// pages/settings, data lifecycle: retention with its confirmation, legal hold, and
// deleting the events that match a filter. The payloads are built here in the shape the
// server answers (src/trailgrep/queryapi/indexes.py, src/trailgrep/api/routes/lifecycle.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire, key } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, buttonNamed, fieldNamed, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const dialog = () => document.getElementById("overlays").querySelectorAll('[role="dialog"]').at(-1) || null;
const toasts = () => textOf(document.getElementById("toasts"));
const errorUnder = (root, name) => textOf(fieldNamed(root, name).closest(".field").querySelector(".field-error"));
const formOf = (root, name) => fieldNamed(root, name).closest("form");
const refusal = (status, error) => () => Promise.reject(Object.assign(new Error(error.message), error, { status }));
const withPermissions = (me, more) => Object.assign({}, me, { permissions: me.permissions.filter((p) => p !== "*").concat(more) });

const HOLD_OFF = { on: false, reason: null, reference: null, by: null, at: null, until: null };
const HOLD_ON = { on: true, reason: "Litigation notice 2026-17.", reference: "M-17", by: "root@example.com", at: "2026-12-20T09:00:00.000000Z", until: "2027-06-01T00:00:00.000000Z" };

function index(over) {
  return Object.assign(
    {
      name: "aws-cloudtrail",
      builtin: false,
      profile: "full",
      retention_days: 90,
      retention_engine_days: 90,
      retention_applied: true,
      retention_applied_at: "2026-12-01T08:00:00.000000Z",
      legal_hold: HOLD_OFF,
      description: "Cloud audit trail.",
      created_at: "2026-06-01T10:00:00.000000Z",
      events: 1200,
      size_bytes: 52428800,
      earliest_at: "2026-06-01T10:00:00Z",
      latest_at: "2026-12-24T09:59:00Z",
      sources: ["aws:cloudtrail"],
    },
    over || {},
  );
}

const PREVIEW = {
  index: "aws-cloudtrail",
  query: 'user.email="dana@example.com"',
  start: null,
  end: "2026-12-24T12:10:00.000000Z",
  count: 7,
  already_pending: 2,
  samples: [1, 2, 3, 4, 5, 6].map((n) => ({ _time: "2026-12-2" + n + "T08:00:00Z", user: { email: "dana@example.com" }, n })),
  copies: { alerts: 1, detections: 2, cases: 0, events_checked: 7, complete: true },
  engine_query: 'user.email:"dana@example.com"',
  dry_run: true,
};

const MADE = Object.assign({}, PREVIEW, { id: "del_01", reason: "Erasure request 88.", state: "pending", opstamp: 12, rounds: 0, created_at: "2026-12-24T12:11:00.000000Z", created_by: "root@example.com", applied_at: null, note: null, dry_run: false });

const PAST = {
  items: [
    { id: "del_02", index: "aws-cloudtrail", query: "secret_token=*", start: null, end: "2026-12-23T10:00:00.000000Z", count: 3, reason: "A token was logged by mistake.", state: "pending", created_at: "2026-12-23T10:00:00.000000Z", created_by: "root@example.com", applied_at: null, note: null, progress: { splits: 4, splits_done: 1 } },
    { id: "del_01", index: "aws-cloudtrail", query: 'user.email="sam@example.com"', start: null, end: "2026-12-10T10:00:00.000000Z", count: 41, reason: "Erasure request 71.", state: "applied", created_at: "2026-12-10T10:00:00.000000Z", created_by: "dee@example.com", applied_at: "2026-12-11T02:00:00.000000Z", note: null },
    { id: "del_00", index: "aws-cloudtrail", query: "n=1", start: null, end: "2026-12-01T10:00:00.000000Z", count: 1, reason: "Test.", state: "failed", created_at: "2026-12-01T10:00:00.000000Z", created_by: "root@example.com", applied_at: null, note: "The search engine refused the delete task." },
  ],
  next: null,
};

async function open(file, api, options) {
  resetPage(document);
  const o = options || {};
  const module = await import(join(WEB, "pages", "settings", file));
  const ctx = await makeCtx({ api, me: o.me || ME.admin, params: o.params || {}, path: "/settings/indexes" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(8);
  return { ctx, el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

const detail = (api, options) => open("index_detail.js", Object.assign({ listIndexDeletions: () => Promise.resolve({ items: [], next: null }) }, api), Object.assign({ params: { name: "aws-cloudtrail" } }, options || {}));

async function click(root, name) {
  const b = buttonNamed(root, name);
  assert.ok(b, "a control named " + name);
  fire(b, "click");
  await tick(8);
}

async function submit(form) {
  fire(form, "submit");
  await tick(8);
}

// --- The list -----------------------------------------------------------------------------

test("indexes list: a hold that is off is no hold; one that is on is said and blocks Delete; a period not applied is marked", async () => {
  const items = [index(), index({ name: "okta-system", legal_hold: HOLD_ON, retention_applied: false }), index({ name: "aws-vpcflow", retention_days: 30, retention_applied: false })];
  const t = await open("indexes.js", { listIndexes: () => Promise.resolve({ items, next: null, total: 3 }) });
  const rows = t.el.querySelectorAll("tbody tr");
  assert.equal(rows.length, 3);
  assert.ok(!textOf(rows[0]).includes("On legal hold"), "legal_hold {on: false} is not a hold");
  assert.ok(buttonNamed(t.el, "Delete aws-cloudtrail"));
  assert.ok(textOf(rows[1]).includes("On legal hold"));
  assert.ok(textOf(rows[1]).includes("Suspended"));
  assert.equal(buttonNamed(t.el, "Delete okta-system"), null, "an index on hold offers no Delete");
  assert.ok(buttonNamed(t.el, "Change okta-system"));
  assert.ok(textOf(rows[2]).includes("Not applied yet"));
  const link = rows[0].querySelector("a");
  assert.equal(link.getAttribute("href"), t.ctx.href("/settings/indexes/aws-cloudtrail"));
  assert.deepEqual(a11yProblems(document), []);
});

// --- Retention ----------------------------------------------------------------------------

test("retention: a shorter period says what is removed and asks for the index name, sent as confirm", async () => {
  const saved = Object.assign(index({ retention_days: 30, retention_engine_days: 30 }), { applied: true });
  const t = await open("indexes.js", { listIndexes: () => Promise.resolve({ items: [index()], next: null }), updateIndex: () => Promise.resolve(saved) });
  await click(t.el, "Change aws-cloudtrail");
  const d = dialog();
  const keep = fieldNamed(d, "retention_days");
  const name = fieldNamed(d, "confirm");
  assert.equal(name.closest(".field").hidden, true, "nothing is asked before a shorter period is chosen");
  keep.value = "365";
  fire(keep, "change");
  assert.equal(name.closest(".field").hidden, true, "a longer period removes nothing");
  keep.value = "30";
  fire(keep, "change");
  assert.equal(name.closest(".field").hidden, false);
  const said = textOf(d.querySelector(".lifecycle-warning"));
  for (const part of ["This removes events for good.", "Now events older than 90 days are removed.", "With 30 days", "Its oldest event is from", "Removed events cannot be brought back."]) assert.ok(said.includes(part), part);
  assert.deepEqual(a11yProblems(document), []);

  await submit(d.querySelector("form"));
  assert.equal(t.calls("updateIndex").length, 0, "nothing is sent without the name");
  assert.ok(errorUnder(d, "confirm").includes("aws-cloudtrail"));
  type(name, "aws-cloudtrail");
  await submit(d.querySelector("form"));
  assert.deepEqual(t.calls("updateIndex")[0].args, ["aws-cloudtrail", { retention_days: 30, confirm: "aws-cloudtrail" }]);
  assert.equal(dialog(), null);
  assert.ok(toasts().includes("Saved aws-cloudtrail. It keeps events for 30 days."));
});

test("retention: confirm_required from the server shows the name box with its message; Escape closes the dialog", async () => {
  // The list says the engine keeps 90 days; the engine in fact keeps everything.
  let answer = refusal(400, { code: "confirm_required", message: "A shorter retention period removes events for good. Send confirm with the name of the index.", field: "confirm" });
  const t = await open("indexes.js", { listIndexes: () => Promise.resolve({ items: [index()], next: null }), updateIndex: (...args) => answer(...args) });
  await click(t.el, "Change aws-cloudtrail");
  let d = dialog();
  const keep = fieldNamed(d, "retention_days");
  keep.value = "365";
  fire(keep, "change");
  await submit(d.querySelector("form"));
  assert.deepEqual(t.calls("updateIndex")[0].args, ["aws-cloudtrail", { retention_days: 365 }]);
  assert.equal(fieldNamed(d, "confirm").closest(".field").hidden, false);
  assert.ok(errorUnder(d, "confirm").includes("Send confirm with the name of the index"));
  answer = () => Promise.resolve(Object.assign(index({ retention_days: 365, retention_applied: false }), { applied: false, notes: ["The new retention period is saved, but the search engine could not be reached, so it is not enforced yet."] }));
  type(fieldNamed(d, "confirm"), "aws-cloudtrail");
  await submit(d.querySelector("form"));
  assert.deepEqual(t.calls("updateIndex")[1].args, ["aws-cloudtrail", { retention_days: 365, confirm: "aws-cloudtrail" }]);
  assert.ok(toasts().includes("not applied yet"));
  assert.ok(textOf(t.el).includes("the search engine could not be reached"), "the server's note stays on the page");

  await click(t.el, "Change aws-cloudtrail");
  d = dialog();
  key(d, "Escape");
  await tick(8);
  assert.equal(dialog(), null);
});

test("index page: retention as asked for, as the engine has it and whether it is applied", async () => {
  const applied = await detail({ getIndex: () => Promise.resolve(index()) });
  assert.deepEqual(applied.calls("getIndex")[0].args, ["aws-cloudtrail"]);
  let part = applied.el.querySelector('[data-part="retention"]');
  assert.ok(part.querySelector('[data-retention="applied"]'));
  for (const text of ["90 days", "Removes events older than 90 days", "Applied", "The search engine enforces this period"]) assert.ok(textOf(part).includes(text), text);
  assert.deepEqual(a11yProblems(document), []);

  const pending = await detail({ getIndex: () => Promise.resolve(index({ retention_days: 30, retention_applied: false })) });
  part = pending.el.querySelector('[data-part="retention"]');
  assert.ok(part.querySelector('[data-retention="pending"]'));
  assert.ok(textOf(part).includes("Not applied yet"));
  assert.ok(textOf(part).includes("30 days"));

  const unset = await detail({ getIndex: () => Promise.resolve(index({ retention_days: null, retention_engine_days: null, retention_applied: null, retention_applied_at: null })) });
  part = unset.el.querySelector('[data-part="retention"]');
  assert.ok(part.querySelector('[data-retention="unset"]'));
  assert.ok(textOf(part).includes("For ever"));
  assert.ok(textOf(part).includes("Keeps every event"));

  const reader = await detail({ getIndex: () => Promise.resolve(index()) }, { me: ME.analyst });
  assert.equal(buttonNamed(reader.el, "Change retention"), null);
  assert.ok(textOf(reader.el).includes("Changing retention needs the permission settings:write."));
  assert.equal(buttonNamed(reader.el, "Delete the index"), null);
});

// --- Legal hold ---------------------------------------------------------------------------

test("legal hold: place one with a reason, a reference and a review date; a refusal lands under its field", async () => {
  let held = false;
  let answer = refusal(400, { code: "invalid_request", message: "until must be a time in the future", field: "until" });
  const t = await detail({ getIndex: () => Promise.resolve(index(held ? { legal_hold: HOLD_ON, retention_applied: false } : {})), placeIndexHold: (...args) => answer(...args) });
  assert.ok(textOf(t.el.querySelector('[data-part="hold"]')).includes("Not on legal hold"));
  await click(t.el, "Place a legal hold");
  const d = dialog();
  assert.equal(document.activeElement, fieldNamed(d, "reason"), "focus goes to the first field");
  await submit(d.querySelector("form"));
  assert.equal(t.calls("placeIndexHold").length, 0);
  assert.ok(errorUnder(d, "reason"), "the reason is required");
  type(fieldNamed(d, "reason"), "Litigation notice 2026-17.");
  type(fieldNamed(d, "reference"), "M-17");
  type(fieldNamed(d, "until"), "2999-06-01");
  assert.deepEqual(a11yProblems(document), []);
  await submit(d.querySelector("form"));
  assert.deepEqual(t.calls("placeIndexHold")[0].args, ["aws-cloudtrail", { reason: "Litigation notice 2026-17.", reference: "M-17", until: "2999-06-01T00:00:00Z" }]);
  assert.ok(errorUnder(d, "until").includes("until must be a time in the future"));

  held = true;
  answer = () => Promise.resolve({ name: "aws-cloudtrail", legal_hold: HOLD_ON, retention: { days: 90, engine_days: null, applied: false } });
  await submit(d.querySelector("form"));
  assert.equal(dialog(), null);
  assert.ok(toasts().includes("aws-cloudtrail is on legal hold"));
  const part = t.el.querySelector('[data-part="hold"]');
  for (const text of ["On legal hold", "Litigation notice 2026-17.", "M-17", "root@example.com"]) assert.ok(textOf(t.el).includes(text), text);
  assert.ok(buttonNamed(part, "Release the hold"));
  assert.ok(t.el.querySelector('[data-retention="held"]'), "retention is shown as suspended");
  assert.equal(buttonNamed(t.el, "Delete the index"), null, "no delete while on hold");
  assert.equal(fieldNamed(t.el, "query"), null, "no deletion form while on hold");
  assert.deepEqual(a11yProblems(document), []);
});

test("legal hold: release needs a reason; a role without indexes:hold is told so and offered nothing", async () => {
  let held = true;
  const t = await detail({ getIndex: () => Promise.resolve(index(held ? { legal_hold: HOLD_ON, retention_applied: false } : {})), releaseIndexHold: () => Promise.resolve({ name: "aws-cloudtrail", legal_hold: HOLD_OFF, retention: { days: 90, engine_days: 90, applied: true } }) });
  await click(t.el, "Release the hold");
  const d = dialog();
  assert.ok(textOf(d).includes("90 days"), "what releasing does to retention is said");
  await submit(d.querySelector("form"));
  assert.equal(t.calls("releaseIndexHold").length, 0);
  assert.ok(errorUnder(d, "reason"));
  type(fieldNamed(d, "reason"), "The matter is closed.");
  held = false;
  await submit(d.querySelector("form"));
  assert.deepEqual(t.calls("releaseIndexHold")[0].args, ["aws-cloudtrail", { reason: "The matter is closed." }]);
  assert.ok(toasts().includes("Released the legal hold on aws-cloudtrail"));
  assert.ok(buttonNamed(t.el, "Place a legal hold"));

  const writer = await detail({ getIndex: () => Promise.resolve(index({ legal_hold: HOLD_ON })) }, { me: withPermissions(ME.detection_engineer, ["settings:write"]) });
  assert.equal(buttonNamed(writer.el, "Release the hold"), null);
  assert.ok(textOf(writer.el).includes("Releasing the hold needs the permission indexes:hold."));
  assert.ok(textOf(writer.el).includes("Litigation notice 2026-17."), "the hold is shown to everyone who can see the index");
  assert.deepEqual(a11yProblems(document), []);
});

test("legal hold: a delete refused with 409 legal_hold shows the hold", async () => {
  const error = { code: "legal_hold", message: "The index aws-cloudtrail is on legal hold, so it cannot be deleted.", index: "aws-cloudtrail", legal_hold: HOLD_ON };
  const t = await open("indexes.js", { listIndexes: () => Promise.resolve({ items: [index()], next: null }), deleteIndex: refusal(409, error) });
  await click(t.el, "Delete aws-cloudtrail");
  const d = dialog();
  type(d.querySelector("input"), "aws-cloudtrail");
  await submit(d.querySelector("form"));
  const said = textOf(d);
  for (const part of [error.message, "Placed by root@example.com", "Reason: Litigation notice 2026-17.", "Reference: M-17."]) assert.ok(said.includes(part), part);
});

// --- Deleting matching events ---------------------------------------------------------------

test("deletions: the preview counts and shows; the deletion asks for a reason and the index name and repeats the count", async () => {
  let past = { items: [], next: null };
  const t = await detail({ getIndex: () => Promise.resolve(index()), listIndexDeletions: () => Promise.resolve(past), createIndexDeletion: (name, body) => Promise.resolve(body.dry_run ? PREVIEW : MADE) });
  const block = t.el.querySelector(".lifecycle-deletions");
  assert.ok(textOf(block).includes("hidden from searches at once"));
  assert.ok(textOf(block).includes("up to two days"));
  assert.ok(textOf(block).includes("No deletion yet"));
  await submit(formOf(block, "query"));
  assert.equal(t.calls("createIndexDeletion").length, 0);
  assert.ok(errorUnder(block, "query"));
  type(fieldNamed(block, "query"), 'user.email="dana@example.com"');
  type(fieldNamed(block, "start"), "-30d");
  await submit(formOf(block, "query"));
  assert.deepEqual(t.calls("createIndexDeletion")[0].args, ["aws-cloudtrail", { query: 'user.email="dana@example.com"', dry_run: true, start: "-30d" }]);
  const said = textOf(block.querySelector(".lifecycle-preview"));
  for (const part of ["7 events match", "2 more matching events are hidden by an earlier deletion", "1 alert and 2 detection records hold a copy", "A deletion does not remove those copies", 'user.email:"dana@example.com"', "The newest 5 of them"]) assert.ok(said.includes(part), part);
  assert.equal(block.querySelectorAll(".lifecycle-preview pre").length, 5, "at most five samples");
  assert.deepEqual(a11yProblems(document), []);

  const step = formOf(block, "reason");
  assert.ok(buttonNamed(step, "Delete 7 events"));
  await submit(step);
  assert.equal(t.calls("createIndexDeletion").length, 1, "nothing is deleted without a reason");
  assert.ok(errorUnder(step, "reason"));
  type(fieldNamed(step, "reason"), "Erasure request 88.");
  type(fieldNamed(step, "confirm"), "aws-cloud");
  await submit(step);
  assert.equal(t.calls("createIndexDeletion").length, 1, "nothing is deleted without the index name");
  assert.ok(errorUnder(step, "confirm").includes("aws-cloudtrail"));
  type(fieldNamed(step, "confirm"), "aws-cloudtrail");
  past = { items: [MADE], next: null };
  await submit(step);
  assert.deepEqual(t.calls("createIndexDeletion")[1].args, ["aws-cloudtrail", { query: 'user.email="dana@example.com"', reason: "Erasure request 88.", confirm: 7, end: "2026-12-24T12:10:00.000000Z" }]);
  assert.ok(toasts().includes("7 events of aws-cloudtrail are hidden from searches now"));
  assert.equal(fieldNamed(block, "reason"), null, "the step is gone once it is done");
  assert.equal(block.querySelectorAll("[data-deletion]").length, 1, "the list is read again");
});

test("deletions: the requests so far, with state, who, when and the server's note", async () => {
  const t = await detail({ getIndex: () => Promise.resolve(index()), listIndexDeletions: () => Promise.resolve(PAST) });
  assert.deepEqual(t.calls("listIndexDeletions")[0].args, ["aws-cloudtrail"]);
  const cards = t.el.querySelectorAll("[data-deletion]");
  assert.deepEqual(cards.map((c) => c.getAttribute("data-state")), ["pending", "applied", "failed"]);
  for (const part of ["Pending", "secret_token=*", "3 events", "1 of 4 index files done.", "root@example.com", "A token was logged by mistake."]) assert.ok(textOf(cards[0]).includes(part), part);
  for (const part of ["Applied", "41 events", "dee@example.com", "Removed on"]) assert.ok(textOf(cards[1]).includes(part), part);
  for (const part of ["Failed", "Nothing is hidden and nothing was deleted.", "The search engine refused the delete task."]) assert.ok(textOf(cards[2]).includes(part), part);
  assert.deepEqual(a11yProblems(document), []);
});

test("deletions: each refusal is said next to the field it is about", async () => {
  const say = (code) => "The server says " + code + ".";
  const at = { inexact_filter: "query", unsupported_filter: "query", nothing_to_delete: "query", filter_mismatch: "query" };
  for (const code of Object.keys(at)) {
    const t = await detail({ getIndex: () => Promise.resolve(index()), createIndexDeletion: refusal(code === "nothing_to_delete" || code === "filter_mismatch" ? 409 : 400, Object.assign({ code, message: say(code) }, code.endsWith("_filter") && code !== "filter_mismatch" ? { field: "query" } : {})) });
    const block = t.el.querySelector(".lifecycle-deletions");
    type(fieldNamed(block, "query"), "message=*password*");
    await submit(formOf(block, "query"));
    assert.equal(errorUnder(block, at[code]), say(code), code);
  }
  const bad = await detail({ getIndex: () => Promise.resolve(index()), createIndexDeletion: refusal(400, { code: "invalid_request", message: "start is not a time", field: "start" }) });
  type(fieldNamed(bad.el, "query"), "n=1");
  type(fieldNamed(bad.el, "start"), "soon");
  await submit(formOf(bad.el, "query"));
  assert.equal(errorUnder(bad.el, "start"), "start is not a time");

  // Refusals of the deletion itself.
  for (const [code, field, extra] of [["confirm_mismatch", "confirm", { count: 9 }], ["too_many_pending", "confirm", {}], ["builtin_index", "confirm", {}], ["invalid_request", "reason", { field: "reason" }], ["filter_mismatch", "query", {}], ["nothing_to_delete", "query", {}]]) {
    const t = await detail({ getIndex: () => Promise.resolve(index()), createIndexDeletion: (name, body) => (body.dry_run ? Promise.resolve(PREVIEW) : refusal(409, Object.assign({ code, message: say(code) }, extra))()) });
    const block = t.el.querySelector(".lifecycle-deletions");
    type(fieldNamed(block, "query"), 'user.email="dana@example.com"');
    await submit(formOf(block, "query"));
    const step = formOf(block, "reason");
    type(fieldNamed(step, "reason"), "Erasure request 88.");
    type(fieldNamed(step, "confirm"), "aws-cloudtrail");
    await submit(step);
    assert.equal(errorUnder(block, field), say(code), code + " at " + field);
    if (code === "confirm_mismatch") {
      await click(block, "Preview again");
      assert.equal(t.calls("createIndexDeletion").at(-1).args[1].dry_run, true, "Preview again counts again");
    }
    if (field === "query") assert.equal(fieldNamed(block, "reason"), null, "a preview that no longer holds is taken away");
  }

  const hold = await detail({ getIndex: () => Promise.resolve(index()), createIndexDeletion: refusal(409, { code: "legal_hold", message: "The index aws-cloudtrail is on legal hold, so no event in it can be deleted.", index: "aws-cloudtrail", legal_hold: HOLD_ON }) });
  type(fieldNamed(hold.el, "query"), "n=1");
  await submit(formOf(hold.el, "query"));
  const shown = textOf(hold.el.querySelector('[data-refusal="legal_hold"]'));
  for (const part of ["so no event in it can be deleted", "Litigation notice 2026-17.", "M-17", "root@example.com"]) assert.ok(shown.includes(part), part);
});

test("deletions: without events:delete a preview is all there is; without either permission, and on a built-in index, no form", async () => {
  const writer = await detail({ getIndex: () => Promise.resolve(index()), createIndexDeletion: () => Promise.resolve(PREVIEW) }, { me: withPermissions(ME.detection_engineer, ["settings:write"]) });
  type(fieldNamed(writer.el, "query"), 'user.email="dana@example.com"');
  await submit(formOf(writer.el, "query"));
  assert.ok(textOf(writer.el).includes("7 events match"));
  assert.equal(fieldNamed(writer.el, "reason"), null);
  assert.equal(buttonNamed(writer.el, "Delete 7 events"), null);
  assert.ok(textOf(writer.el).includes("Making one needs the permission events:delete."));

  const reader = await detail({ getIndex: () => Promise.resolve(index()), listIndexDeletions: () => Promise.resolve(PAST) }, { me: ME.analyst });
  assert.equal(fieldNamed(reader.el, "query"), null);
  assert.ok(textOf(reader.el).includes("Deleting events needs the permission events:delete."));
  assert.equal(reader.el.querySelectorAll("[data-deletion]").length, 3, "the requests so far are still listed");

  const none = await detail({ getIndex: () => Promise.resolve(index()), createIndexDeletion: () => Promise.resolve(Object.assign({}, PREVIEW, { count: 0, samples: [], already_pending: 0 })) });
  type(fieldNamed(none.el, "query"), "n=404");
  await submit(formOf(none.el, "query"));
  assert.ok(textOf(none.el).includes("No event matches, so there is nothing to delete."));
  assert.equal(fieldNamed(none.el, "reason"), null);

  const system = await detail({ getIndex: () => Promise.resolve(index({ name: "_audit", builtin: true })) });
  assert.equal(fieldNamed(system.el, "query"), null);
  assert.ok(textOf(system.el).includes("Events cannot be deleted from the built-in indexes"));
  assert.equal(buttonNamed(system.el, "Delete the index"), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("index page: loading, an index that is not there, and a refusal", async () => {
  const missing = await detail({ getIndex: refusal(404, { code: "not_found", message: "There is no index named aws-cloudtrail." }) });
  assert.ok(textOf(missing.el).includes("There is no index named aws-cloudtrail."));
  assert.ok(buttonNamed(missing.el, "Retry"));
  const refused = await detail({ getIndex: refusal(403, { code: "forbidden", message: "Your role cannot read indexes.", needs: ["indexes:read"] }) });
  assert.ok(textOf(refused.el.querySelector('[data-state="forbidden"]')).includes("indexes:read"));
  assert.ok(buttonNamed(missing.el, "All indexes"));
});
