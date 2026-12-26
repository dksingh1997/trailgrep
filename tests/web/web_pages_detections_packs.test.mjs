// pages/detections, Rule packs tab: an update of a pack. Whether there is one and what
// it does are the server's words (`update_available`, `update`); rules edited here are
// not part of it. The answer of an install names the rules it removed, kept and paused,
// left for someone who may promote, and sent back to staging. Payloads are captured from
// the server (tests/web/payloads/detections/capture_packs.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, rejects, me, mount, overlays, toasts, reset } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "detections", "index.js"));
const packs = await import(join(WEB, "pages", "detections", "packs.js"));

const P = (name) => payload("detections", name);
const NAME = "Example pack";

// rules:write without rules:promote (the server's `agent` role has this shape).
function writer() {
  const who = me("analyst");
  who.permissions = who.permissions.concat(["rules:write"]);
  return who;
}

async function open(api, options) {
  reset(document);
  const out = await mount(document, index, Object.assign({ path: "/detections", query: { tab: "packs" }, api, role: "detection_engineer" }, options || {}));
  await tick(5);
  return out;
}

const cardOf = (el) => el.querySelectorAll(".detections-pack").find((c) => textOf(c.querySelector("h2")) === NAME);
const dialogOf = () => overlays(document).querySelector('[role="dialog"]');
const outcome = (dialog, name) => dialog.querySelectorAll(".detections-pack-outcome").find((s) => s.dataset.outcome === name);

test("the words for an update come from the server's counts", () => {
  assert.equal(packs.updateWords({ new: 1, changed: 1, removed: 3 }), "it adds 1 rule, updates 1 rule and takes out 3 rules the pack no longer has");
  assert.equal(packs.updateWords({ new: 0, changed: 2, removed: 0 }), "it updates 2 rules");
  assert.equal(packs.updateWords({ new: 0, changed: 0, removed: 0 }), "");
  assert.equal(packs.updateWords(undefined), "");
  assert.equal(
    packs.installSummary(P("pack_update_without_promote")),
    "1 created, 1 updated, 1 unchanged, 1 kept as edited here, 1 removed, 1 kept and paused, 1 left for someone who may promote, 1 sent back to staging.",
  );
  assert.equal(packs.installReport({ href: (path) => "#" + path }, P("pack_installed")), null, "an install that only creates rules has nothing more to say");
});

test("an update is offered when the server says so, with its counts; rules edited here are not counted", async () => {
  const listed = P("pack_update_list");
  assert.equal(listed.items[0].update_available, true);
  assert.deepEqual(listed.items[0].update, { new: 1, changed: 1, removed: 3 });
  const { el } = await open({ listRulePacks: async () => listed });
  const card = cardOf(el);
  assert.match(textOf(card.querySelector(".badge")), /^Update available$/);
  assert.match(textOf(card), /An update is ready: it adds 1 rule, updates 1 rule and takes out 3 rules the pack no longer has\./);
  assert.match(textOf(card), /1 rule was edited here and keeps your version\./);
  assert.ok(card.querySelector('button[aria-label="Update ' + NAME + '"]'));
  assert.equal(Boolean(card.querySelector('button[aria-label="Install ' + NAME + '"]')), false);
  assert.deepEqual(a11yProblems(document), []);

  // Up to date, with a rule edited here and one kept from an earlier release: not an update.
  const done = await open({ listRulePacks: async () => P("pack_update_list_done") });
  const after = cardOf(done.el);
  assert.match(textOf(after.querySelector(".badge")), /^Installed$/);
  assert.equal(Boolean(after.querySelector('button[aria-label^="Update"]')), false, "edited rules do not make an update");
  assert.doesNotMatch(textOf(after), /An update is ready/);
  assert.match(textOf(after), /1 rule was edited here and keeps your version\. 1 edited rule that the pack no longer has is kept, paused\./);
  assert.deepEqual(a11yProblems(document), []);
});

test("updating without rules:promote: the report names what was removed, kept, left and sent back", async () => {
  const installs = [];
  let updated = false;
  const api = {
    listRulePacks: async () => (updated ? P("pack_update_list_left") : P("pack_update_list")),
    installRulePack: async (id, body) => { installs.push([id, body]); updated = true; return P("pack_update_without_promote"); },
  };
  const { el } = await open(api, { me: writer() });
  fire(cardOf(el).querySelector('button[aria-label="Update ' + NAME + '"]'), "click");
  const ask = dialogOf();
  assert.deepEqual(ask.querySelectorAll('select[name="status"] option').map((o) => o.value), ["staging", "paused"]);
  assert.match(textOf(ask), /The update: it adds 1 rule, updates 1 rule and takes out 3 rules the pack no longer has\./);
  assert.match(textOf(ask), /Rules that are installed already keep their status\./);
  assert.match(textOf(ask), /Your role cannot promote rules: an active rule that the update changes goes back to staging/);
  assert.deepEqual(a11yProblems(document), []);
  fire(ask.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(installs, [["example", { status: "staging" }]]);
  assert.match(textOf(toasts(document)), /Example pack updated: 1 created, 1 updated, 1 unchanged, 1 kept as edited here, 1 removed, 1 kept and paused, 1 left for someone who may promote, 1 sent back to staging\./);

  const report = dialogOf();
  assert.match(textOf(report.querySelector("h2")), /Example pack: what the update did/);
  const removed = outcome(report, "removed");
  assert.match(textOf(removed), /Removed \(1\).*nobody had edited them, so they were deleted\..*example\.old-untouched/);
  assert.equal(removed.querySelectorAll("a").length, 0, "a deleted rule has no page to open");
  const kept = outcome(report, "kept_modified");
  assert.match(textOf(kept), /Kept and paused \(1\).*edited here, so they were kept, and paused\..*example\.old-edited/);
  assert.equal(kept.querySelector("a").getAttribute("href"), "#/detections/example.old-edited");
  assert.match(textOf(outcome(report, "needs_promote")), /Left as they are \(1\).*needs the permission rules:promote.*example\.old-active/);
  assert.match(textOf(outcome(report, "demoted")), /Sent back to staging \(1\).*example\.sign-in-failed/);
  assert.match(textOf(outcome(report, "changed")), /Not updated \(1\).*keep your version\..*example\.key-created/);
  assert.deepEqual(a11yProblems(document), []);
  fire(Array.from(report.querySelectorAll("button")).find((b) => textOf(b) === "Done"), "click");
  assert.equal(Boolean(dialogOf()), false);

  // The rule that was left still makes an update, for someone who may promote.
  const left = cardOf(el);
  assert.match(textOf(left), /An update is ready: it takes out 1 rule the pack no longer has\./);
  assert.match(textOf(left), /1 edited rule that the pack no longer has is kept, paused\./);
  assert.deepEqual(a11yProblems(document), []);
});

test("an administrator's update takes out the rule that was left", async () => {
  let updated = false;
  const api = {
    listRulePacks: async () => (updated ? P("pack_update_list_done") : P("pack_update_list_left")),
    installRulePack: async () => { updated = true; return P("pack_update_done"); },
  };
  const { el } = await open(api, { role: "admin" });
  fire(cardOf(el).querySelector('button[aria-label="Update ' + NAME + '"]'), "click");
  const ask = dialogOf();
  assert.deepEqual(ask.querySelectorAll('select[name="status"] option').map((o) => o.value), ["staging", "active", "paused"]);
  assert.doesNotMatch(textOf(ask), /Your role cannot promote/);
  fire(ask.querySelector("form"), "submit");
  await tick(5);
  const report = dialogOf();
  assert.match(textOf(outcome(report, "removed")), /Removed \(1\).*example\.old-active/);
  assert.equal(Boolean(outcome(report, "needs_promote")), false);
  assert.equal(Boolean(outcome(report, "kept_modified")), false);
  fire(report.querySelector('button[aria-label="Close"]'), "click");
  assert.match(textOf(cardOf(el).querySelector(".badge")), /^Installed$/);
  assert.deepEqual(a11yProblems(document), []);
});

test("the status of a whole pack: a refused pause is explained, a change is reported", async () => {
  const w = await open({ listRulePacks: async () => P("pack_update_list_done"), setRulePackStatus: rejects("detections", "pack_update_pause_forbidden") }, { me: writer() });
  fire(cardOf(w.el).querySelector('button[aria-label="Set the status of the rules of ' + NAME + '"]'), "click");
  const ask = dialogOf();
  assert.deepEqual(ask.querySelectorAll('select[name="status"] option').map((o) => o.value), ["staging", "paused"], "no active without rules:promote");
  assert.match(textOf(ask), /pausing a pack that has an active rule, need the permission rules:promote/);
  ask.querySelector('select[name="status"]').value = "paused";
  fire(ask.querySelector("form"), "submit");
  await tick(5);
  assert.equal(w.calls("setRulePackStatus")[0].args[0], "example");
  assert.deepEqual(w.calls("setRulePackStatus")[0].args[1], { status: "paused" });
  assert.match(textOf(ask.querySelector(".error-panel")), /Pausing a pack that has an active rule needs the permission rules:promote\./);
  assert.deepEqual(a11yProblems(document), []);

  const a = await open({ listRulePacks: async () => P("pack_update_list_done"), setRulePackStatus: async () => P("pack_update_status") }, { role: "admin" });
  fire(cardOf(a.el).querySelector('button[aria-label="Set the status of the rules of ' + NAME + '"]'), "click");
  const dialog = dialogOf();
  assert.deepEqual(dialog.querySelectorAll('select[name="status"] option').map((o) => o.value), ["staging", "active", "paused"]);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(a.calls("setRulePackStatus")[0].args[1], { status: "staging" });
  assert.match(textOf(toasts(document)), /Example pack: 4 rules were already staging\./);
  assert.equal(a.calls("listRulePacks").length, 2, "the list is read again");
  assert.deepEqual(a11yProblems(document), []);

  const reader = await open({ listRulePacks: async () => P("pack_update_list") }, { role: "reader" });
  assert.equal(reader.el.querySelectorAll('button[aria-label^="Update"], button[aria-label^="Set the status"]').length, 0, "a reader only looks");
});

test("a pack the product no longer has is listed with nothing to install", async () => {
  // The server lists it with version null, no shipped rules and its installed rules as `removed`.
  const gone = JSON.parse(JSON.stringify(P("pack_update_list_done")));
  Object.assign(gone.items[0], { version: null, description: "", rule_count: 0, source_types: [], changed: [], kept_modified: [], removed: ["example.key-created", "example.new-rule", "example.sign-in-failed", "example.steady"] });
  const { el } = await open({ listRulePacks: async () => gone }, { role: "admin" });
  const card = cardOf(el);
  assert.match(textOf(card.querySelector(".badge")), /^No longer shipped$/);
  assert.match(textOf(card), /The product no longer has this pack\. 4 rules installed from it stay until you delete them\./);
  assert.equal(card.querySelectorAll("button").length, 0);
  assert.deepEqual(a11yProblems(document), []);
});
