// pages/settings: Alert response times (the setting alert_sla), Entity risk score (the
// setting entity_risk) and Secrets. Payloads follow the server's shape:
// src/trailgrep/detect/sla.py `targets_view`, src/trailgrep/entities/risk.py DEFAULTS,
// src/trailgrep/store/store.py `secret_status`, src/trailgrep/api/routes/core.py.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, buttonNamed, fieldNamed, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const dialog = () => document.getElementById("overlays").querySelectorAll('[role="dialog"]').at(-1) || null;
const toasts = () => textOf(document.getElementById("toasts"));
const errorUnder = (root, name) => textOf(fieldNamed(root, name).closest(".field").querySelector(".field-error"));
const refusal = (status, error) => () => Promise.reject(Object.assign(new Error(error.message), error, { status }));

async function open(file, api, options) {
  resetPage(document);
  const o = options || {};
  const module = await import(join(WEB, "pages", "settings", file));
  const ctx = await makeCtx({ api, me: o.me || ME.admin, path: "/settings" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(8);
  return { ctx, el, module, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

async function click(root, name) {
  const b = buttonNamed(root, name);
  assert.ok(b, "a control named " + name);
  fire(b, "click");
  await tick(8);
}
const submit = async (root) => {
  fire(root.querySelector("form"), "submit");
  await tick(8);
};

// --- Alert response times -------------------------------------------------------------------

const target = (acknowledge, a, resolve, r) => ({ acknowledge, acknowledge_seconds: a, resolve, resolve_seconds: r });
const SLA_DEFAULTS = { critical: target("15m", 900, "4h", 14400), high: target("1h", 3600, "1d", 86400), medium: target("4h", 14400, "3d", 259200), low: target("1d", 86400, "7d", 604800) };
const SLA = { targets: Object.assign({}, SLA_DEFAULTS, { critical: target("10m", 600, "4h", 14400) }), defaults: SLA_DEFAULTS, at_risk_share: 0.75, problems: [] };

test("response times: the times in force per severity, saved through the checked route, a refusal at its box", async () => {
  let answer = refusal(400, { code: "invalid_alert_sla", message: "`high.acknowledge` is longer than `high.resolve`: an alert is acknowledged before it is resolved.", field: "high.acknowledge" });
  const t = await open("alert_sla.js", { getAlertSla: () => Promise.resolve(SLA), putAlertSla: (...args) => answer(...args) });
  assert.equal(fieldNamed(t.el, "critical.acknowledge").value, "10m");
  assert.equal(fieldNamed(t.el, "low.resolve").value, "7d");
  assert.equal(fieldNamed(t.el, "info.acknowledge").value, "", "no target is an empty box");
  assert.ok(textOf(t.el).includes("once 75% of the time is used"));
  assert.ok(textOf(fieldNamed(t.el, "critical.acknowledge").closest(".field")).includes("Default 15m."));
  assert.deepEqual(a11yProblems(document), []);

  type(fieldNamed(t.el, "medium.resolve"), "soon");
  await submit(t.el);
  assert.equal(t.calls("putAlertSla").length, 0);
  assert.ok(errorUnder(t.el, "medium.resolve").includes("15m, 4h or 3d"));
  type(fieldNamed(t.el, "medium.resolve"), "2d");
  type(fieldNamed(t.el, "high.acknowledge"), "2d");
  type(fieldNamed(t.el, "low.acknowledge"), "");
  await submit(t.el);
  assert.deepEqual(t.calls("putAlertSla")[0].args, [{ value: { critical: { acknowledge: "10m", resolve: "4h" }, high: { acknowledge: "2d", resolve: "1d" }, medium: { acknowledge: "4h", resolve: "2d" }, low: { acknowledge: null, resolve: "7d" }, info: { acknowledge: null, resolve: null } } }]);
  assert.ok(errorUnder(t.el, "high.acknowledge").includes("is longer than `high.resolve`"));
  answer = () => Promise.resolve(SLA);
  type(fieldNamed(t.el, "high.acknowledge"), "30m");
  await submit(t.el);
  assert.ok(toasts().includes("Saved the response times"));
  assert.equal(t.calls("getAlertSla").length, 2);
});

test("response times: the version that was read goes back with the save; a save over someone else's change is refused, said and read again", async () => {
  const theirs = Object.assign({}, SLA, { version: 4, targets: Object.assign({}, SLA.targets, { critical: target("5m", 300, "4h", 14400) }) });
  const reads = [Object.assign({}, SLA, { version: 3 }), theirs];
  let answer = refusal(409, { code: "version_conflict", message: "setting alert_sla was changed by someone else: you sent version 3, the current version is 4; read it again and retry", expected: 3, actual: 4 });
  let read = 0;
  const t = await open("alert_sla.js", { getAlertSla: () => Promise.resolve(reads[Math.min(read++, 1)]), putAlertSla: (...args) => answer(...args) });
  type(fieldNamed(t.el, "low.resolve"), "5d");
  await submit(t.el);
  assert.equal(t.calls("putAlertSla")[0].args[0].version, 3);
  assert.ok(toasts().includes("Someone else changed the response times while this page was open, so nothing was saved."), toasts());
  assert.equal(toasts().includes("Saved the response times"), false);
  // The form shows what the other administrator saved; the next save starts from it.
  assert.equal(t.calls("getAlertSla").length, 2);
  assert.equal(fieldNamed(t.el, "critical.acknowledge").value, "5m");
  assert.equal(fieldNamed(t.el, "low.resolve").value, "7d");
  answer = () => Promise.resolve(theirs);
  type(fieldNamed(t.el, "low.resolve"), "5d");
  await submit(t.el);
  const again = t.calls("putAlertSla")[1].args[0];
  assert.equal(again.version, 4);
  assert.deepEqual([again.value.critical.acknowledge, again.value.low.resolve], ["5m", "5d"]);
  assert.ok(toasts().includes("Saved the response times"));

  // Nothing stored is version 0, and the first save says so.
  const first = await open("alert_sla.js", { getAlertSla: () => Promise.resolve(Object.assign({}, SLA, { version: 0 })), putAlertSla: () => Promise.resolve(SLA) });
  await submit(first.el);
  assert.equal(first.calls("putAlertSla")[0].args[0].version, 0);
});

test("response times: Reset to defaults says what the defaults are and removes the setting; a stored value that is not used is said", async () => {
  const t = await open("alert_sla.js", { getAlertSla: () => Promise.resolve(Object.assign({}, SLA, { problems: ["The setting alert_sla is not used, so the default targets apply: `urgent` is not a severity."] })), deleteSetting: refusal(404, { code: "not_found", message: "no setting named alert_sla" }) });
  assert.ok(textOf(t.el).includes("`urgent` is not a severity."));
  await click(t.el, "Reset to defaults");
  const d = dialog();
  for (const part of ["Critical: acknowledge within 15m, resolve within 4h.", "Low: acknowledge within 1d, resolve within 7d.", "Info: no target."]) assert.ok(textOf(d).includes(part), part);
  await click(d, "Reset to defaults");
  assert.deepEqual(t.calls("deleteSetting")[0].args, ["alert_sla"]);
  assert.ok(toasts().includes("The default response times apply again"), "nothing stored is the same as reset");
  assert.equal(t.calls("getAlertSla").length, 2);
});

test("response times: without settings:write the times are read and nothing can be changed", async () => {
  const t = await open("alert_sla.js", { getAlertSla: () => Promise.resolve(SLA) }, { me: ME.detection_engineer });
  assert.equal(fieldNamed(t.el, "critical.acknowledge"), null);
  assert.equal(buttonNamed(t.el, "Save response times"), null);
  assert.equal(buttonNamed(t.el, "Reset to defaults"), null);
  const rows = t.el.querySelectorAll("tbody tr");
  assert.equal(rows.length, 5);
  assert.ok(textOf(rows[0]).includes("10m"));
  assert.ok(textOf(rows[4]).includes("No target"));
  assert.ok(textOf(t.el).includes("Changing the response times needs the permission settings:write."));
  assert.deepEqual(a11yProblems(document), []);
  const refused = await open("alert_sla.js", { getAlertSla: refusal(403, { code: "forbidden", message: "Your role cannot read alerts.", needs: ["alerts:read"] }) }, { me: ME.detection_engineer });
  assert.ok(textOf(refused.el.querySelector('[data-state="forbidden"]')).includes("alerts:read"));
});

// --- Entity risk score ------------------------------------------------------------------------

test("risk score: nothing stored shows the defaults; only what differs from them is stored", async () => {
  const t = await open("entity_risk.js", { getSetting: refusal(404, { code: "not_found", message: "no setting named entity_risk" }), putSetting: () => Promise.resolve({ name: "entity_risk", value: {}, version: 1, updated_at: "2026-12-24T10:00:00.000000Z" }) });
  assert.deepEqual(t.calls("getSetting")[0].args, ["entity_risk"]);
  assert.ok(textOf(t.el).includes("Nothing is set here, so the defaults apply."));
  const d = t.module.DEFAULTS;
  assert.equal(fieldNamed(t.el, "window_days").value, String(d.window_days));
  assert.equal(fieldNamed(t.el, "severity.critical").value, "40");
  assert.equal(fieldNamed(t.el, "state.acknowledged").value, "0.5");
  assert.equal(fieldNamed(t.el, "repeat.limit").value, "4");
  assert.equal(fieldNamed(t.el, "tactics.max").value, "30");
  assert.equal(fieldNamed(t.el, "watchlist").value, "10");
  assert.deepEqual(a11yProblems(document), []);

  for (const [name, bad] of [["window_days", "91"], ["window_days", "1.5"], ["severity.high", "101"], ["state.open", "2"], ["repeat.limit", "-1"], ["watchlist", "many"]]) {
    const before = fieldNamed(t.el, name).value;
    type(fieldNamed(t.el, name), bad);
    await submit(t.el);
    assert.ok(errorUnder(t.el, name), name + " " + bad);
    type(fieldNamed(t.el, name), before);
  }
  assert.equal(t.calls("putSetting").length, 0);
  type(fieldNamed(t.el, "severity.high"), "30");
  type(fieldNamed(t.el, "watchlist"), "25");
  type(fieldNamed(t.el, "window_days"), "14");
  type(fieldNamed(t.el, "state.acknowledged"), "0.75");
  await submit(t.el);
  // Nothing was stored when the page read it: the save says so with version 0, and the
  // server stores it only while that is still so.
  assert.deepEqual(t.calls("putSetting")[0].args, ["entity_risk", { value: { window_days: 14, severity: { high: 30 }, state: { acknowledged: 0.75 }, watchlist: 25 }, version: 0 }]);
  assert.ok(toasts().includes("Saved the risk score"));
});

test("risk score: the version that was read goes back with the save; a save over someone else's change is refused, said and read again", async () => {
  const theirs = { name: "entity_risk", value: { severity: { high: 55 } }, version: 3, updated_at: "2026-12-24T10:05:00.000000Z" };
  const reads = [{ name: "entity_risk", value: { severity: { high: 30 } }, version: 2, updated_at: "2026-12-24T10:00:00.000000Z" }, theirs];
  let answer = refusal(409, { code: "version_conflict", message: "setting entity_risk was changed by someone else: you sent version 2, the current version is 3; read it again and retry", expected: 2, actual: 3 });
  let read = 0;
  const t = await open("entity_risk.js", { getSetting: () => Promise.resolve(reads[Math.min(read++, 1)]), putSetting: (...args) => answer(...args) });
  type(fieldNamed(t.el, "watchlist"), "25");
  await submit(t.el);
  assert.deepEqual(t.calls("putSetting")[0].args, ["entity_risk", { value: { severity: { high: 30 }, watchlist: 25 }, version: 2 }]);
  assert.ok(toasts().includes("Someone else changed the risk score while this page was open, so nothing was saved."), toasts());
  assert.equal(toasts().includes("Saved the risk score"), false);
  // The form shows what the other administrator saved; the next save starts from it.
  assert.equal(t.calls("getSetting").length, 2);
  assert.equal(fieldNamed(t.el, "severity.high").value, "55");
  assert.equal(fieldNamed(t.el, "watchlist").value, "10");
  answer = () => Promise.resolve(Object.assign({}, theirs, { version: 4 }));
  type(fieldNamed(t.el, "watchlist"), "25");
  await submit(t.el);
  assert.deepEqual(t.calls("putSetting")[1].args, ["entity_risk", { value: { severity: { high: 55 }, watchlist: 25 }, version: 3 }]);
});

test("risk score: a stored value is shown over the defaults; the server's key path lands at that field", async () => {
  const stored = { name: "entity_risk", value: { severity: { high: 30 }, tactics: { each: 5 } }, version: 2, updated_at: "2026-12-24T10:00:00.000000Z" };
  let answer = refusal(400, { code: "invalid_resource", message: "value.severity.high must be a number from 0 to 100", field: "value.severity.high" });
  const t = await open("entity_risk.js", { getSetting: () => Promise.resolve(stored), putSetting: (...args) => answer(...args), deleteSetting: () => Promise.resolve({ deleted: true, id: "entity_risk" }) });
  assert.equal(textOf(t.el).includes("Nothing is set here"), false);
  assert.equal(fieldNamed(t.el, "severity.high").value, "30");
  assert.equal(fieldNamed(t.el, "severity.critical").value, "40");
  assert.equal(fieldNamed(t.el, "tactics.each").value, "5");
  type(fieldNamed(t.el, "severity.high"), "99");
  await submit(t.el);
  assert.equal(errorUnder(t.el, "severity.high"), "value.severity.high must be a number from 0 to 100");
  answer = refusal(400, { code: "invalid_resource", message: "value.repeat must be an object with factor and limit", field: "value.repeat" });
  await submit(t.el);
  assert.equal(errorUnder(t.el, "repeat.factor"), "value.repeat must be an object with factor and limit", "a refusal of a group lands at its first number");
  answer = refusal(400, { code: "invalid_resource", message: "value must be an object", field: "value" });
  await submit(t.el);
  assert.ok(textOf(t.el.querySelector(".form-error")).includes("value must be an object"));

  await click(t.el, "Reset to defaults");
  assert.ok(textOf(dialog()).includes("scores and their order in the entity list can change"));
  await click(dialog(), "Reset to defaults");
  assert.deepEqual(t.calls("deleteSetting")[0].args, ["entity_risk"]);
  assert.ok(toasts().includes("The default risk score applies again"));
  assert.equal(t.calls("getSetting").length, 2);
});

test("risk score: without settings:write the numbers are read and nothing can be changed", async () => {
  const t = await open("entity_risk.js", { getSetting: () => Promise.resolve({ name: "entity_risk", value: { watchlist: 25 }, version: 1 }) }, { me: ME.detection_engineer });
  assert.equal(fieldNamed(t.el, "watchlist"), null);
  assert.equal(buttonNamed(t.el, "Save risk score"), null);
  assert.equal(buttonNamed(t.el, "Reset to defaults"), null);
  assert.ok(textOf(t.el).includes("Points for being on the watchlist25"));
  assert.ok(textOf(t.el).includes("Changing the risk score needs the permission settings:write."));
  assert.deepEqual(a11yProblems(document), []);
});

// --- Secrets ------------------------------------------------------------------------------------

const STATUS = {
  key_set: true,
  key_id: "782fd195",
  old_key_ids: ["06d2b155"],
  values: 3,
  current: 1,
  old: 2,
  unreadable: 0,
  references: 4,
  needs_rotation: true,
  keys: [
    { key_id: "782fd195", values: 1, state: "current" },
    { key_id: "06d2b155", values: 2, state: "old" },
  ],
  items: [
    { kind: "sinks", id: "snk_01", name: "Security Slack", path: "config.webhook_url", key_id: "06d2b155", state: "old" },
    { kind: "sso_connections", id: "sso_01", name: "Okta", path: "client_secret", key_id: "06d2b155", state: "old" },
  ],
  truncated: false,
};
const DONE = { rotated: 2, key_id: "782fd195", old_key_ids: ["06d2b155"], old_keys_still_needed: false, status: { values: 3, current: 3, old: 0, unreadable: 0, references: 4, needs_rotation: false } };

test("secrets: which key each stored secret is under, the procedure, and Rotate with an empty body", async () => {
  const t = await open("secrets.js", { getSecretsStatus: () => Promise.resolve(STATUS), rotateSecrets: () => Promise.resolve(DONE) });
  const text = textOf(t.el);
  for (const part of ["2 stored secrets are still under an earlier key", "782fd195", "06d2b155", "Security Slack (sinks)", "config.webhook_url", "Okta (sso connections)", "Earlier key", "Kept as references4 (never read here)", "move the current key to TRAILGREP_SECRET_KEY_OLD", "trailgrep admin rotate-secrets --status", "It never shows a key or a secret"]) assert.ok(text.includes(part), part);
  assert.equal(t.el.querySelectorAll('[data-part="procedure"] ol li').length, 3);
  assert.deepEqual(a11yProblems(document), []);
  await click(t.el, "Rotate");
  assert.ok(textOf(dialog()).includes("2 stored secrets are rewritten with the current key, 782fd195."));
  assert.ok(textOf(dialog()).includes("It is safe to do this twice."));
  await click(dialog(), "Rotate");
  assert.deepEqual(t.calls("rotateSecrets")[0].args, [{}], "no key is ever sent");
  assert.ok(toasts().includes("Re-encrypted 2 secrets with the current key"));
  assert.ok(textOf(t.el).includes("No earlier key is needed any more: remove TRAILGREP_SECRET_KEY_OLD and restart the server."));
  assert.equal(t.calls("getSecretsStatus").length, 2);
});

test("secrets: each refusal of a rotation is said in words, with what to do", async () => {
  const cases = [
    ["secret_key_missing", "TRAILGREP_SECRET_KEY is not set, so no secret is stored encrypted and there is nothing to rotate.", {}, ["started without an encryption key", "Set TRAILGREP_SECRET_KEY in the environment of the server and restart it."]],
    ["old_key_missing", "1 stored secret is under a key this server was not started with (key id 0a1b2c3d). Nothing was changed.", { missing_key_ids: ["0a1b2c3d"] }, ["Key id: 0a1b2c3d.", "Put that earlier key in TRAILGREP_SECRET_KEY_OLD", "If the key is lost, those secrets cannot be recovered"]],
    ["secret_unreadable", "A stored secret cannot be read with the keys given, so nothing was changed: bad tag.", {}, ["could not be read with the keys the server has", "Check that TRAILGREP_SECRET_KEY_OLD holds the key"]],
  ];
  for (const [code, message, extra, parts] of cases) {
    const t = await open("secrets.js", { getSecretsStatus: () => Promise.resolve(STATUS), rotateSecrets: refusal(409, Object.assign({ code, message }, extra)) });
    await click(t.el, "Rotate");
    await click(dialog(), "Rotate");
    const said = textOf(t.el.querySelector('[data-refusal="' + code + '"]'));
    for (const part of parts.concat([message])) assert.ok(said.includes(part), code + ": " + part);
    assert.deepEqual(a11yProblems(document), []);
  }
});

test("secrets: no key set, a secret that cannot be read, all well, and a role without settings:write", async () => {
  const unset = await open("secrets.js", { getSecretsStatus: () => Promise.resolve(Object.assign({}, STATUS, { key_set: false, key_id: null, old_key_ids: [], values: 0, current: 0, old: 0, needs_rotation: false, keys: [], items: [] })) });
  assert.ok(textOf(unset.el).includes("No encryption key is set (TRAILGREP_SECRET_KEY)."));
  assert.equal(buttonNamed(unset.el, "Rotate").disabled, true, "nothing to rotate without a key");
  assert.ok(textOf(unset.el).includes("Needs an encryption key"));

  const lost = await open("secrets.js", { getSecretsStatus: () => Promise.resolve(Object.assign({}, STATUS, { unreadable: 1, old: 0, needs_rotation: false, keys: [{ key_id: "0a1b2c3d", values: 1, state: "unreadable" }], items: [{ kind: "sinks", id: "snk_01", name: null, path: "config.token", key_id: "0a1b2c3d", state: "unreadable" }] })) });
  assert.ok(textOf(lost.el).includes("1 stored secret is under a key this server was not started with"));
  assert.ok(textOf(lost.el).includes("Key not given"));
  assert.ok(textOf(lost.el).includes("snk_01 (sinks)"));

  const well = await open("secrets.js", { getSecretsStatus: () => Promise.resolve(Object.assign({}, STATUS, { old_key_ids: [], current: 3, old: 0, needs_rotation: false, keys: [{ key_id: "782fd195", values: 3, state: "current" }], items: [] })) });
  assert.ok(textOf(well.el).includes("Every stored secret is under the current key."));
  assert.deepEqual(a11yProblems(document), []);

  const reader = await open("secrets.js", { getSecretsStatus: () => Promise.resolve(STATUS) }, { me: ME.detection_engineer });
  assert.ok(textOf(reader.el.querySelector('[data-state="forbidden"]')).includes("settings:write"));
  assert.equal(reader.calls("getSecretsStatus").length, 0, "nothing is asked of the server");
  assert.equal(buttonNamed(reader.el, "Rotate"), null);
});
