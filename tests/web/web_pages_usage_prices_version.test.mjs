// Settings, Usage: the price table is saved from the version it was read at.
//
// The table is one setting (`pricing`). The form shows the rates and sends the whole
// table back, with the base fee and the free allowance as it read them. So a page that
// was open while someone else changed a price wrote the old prices back. The save now
// carries the version the table was read at, and the server stores it only while the
// table is still at that version.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, payload, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));
const toasts = () => textOf(document.getElementById("toasts"));
const TABLE = payload("setting_pricing");
const at = (version, change) => {
  const copy = JSON.parse(JSON.stringify(TABLE));
  copy.version = version;
  if (change) change(copy.value);
  return copy;
};
const rate = (value, profile, retention) => value.rates.find((r) => r.profile === profile && r.retention === retention);
const notFound = () => errorFromResponse(404, { error: { code: "not_found", message: "No such setting." } }, "GET", "/v1/settings/pricing");
const conflict = () => errorFromResponse(409, { error: { code: "version_conflict", message: "setting pricing was changed by someone else: you sent version 3, the current version is 4; read it again and retry", expected: 3, actual: 4 } }, "PUT", "/v1/settings/pricing");

async function open(api, options) {
  resetPage(document);
  const module = await import(join(WEB, "pages", "settings", "usage.js"));
  const ctx = await makeCtx({ api: Object.assign({ getUsage: answers("usage") }, api), me: (options || {}).me || ME.admin, query: {}, path: "/settings" });
  const out = module.render(ctx);
  document.getElementById("app").appendChild(out.el);
  await tick(8);
  return { el: out.el, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

async function save(t, name, value) {
  t.el.querySelector('input[name="' + name + '"]').value = value;
  fire(buttonNamed(t.el, "Save prices"), "click");
  await tick(10);
}

test("the prices go back with the version the table was read at, and the next save with the version read after it", async () => {
  let reads = 0;
  const t = await open({ getSetting: async () => ((reads += 1), at(2 + reads)), putSetting: async () => at(9) });
  await save(t, "lean:30d", "0.2");
  await save(t, "lean:30d", "0.21");
  const sent = t.calls("putSetting").map((call) => call.args);
  assert.deepEqual(sent.map(([name, body]) => [name, body.version, rate(body.value, "lean", "30d").rate_per_gb]), [["pricing", 3, "0.2"], ["pricing", 4, "0.21"]]);
  assert.ok(toasts().includes("Prices saved"));
});

test("the first price table is saved as version 0: only while there is still none", async () => {
  const t = await open({ getUsage: answers("usage_unpriced"), getSetting: () => Promise.reject(notFound()), putSetting: async () => at(1) });
  assert.ok(textOf(t.el).includes("No price table is set, so there is no amount."));
  await save(t, "full:30d", "0.3");
  const [name, body] = t.calls("putSetting")[0].args;
  assert.deepEqual([name, body.version, body.value.rates], ["pricing", 0, [{ profile: "full", retention: "30d", rate_per_gb: "0.3" }]]);
});

test("a table read from a server that gives no version is saved without one", async () => {
  const old = at(1);
  delete old.version;
  const t = await open({ getSetting: async () => old, putSetting: async () => old });
  await save(t, "lean:30d", "0.2");
  assert.equal("version" in t.calls("putSetting")[0].args[1], false);
});

test("prices that someone else changed meanwhile are not written over: the save says so and shows theirs", async () => {
  let reads = 0;
  const theirs = at(4, (value) => {
    rate(value, "full", "90d").rate_per_gb = "0.55";
  });
  const t = await open({
    getSetting: async () => ((reads += 1), reads === 1 ? at(3) : theirs),
    putSetting: () => Promise.reject(conflict()),
  });
  assert.equal(t.el.querySelector('input[name="full:90d"]').value, "0.4");
  await save(t, "lean:30d", "0.2");
  assert.equal(t.calls("putSetting")[0].args[1].version, 3);
  assert.ok(toasts().includes("Someone else changed the prices while this page was open, so nothing was saved. These are the prices as they are now."), toasts());
  assert.equal(toasts().includes("Prices saved"), false);
  // The table was read again: their price is shown, and what was typed is not.
  assert.equal(reads, 2);
  assert.equal(t.el.querySelector('input[name="full:90d"]').value, "0.55");
  assert.equal(t.el.querySelector('input[name="lean:30d"]').value, "0.18");
  assert.equal(textOf(t.el).includes("Could not save the prices"), false);
  assert.equal(textOf(t.el).includes("read it again and retry"), false);
  assert.deepEqual(a11yProblems(document), []);
});

test("another refusal is still shown where the prices are", async () => {
  const refused = errorFromResponse(400, { error: { code: "invalid_request", message: "rates[0].rate_per_gb must be a number of 0 or more.", field: "value" } }, "PUT", "/v1/settings/pricing");
  const t = await open({ getSetting: async () => at(3), putSetting: () => Promise.reject(refused) });
  await save(t, "lean:30d", "-1");
  assert.ok(textOf(t.el).includes("Could not save the prices"));
  assert.equal(t.calls("getSetting").length, 1, "the table is not read again, so what was typed stays");
});
