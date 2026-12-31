// pages/detections: the rule list, rule packs, ATT&CK coverage and Sigma import, in
// every state and for each role, over payloads captured from the server
// (tests/web/payloads/detections/capture.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, rejects, me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "detections", "index.js"));
const model = await import(join(WEB, "pages", "detections", "model.js"));
const coverage = await import(join(WEB, "pages", "detections", "coverage.js"));
const packs = await import(join(WEB, "pages", "detections", "packs.js"));

const P = (name) => payload("detections", name);
const rowsOf = (el) => el.querySelectorAll("tbody tr[data-index]");

// rules:write without rules:promote (the server's `agent` role has this shape).
function writer() {
  const who = me("analyst");
  who.permissions = who.permissions.concat(["rules:write"]);
  return who;
}

async function open(api, options) {
  const out = await mount(document, index, Object.assign({ path: "/detections", api, role: "detection_engineer" }, options || {}));
  await tick(5);
  return out;
}

test("list filters, tabs and rule health are plain functions of the URL and the rule", () => {
  assert.deepEqual(model.rulesParams(model.rulesFilters({})), { limit: 100 });
  assert.deepEqual(model.rulesParams(model.rulesFilters({ status: "ACTIVE", severity: "high", type: "threshold", q: " root ", tag: "attack.t1098", bogus: "x" }), "o100"), { limit: 100, status: "active", severity: "high", type: "threshold", tag: "attack.t1098", q: "root", cursor: "o100" });
  assert.equal(model.rulesFilters({ status: "deleted" }).status, "", "an unknown status is not sent");
  assert.equal(model.tabOf({}), "rules");
  assert.equal(model.tabOf({ tab: "coverage" }), "coverage");
  assert.equal(model.tabOf({ tab: "nope" }), "rules");
  assert.equal(model.ruleHealth({ status: "active", errors_24h: 0, last_run_at: "2026-12-20T11:13:00Z" }).word, "Running");
  assert.equal(model.ruleHealth({ status: "paused" }).word, "Paused");
  assert.equal(model.ruleHealth({ status: "active" }).word, "Not run yet");
  const failing = model.ruleHealth({ status: "active", errors_24h: 3, last_error: "The index main does not exist." });
  assert.equal(failing.word, "Failing");
  assert.match(failing.text, /3 errors in 24 hours: The index main does not exist\./);
});

test("the rule list shows status, severity, health and volume for each rule", async () => {
  let answer;
  const { el, ctx } = await open({ listRules: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(P("rules"));
  await tick(5);
  assert.deepEqual(ctx.calls[0].args[0], { limit: 100 });
  const rows = rowsOf(el);
  const wrap = el.querySelector(".table-wrap");
  assert.equal(wrap.style.getPropertyValue("--table-row-h"), "56px");
  for (const room of [895, 986]) {
    assert.ok(wrap.fit(room) <= room);
    assert.ok(wrap.querySelector(".detections-health"));
  }
  wrap.fit(0);
  assert.equal(rows.length, 3);
  assert.match(textOf(rows[0]), /Paused.*Critical.*Correlation.*Paused/);
  assert.match(textOf(rows[2]), /IAM access key created for another user.*Active.*High.*Event.*Running.*6/);
  assert.equal(rows[2].querySelector("a").getAttribute("href"), "#/detections/aws.iam.access-key-created-for-another-user");
  assert.match(textOf(el.querySelector(".detections-summary")), /^3 rules shown$/);
  assert.equal(findByText(el, "New rule", "a").getAttribute("href"), "#/detections/new");
  assert.deepEqual(el.querySelectorAll(".alerts-kit-nav a").map(textOf), ["Rules", "Rule packs", "Coverage", "Check past data", "Import Sigma"]);
  assert.equal(el.querySelector('.alerts-kit-nav a[aria-current="page"]').textContent, "Rules");
  assert.deepEqual(a11yProblems(document), []);
});

test("a failing rule says so in words, with the error", async () => {
  const page = P("rules");
  page.items[2] = Object.assign({}, page.items[2], { errors_24h: 4, last_error: "The index main does not exist." });
  page.broken = [{ id: "custom.bad", error: "query does not parse" }];
  const { el } = await open({ listRules: async () => page });
  assert.match(textOf(rowsOf(el)[2]), /Failing The index main does not exist\./);
  assert.match(textOf(el.querySelector(".detections-broken")), /The rule custom\.bad could not be read: query does not parse/);
  assert.deepEqual(a11yProblems(document), []);
});

test("rule filters come from the URL and go back into it", async () => {
  const { el, ctx, calls, page } = await open({ listRules: async (q) => (q.status === "staging" ? P("rules_staging") : P("rules")) }, { query: { status: "staging", severity: "medium" } });
  assert.deepEqual(calls("listRules")[0].args[0], { limit: 100, status: "staging", severity: "medium" });
  assert.equal(rowsOf(el).length, 1);
  const status = el.querySelector('select[name="status"]');
  assert.equal(status.value, "staging");
  status.value = "any";
  fire(status, "change");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { status: null }, push: true });
  assert.deepEqual(calls("listRules").at(-1).args[0], { limit: 100, severity: "medium" });
  type(el.querySelector('input[name="q"]'), "access key");
  await tick(300);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { q: "access key" }, push: false }, "typing does not fill the history");
  assert.equal(calls("listRules").at(-1).args[0].q, "access key");
  const before = calls("listRules").length;
  page.update(ctx);
  await tick(5);
  assert.equal(calls("listRules").length, before, "the router's echo asks nothing");
});

test("no rules: install a pack; no match: clear the filters; failures say why", async () => {
  const a = await open({ listRules: async () => P("rules_empty") });
  assert.match(textOf(a.el), /No detection rules yet/);
  assert.equal(findByText(a.el, "Browse rule packs", "a").getAttribute("href"), "#/detections?tab=packs");
  assert.deepEqual(a11yProblems(document), []);

  const b = await open({ listRules: async () => P("rules_empty") }, { query: { q: "zzz" } });
  assert.match(textOf(b.el), /No rules match these filters/);
  fire(findByText(b.el, "Clear filters", "button"), "click");
  await tick(5);
  assert.deepEqual(b.calls("listRules").at(-1).args[0], { limit: 100 });

  const c = await open({ listRules: rejects("detections", "rules_forbidden") });
  assert.match(textOf(c.el), /Your role cannot see detection rules/);
  assert.match(textOf(c.el), /rules:read/);

  let fail = true;
  const d = await open({ listRules: async () => { if (fail) throw Object.assign(new Error("Storage is busy."), { status: 500, code: "internal_error" }); return P("rules"); } });
  assert.match(textOf(d.el.querySelector(".error-panel")), /Could not load the rules.*Storage is busy\./);
  fail = false;
  fire(findByText(d.el, "Retry", "button"), "click");
  await tick(5);
  assert.equal(rowsOf(d.el).length, 3);
});

test("what each role sees on Detections", async () => {
  const reader = await open({ listRules: async () => P("rules") }, { role: "reader" });
  assert.equal(findByText(reader.el, "New rule", "a"), null);
  assert.deepEqual(reader.el.querySelectorAll(".alerts-kit-nav a").map(textOf), ["Rules", "Rule packs", "Coverage"], "import needs rules:write");
  assert.equal(rowsOf(reader.el).length, 3);

  const none = await open({ listRules: async () => P("rules") }, { role: "ingest" });
  assert.deepEqual(none.names(), []);
  assert.match(textOf(none.el), /needs the permission rules:read/);
  assert.deepEqual(a11yProblems(document), []);

  const importTab = await open({}, { role: "reader", query: { tab: "import" } });
  assert.match(textOf(importTab.el), /Your role cannot import rules/);
});

test("the tab is in the URL; moving between tabs swaps the view", async () => {
  const api = { listRules: async () => P("rules"), listRulePacks: async () => P("packs"), getRuleCoverage: async () => P("coverage") };
  const { el, ctx, page, names } = await open(api, { query: { tab: "packs" } });
  assert.equal(el.querySelector('.alerts-kit-nav a[aria-current="page"]').textContent, "Rule packs");
  assert.deepEqual(names(), ["listRulePacks"]);
  assert.equal(findByText(el, "Coverage", "a").getAttribute("href"), "#/detections?tab=coverage");
  ctx.query = { tab: "coverage" };
  page.update(ctx);
  await tick(5);
  assert.deepEqual(names(), ["listRulePacks", "getRuleCoverage"]);
  assert.equal(el.querySelector(".detections-pack-grid"), null);
  ctx.query = {};
  page.update(ctx);
  await tick(5);
  assert.equal(rowsOf(el).length, 3);
});

test("rule packs: browse, see what a pack covers, install into staging", async () => {
  const installs = [];
  let installed = false;
  const api = {
    listRulePacks: async () => (installed ? P("packs_after_install") : P("packs")),
    getRulePack: async () => P("pack"),
    installRulePack: async (id, body) => { installs.push([id, body]); installed = true; return P("pack_installed"); },
  };
  const { el, ctx, calls } = await open(api, { query: { tab: "packs" } });
  const cards = el.querySelectorAll(".detections-pack");
  assert.equal(cards.length, P("packs").items.length);
  const aws = cards.find((c) => textOf(c.querySelector("h2")) === "Amazon Web Services");
  const size = P("packs").items.find((p) => p.id === "aws").rule_count;
  assert.match(textOf(aws), /Not installed/);
  assert.ok(textOf(aws).includes(size + " rules"));
  assert.equal(Boolean(aws.querySelector('button[aria-label^="Set the status"]')), false, "a pack that is not installed has no rules to set");
  assert.deepEqual(a11yProblems(document), []);

  fire(aws.querySelector('button[aria-label="What Amazon Web Services covers"]'), "click");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1).patch, { pack: "aws" });
  const panel = overlays(document).querySelector('[role="dialog"]');
  assert.equal(calls("getRulePack")[0].args[0], "aws");
  assert.ok(textOf(panel).includes(size + " rules for aws:cloudtrail"));
  assert.match(textOf(panel), /Tactics covered: /);
  assert.equal(panel.querySelectorAll("tbody tr[data-index]").length, 12);
  assert.match(textOf(panel.querySelector("tbody tr")), /IAM Access Analyzer analyzer deleted.*Medium.*T1562\.001.*Not installed/);
  assert.deepEqual(a11yProblems(document), []);
  fire(panel.querySelector('button[aria-label="Close"]'), "click");

  fire(aws.querySelector('button[aria-label="Install Amazon Web Services"]'), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.deepEqual(dialog.querySelectorAll('select[name="status"] option').map((o) => o.value), ["staging", "active", "paused"]);
  assert.deepEqual(a11yProblems(document), []);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(installs, [["aws", { status: "staging" }]]);
  assert.match(textOf(toasts(document)), /Amazon Web Services installed: 12 created\./);
  const after = el.querySelectorAll(".detections-pack").find((c) => textOf(c.querySelector("h2")) === "Amazon Web Services");
  assert.match(textOf(after), /Installed/);
  assert.equal(Boolean(after.querySelector('button[aria-label="Update Amazon Web Services"]')), false, "nothing to update: the server says update_available false");
  assert.equal(Boolean(after.querySelector('button[aria-label="Install Amazon Web Services"]')), false);
  assert.ok(after.querySelector('button[aria-label="Set the status of the rules of Amazon Web Services"]'));
  assert.equal(overlays(document).querySelectorAll('[role="dialog"]').length, 0, "an install that only created rules needs no report");
  assert.equal(packs.installSummary({ created: ["a"], updated: 2, unchanged: [], errors: ["x"] }), "1 created, 2 updated; 1 rule could not be installed.");
});

test("installing a pack by role: active needs rules:promote, readers cannot install", async () => {
  const reader = await open({ listRulePacks: async () => P("packs") }, { role: "reader", query: { tab: "packs" } });
  assert.equal(reader.el.querySelector('button[aria-label^="Install"]'), null);
  assert.ok(reader.el.querySelector('button[aria-label^="What"]'));

  const w = await open({ listRulePacks: async () => P("packs"), installRulePack: rejects("detections", "pack_install_forbidden") }, { me: writer(), query: { tab: "packs" } });
  fire(w.el.querySelector('button[aria-label="Install Amazon Web Services"]'), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.deepEqual(dialog.querySelectorAll('select[name="status"] option').map((o) => o.value), ["staging", "paused"], "no active without rules:promote");
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(textOf(dialog.querySelector(".error-panel")), /Installing rules as active needs the permission rules:promote/);

  const failed = await open({ listRulePacks: rejects("detections", "rules_forbidden") }, { query: { tab: "packs" } });
  assert.match(textOf(failed.el), /Your role cannot see rule packs/);
  const empty = await open({ listRulePacks: async () => ({ items: [], next: null }) }, { query: { tab: "packs" } });
  assert.match(textOf(empty.el), /No rule packs on this server/);
});

test("coverage draws the ATT&CK matrix from the coverage endpoint", async () => {
  const data = P("coverage");
  const { el } = await open({ getRuleCoverage: async () => data }, { query: { tab: "coverage" } });
  assert.match(textOf(el.querySelector(".detections-cov-tiles")), /Tactics covered\s*2 of 14/);
  const tactics = el.querySelectorAll(".detections-cov-tactic");
  assert.deepEqual(tactics.map((t) => textOf(t.querySelector("h3"))), data.tactics.map((t) => t.name), "one column per tactic, in the server's order");
  const persistence = tactics.find((t) => textOf(t.querySelector("h3")) === "Persistence");
  assert.match(textOf(persistence), /TA0003 1 active rule/);
  const cell = persistence.querySelector(".detections-cov-cell");
  assert.match(textOf(cell), /T1098\.001\s*1 active rule/, "the state is a word, not only a colour");
  assert.equal(cell.querySelector("a").getAttribute("href"), "#/detections/aws.iam.access-key-created-for-another-user");
  const recon = tactics.find((t) => textOf(t.querySelector("h3")) === "Reconnaissance");
  assert.match(textOf(recon), /No rule covers this tactic\./);
  assert.match(textOf(el), /Tactics with no active rule/);
  assert.match(textOf(el), /Rules with no ATT&CK tag/);
  assert.ok(findByText(el, "Access key created, then bulk object reads, by the same principal", "a"));
  assert.deepEqual(a11yProblems(document), []);

  assert.deepEqual(coverage.coverState({ rules_active: 0, rules_staging: 2 }), { state: "staging", text: "2 rules in staging" });
  assert.equal(coverage.coverState({ active: 0, staging: 0, paused: 1 }).state, "paused");
  assert.equal(coverage.coverState({ available_rules: 3 }).text, "3 rules available in packs");
  assert.equal(coverage.coverState({}).text, "No rule");

  const none = JSON.parse(JSON.stringify(data));
  none.summary.rules = 0;
  const empty = await open({ getRuleCoverage: async () => none }, { query: { tab: "coverage" } });
  assert.match(textOf(empty.el), /No rules to map yet/);
  const bad = await open({ getRuleCoverage: rejects("detections", "rules_forbidden") }, { query: { tab: "coverage" } });
  assert.match(textOf(bad.el), /Your role cannot see detection coverage/);
});

test("Sigma import converts first and saves to staging only when asked", async () => {
  const sent = [];
  const api = { importSigma: async (body) => { sent.push(body); return body.save ? P("sigma_saved") : P("sigma_preview"); } };
  const { el, ctx } = await open(api, { query: { tab: "import" } });
  const box = el.querySelector('textarea[name="sigma"]');
  fire(findByText(el, "Convert", "button"), "click");
  await tick(5);
  assert.equal(sent.length, 0);
  assert.match(textOf(box.closest(".field")), /Paste a Sigma rule or choose a file first\./);
  fire(findByText(el, "Use an example", "button"), "click");
  assert.match(box.value, /^title: Console login without MFA/);
  fire(findByText(el, "Convert", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0], { yaml: box.value });
  const out = el.querySelector(".detections-sigma-result");
  assert.match(textOf(out), /1 rule converted\./);
  assert.match(textOf(out), /Console login without MFA/);
  assert.match(textOf(out), /Comparisons in the `where` stage read the first value/);
  assert.ok(out.querySelector("pre").textContent.includes("query:"), "the converted rule is shown as YAML");
  assert.deepEqual(a11yProblems(document), []);
  const save = findByText(el, "Save 1 rule to staging", "button");
  assert.equal(save.hasAttribute("hidden"), false);
  fire(save, "click");
  await tick(5);
  assert.deepEqual(sent[1], { yaml: box.value, save: true });
  assert.match(textOf(el.querySelector(".detections-sigma-result")), /Saved to staging\./);
  assert.match(textOf(toasts(document)), /1 rule saved to staging\./);
  fire(findByText(toasts(document), "See staging rules", "button"), "click");
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/detections", query: { status: "staging" } });
});

test("Sigma text the server cannot read is reported beside the text; files fill the box", async () => {
  const { el } = await open({ importSigma: rejects("detections", "sigma_unreadable") }, { query: { tab: "import" } });
  const box = el.querySelector('textarea[name="sigma"]');
  const file = el.querySelector('input[type="file"]');
  file.files = [{ text: async () => "title: one\n" }, { text: async () => "title: two\n" }];
  fire(file, "change");
  await tick(5);
  assert.equal(box.value, "title: one\n---\ntitle: two\n");
  box.value = "title: [unclosed";
  fire(findByText(el, "Convert", "button"), "click");
  await tick(5);
  assert.match(textOf(box.closest(".field").querySelector(".field-error")), /The text could not be read: the text is not valid YAML/);
  assert.equal(box.getAttribute("aria-invalid"), "true");
  assert.deepEqual(a11yProblems(document), []);
});
