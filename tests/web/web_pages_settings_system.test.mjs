// pages/settings: Indexes, Usage and cost, Audit log, Health, AI and MCP, over the
// answers the server gave (tests/web/payloads/settings), for the roles that differ.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, type, fire } from "./fakedom.mjs";
import { WEB, makeCtx, a11yProblems } from "./helpers.mjs";
import { ME, answers, buttonNamed, deferred, fieldNamed, payload, rejects, resetPage } from "./payloads/settings/kit.mjs";

const { document } = installDom();
const overlays = () => document.getElementById("overlays");
const dialog = () => overlays().querySelectorAll('[role="dialog"]').at(-1) || null;
const toasts = () => textOf(document.getElementById("toasts"));

async function open(file, api, options) {
  resetPage(document);
  const o = options || {};
  const module = await import(join(WEB, "pages", "settings", file));
  const ctx = await makeCtx({ api, me: o.me || ME.admin, query: o.query || {}, path: "/settings" });
  const out = module.render(ctx);
  const el = out.el || out;
  document.getElementById("app").appendChild(el);
  await tick(8);
  return { ctx, el, view: out, calls: (name) => ctx.calls.filter((c) => c.name === name) };
}

const click = async (root, name) => {
  const b = buttonNamed(root, name);
  assert.ok(b, "a control named " + name);
  fire(b, "click");
  await tick(8);
};
const errorUnder = (root, name) => textOf(fieldNamed(root, name).closest(".field").querySelector(".field-error"));

// --- Indexes ----------------------------------------------------------------------------

test("indexes: profile, retention, size and span of each; system indexes are marked and cannot be changed", async () => {
  const wait = deferred();
  const t = await open("indexes.js", { listIndexes: () => wait.promise });
  assert.ok(t.el.querySelector('[role="status"][aria-label="Loading"]'));
  wait.resolve(payload("indexes_after"));
  await tick(8);
  const items = payload("indexes_after").items;
  assert.equal(t.el.querySelectorAll("tbody tr").length, items.length);
  const text = textOf(t.el);
  for (const part of ["aws-cloudtrail", "Full", "Lean", "90 days", "Not reported", "2026-12-24 to 2026-12-24"]) assert.ok(text.includes(part), part);
  assert.ok(buttonNamed(t.el, "Change aws-cloudtrail"));
  assert.ok(buttonNamed(t.el, "Delete aws-cloudtrail"));
  const system = items.find((i) => i.builtin);
  if (system) assert.equal(buttonNamed(t.el, "Delete " + system.name), null);
  assert.deepEqual(a11yProblems(document), []);
});

test("indexes: create with a profile that says what it gives up; a taken name is said under Name", async () => {
  let answer = rejects("error_index_exists");
  const t = await open("indexes.js", { listIndexes: answers("indexes"), createIndex: () => answer() });
  await click(t.el, "Create an index");
  const d = dialog();
  const profile = fieldNamed(d, "profile");
  profile.value = "compact";
  fire(profile, "change");
  assert.ok(textOf(d).includes("About 22% of the raw JSON. Gives up:"));
  type(fieldNamed(d, "name"), "aws-cloudtrail");
  assert.deepEqual(a11yProblems(document), []);
  fire(d.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("createIndex")[0].args[0], { name: "aws-cloudtrail", profile: "compact", retention_days: 90 });
  assert.ok(textOf(d).includes(payload("error_index_exists").body.error.message.slice(0, 25)), "the refusal is shown in the dialog");
  assert.equal(fieldNamed(d, "name").value, "aws-cloudtrail");
  answer = answers("index_create");
  type(fieldNamed(d, "name"), "app-logs");
  fire(d.querySelector("form"), "submit");
  await tick(8);
  assert.equal(dialog(), null);
  assert.ok(toasts().includes("Created the index"));
});

test("indexes: every profile is offered, and slim says what Trailgrep finishes", async () => {
  const t = await open("indexes.js", { listIndexes: answers("indexes"), createIndex: answers("index_create") });
  await click(t.el, "Create an index");
  const d = dialog();
  const profile = fieldNamed(d, "profile");
  assert.deepEqual(
    profile.querySelectorAll("option").map((o) => [o.value, textOf(o)]),
    [["full", "Full"], ["lean", "Lean"], ["compact", "Compact"], ["slim", "Slim"]],
  );
  profile.value = "slim";
  fire(profile, "change");
  assert.ok(textOf(d).includes("The smallest index, about 14% smaller than compact. Gives up:"));
  assert.ok(textOf(d).includes("searches and group-bys on any other field are finished by Trailgrep"));
  type(fieldNamed(d, "name"), "flow-archive");
  assert.deepEqual(a11yProblems(document), []);
  fire(d.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("createIndex")[0].args[0], { name: "flow-archive", profile: "slim", retention_days: 90 });
  assert.equal(dialog(), null);
});

test("indexes: change retention, with the server's note; delete needs the name typed", async () => {
  const t = await open("indexes.js", { listIndexes: answers("indexes_after"), updateIndex: answers("index_update"), deleteIndex: answers("index_delete") });
  await click(t.el, "Change aws-cloudtrail");
  const d = dialog();
  assert.ok(textOf(d).includes("keeps its name and its full profile for life"));
  const keep = fieldNamed(d, "retention_days");
  keep.value = "365";
  type(fieldNamed(d, "description"), "Cloud audit trail, all accounts.");
  fire(d.querySelector("form"), "submit");
  await tick(8);
  // Only what changed is sent; a longer period removes nothing, so no name is asked for.
  assert.deepEqual(t.calls("updateIndex")[0].args, ["aws-cloudtrail", { retention_days: 365, description: "Cloud audit trail, all accounts." }]);
  assert.ok(toasts().includes("this search engine cannot change it on an existing index"), "the server's note is passed on");

  await click(t.el, "Delete aws-cloudtrail");
  const confirm = dialog();
  assert.ok(textOf(confirm).includes("for good"));
  assert.equal(buttonNamed(confirm, "Delete").disabled, true);
  type(confirm.querySelector("input"), "aws-cloudtrail");
  fire(confirm.querySelector("form"), "submit");
  await tick(8);
  assert.deepEqual(t.calls("deleteIndex")[0].args, ["aws-cloudtrail"]);
  assert.deepEqual(a11yProblems(document), []);
});

test("indexes: a role with indexes:read only sees the list; a refusal, nothing and a failure are said", async () => {
  const t = await open("indexes.js", { listIndexes: answers("indexes_after") }, { me: ME.analyst });
  assert.equal(t.el.querySelectorAll("tbody tr").length, payload("indexes_after").items.length);
  assert.ok(textOf(t.el).includes("needs the permission settings:write"));
  assert.equal(buttonNamed(t.el, "Create an index"), null);
  assert.equal(buttonNamed(t.el, "Delete aws-cloudtrail"), null);
  assert.deepEqual(a11yProblems(document), []);
  const refused = await open("indexes.js", { listIndexes: rejects("indexes_contractor") }, { me: ME.analyst });
  assert.ok(textOf(refused.el.querySelector('[data-state="forbidden"]')).includes("indexes:read"), "the server's refusal names the permission");
  const empty = await open("indexes.js", { listIndexes: () => Promise.resolve({ items: [], next: null }) });
  assert.ok(textOf(empty.el).includes("No index yet"));
  const broken = await open("indexes.js", { listIndexes: () => Promise.reject(Object.assign(new Error("The engine is not reachable."), { status: 503, code: "engine_unavailable" })) });
  assert.ok(textOf(broken.el.querySelector(".error-panel")).includes("Could not load indexes"));
  assert.deepEqual(a11yProblems(document), []);
});

// --- Usage and cost -----------------------------------------------------------------------

const USAGE = { getUsage: answers("usage"), getSetting: answers("setting_pricing") };

test("usage: totals, GB per day by index, cost per index and the price table", async () => {
  const t = await open("usage.js", USAGE);
  const usage = payload("usage");
  const sent = t.calls("getUsage")[0].args[0];
  assert.equal(sent.by, "day");
  assert.ok(Date.parse(sent.end) - Date.parse(sent.start) === 30 * 86400000);
  const tiles = textOf(t.el.querySelector(".settings-tiles"));
  for (const part of ["Ingested", "189.55 GB", "Cost", "$46.78", "Searches run", "Not charged"]) assert.ok(tiles.includes(part), part + " in " + tiles);
  assert.ok(textOf(t.el.querySelector("figure")).includes("GB ingested per day, by index"));
  const rows = t.el.querySelectorAll('table[aria-label="Usage by index"] tbody tr');
  assert.equal(rows.length, usage.by_index.length);
  assert.ok(textOf(rows[0]).includes("aws-cloudtrail"));
  assert.ok(textOf(rows[0]).includes("$0.40"));
  assert.ok(textOf(rows[0]).includes("$18.09"));
  const price = t.el.querySelector('input[name="full:90d"]');
  assert.equal(price.value, "0.4");
  assert.ok(textOf(t.el).includes("Not metered: queries"));
  assert.deepEqual(a11yProblems(document), []);
});

test("usage: the price table has a row for every profile, slim among them", async () => {
  const t = await open("usage.js", Object.assign({}, USAGE, { putSetting: answers("setting_pricing") }));
  const rows = t.el.querySelectorAll(".settings-prices tbody tr").map((row) => textOf(row.querySelector("th")));
  assert.deepEqual(rows, ["Full", "Lean", "Compact", "Slim"]);
  const slim = t.el.querySelector('input[name="slim:90d"]');
  assert.equal(slim.value, "", "the saved table has no rate for slim yet");
  slim.value = "0.11";
  await click(t.el, "Save prices");
  const rates = t.calls("putSetting")[0].args[1].value.rates;
  assert.equal(rates.length, 10);
  assert.deepEqual(rates.find((r) => r.profile === "slim"), { profile: "slim", retention: "90d", rate_per_gb: "0.11" });
  assert.deepEqual(a11yProblems(document), []);
});

test("usage: an administrator edits the price table; others read it; no table means no amount", async () => {
  const t = await open("usage.js", Object.assign({}, USAGE, { putSetting: answers("setting_pricing") }));
  t.el.querySelector('input[name="lean:30d"]').value = "0.2";
  await click(t.el, "Save prices");
  const [name, body] = t.calls("putSetting")[0].args;
  assert.equal(name, "pricing");
  assert.equal(body.value.currency, "USD");
  assert.equal(body.value.rates.length, 9);
  assert.deepEqual(body.value.rates.find((r) => r.profile === "lean" && r.retention === "30d"), { profile: "lean", retention: "30d", rate_per_gb: "0.2" });
  assert.ok(toasts().includes("Prices saved"));
  assert.equal(t.calls("getUsage").length, 2, "the cost is recomputed");

  const viewer = await open("usage.js", USAGE, { me: ME.detection_engineer });
  assert.equal(viewer.el.querySelectorAll('.settings-prices input').length, 0);
  assert.ok(textOf(viewer.el.querySelector(".settings-prices")).includes("$0.40"));
  assert.equal(buttonNamed(viewer.el, "Save prices"), null);
  assert.deepEqual(a11yProblems(document), []);

  const unpriced = await open("usage.js", { getUsage: answers("usage_unpriced"), getSetting: () => Promise.reject(Object.assign(new Error("No such setting."), { status: 404, code: "not_found" })) });
  assert.ok(textOf(unpriced.el).includes("No price table is set, so there is no amount."));
  assert.ok(textOf(unpriced.el.querySelector(".settings-tiles")).includes("Not priced"));
  assert.ok(textOf(unpriced.el).includes("Nothing was ingested in this period"));
  assert.deepEqual(a11yProblems(document), []);
});

test("usage: the period is in the URL; a bad range and a failure are said", async () => {
  const t = await open("usage.js", USAGE);
  await click(t.el, "Last 7 days");
  assert.deepEqual(t.ctx.navigations.at(-1).patch, { range: "7d" });
  const sent = t.calls("getUsage").at(-1).args[0];
  assert.equal(Date.parse(sent.end) - Date.parse(sent.start), 7 * 86400000);
  t.view.update(Object.assign({}, t.ctx, { query: { range: "90d" } }));
  await tick(8);
  assert.equal(t.calls("getUsage").length, 3);
  assert.equal(buttonNamed(t.el, "Last 90 days").getAttribute("aria-pressed"), "true");
  const broken = await open("usage.js", { getUsage: rejects("error_usage_range"), getSetting: answers("setting_pricing") });
  assert.ok(textOf(broken.el.querySelector(".error-panel")).includes("Could not load usage"));
  assert.deepEqual(a11yProblems(document), []);
});

// --- Audit log ----------------------------------------------------------------------------

test("audit: entries newest first, each opening to its detail, with a link to search _audit", async () => {
  const t = await open("audit.js", { getAudit: answers("audit") });
  const audit = payload("audit");
  assert.equal(t.el.querySelectorAll("tbody tr").length, audit.items.length);
  const sent = t.calls("getAudit")[0].args[0];
  assert.equal(sent.limit, 100);
  assert.equal(Date.parse(sent.end) - Date.parse(sent.start), 7 * 86400000);
  assert.equal("actor" in sent, false);
  const link = buttonNamed(t.el, "Search these in the _audit index");
  assert.equal(link.getAttribute("href"), "#/search?q=_index%3D_audit&start=-7d&end=now");
  assert.ok(textOf(t.el).includes("Succeeded"));
  assert.deepEqual(a11yProblems(document), []);
  const first = audit.items[0];
  fire(buttonNamed(t.el, "Details of " + first.action + " by " + first.actor), "click");
  await tick(3);
  const d = dialog();
  assert.ok(textOf(d).includes(first.summary));
  assert.ok(textOf(d).includes(first.ip));
  assert.deepEqual(a11yProblems(document), []);
});

test("audit: filters are sent to the server, kept in the URL, and carried into the search link", async () => {
  let answer = payload("audit_denied");
  const t = await open("audit.js", { getAudit: () => Promise.resolve(answer) }, { query: { outcome: "denied", period: "30d" } });
  let sent = t.calls("getAudit")[0].args[0];
  assert.equal(sent.outcome, "denied");
  assert.equal(Date.parse(sent.end) - Date.parse(sent.start), 30 * 86400000);
  assert.equal(fieldNamed(t.el, "outcome").value, "denied");
  assert.ok(textOf(t.el).includes("Denied"));
  assert.ok(buttonNamed(t.el, "Search these in the _audit index").getAttribute("href").includes("outcome%3Ddenied"));

  answer = payload("audit_action");
  type(fieldNamed(t.el, "action"), "role.create");
  type(fieldNamed(t.el, "actor"), "root@example.com");
  await tick(320);
  sent = t.calls("getAudit").at(-1).args[0];
  assert.equal(sent.action, "role.create");
  assert.equal(sent.actor, "root@example.com");
  assert.deepEqual(t.ctx.navigations.at(-1).patch, { actor: "root@example.com", action: "role.create", outcome: "denied", period: "30d", limit: null });
  assert.equal(t.calls("getAudit").length, 2, "typing in two boxes asks once");

  // Back: the URL changes, the page follows without losing the page.
  t.view.update(Object.assign({}, t.ctx, { query: { action: "user.create" } }));
  await tick(8);
  assert.equal(fieldNamed(t.el, "action").value, "user.create");
  assert.equal(fieldNamed(t.el, "outcome").querySelectorAll("option").find((o) => o.selected).textContent, "Any outcome");
  assert.equal("outcome" in t.calls("getAudit").at(-1).args[0], false);
  assert.equal(t.calls("getAudit").at(-1).args[0].action, "user.create");
  assert.deepEqual(a11yProblems(document), []);
});

test("audit: nothing found offers to clear the filters; a refusal names the permission; a reader of audit without search has no link", async () => {
  let answer = payload("audit_empty");
  const t = await open("audit.js", { getAudit: () => Promise.resolve(answer) }, { query: { actor: "nobody@example.com" } });
  assert.ok(textOf(t.el).includes("Nothing was recorded that matches"));
  answer = payload("audit");
  await click(t.el, "Clear the filters");
  assert.equal(fieldNamed(t.el, "actor").value, "");
  assert.equal(t.el.querySelectorAll("tbody tr").length, payload("audit").items.length);
  assert.deepEqual(a11yProblems(document), []);

  const denied = await open("audit.js", { getAudit: rejects("error_audit_forbidden") });
  assert.ok(denied.el.querySelector('[data-state="forbidden"]'));
  const range = await open("audit.js", { getAudit: rejects("error_audit_range") });
  assert.ok(textOf(range.el.querySelector(".error-panel")).includes("Could not load the audit log"));

  const noSearch = await open("audit.js", { getAudit: answers("audit") }, { me: Object.assign({}, ME.reader, { permissions: ["audit:read"] }) });
  assert.equal(buttonNamed(noSearch.el, "Search these in the _audit index"), null);
  assert.deepEqual(a11yProblems(document), []);
});

// --- Health -------------------------------------------------------------------------------

test("health: one line for the system, then each part, the broken ones first with the fix", async () => {
  const t = await open("health.js", { getHealth: answers("health") });
  const health = payload("health");
  const top = t.el.querySelector(".settings-health-top");
  assert.equal(top.dataset.status, "degraded");
  assert.ok(textOf(top).includes(health.summary));
  assert.ok(textOf(top).includes("What to do: " + health.fix));
  const parts = t.el.querySelectorAll("li[data-component]");
  assert.equal(parts.length, health.components.length);
  assert.notEqual(health.components.find((c) => c.id === parts[0].dataset.component).status, "ok", "what is not working comes first");
  const sinks = t.el.querySelector('li[data-component="sinks"]');
  assert.ok(textOf(sinks).includes("Degraded"));
  assert.ok(textOf(sinks.querySelector(".error-panel")).includes('Fix the destination "SOAR intake"'));
  assert.equal(sinks.querySelector("a").getAttribute("href"), "#/settings/sinks");
  assert.ok(textOf(t.el.querySelector('li[data-component="engine"]')).includes("Working"));
  assert.ok(textOf(t.el).includes("Not known yet: ingest"));
  assert.deepEqual(a11yProblems(document), []);
  await click(t.el, "Check again");
  assert.equal(t.calls("getHealth").length, 2);
});

test("health: all well, and unreachable", async () => {
  const ok = Object.assign({}, payload("health"), { status: "ok", summary: "All systems normal", fix: null, unknown: [], components: payload("health").components.map((c) => Object.assign({}, c, { status: "ok", level: "ok", fix: null })) });
  const t = await open("health.js", { getHealth: () => Promise.resolve(ok) });
  assert.ok(textOf(t.el.querySelector(".settings-health-top")).includes("Everything is working"));
  assert.equal(t.el.querySelectorAll(".error-panel").length, 0);
  assert.deepEqual(a11yProblems(document), []);
  const broken = await open("health.js", { getHealth: () => Promise.reject(Object.assign(new Error("The server did not answer."), { status: 0, code: "network" })) });
  assert.ok(textOf(broken.el.querySelector(".error-panel")).includes("Could not load system health"));
  assert.ok(buttonNamed(broken.el, "Retry"));
  assert.deepEqual(a11yProblems(document), []);
});

// --- AI and MCP -----------------------------------------------------------------------------

test("AI and MCP: the analyst's state, the endpoint and how to connect an assistant", async () => {
  const t = await open("ai.js", { getAgentStatus: answers("agent_status") });
  const status = payload("agent_status");
  assert.equal(t.el.querySelector("[data-configured]").dataset.configured, "false");
  assert.ok(textOf(t.el).includes("Not configured"));
  assert.ok(textOf(t.el).includes(status.reason));
  assert.ok(textOf(t.el).includes(status.model));
  const mcp = t.el.querySelector("[data-mcp]");
  assert.ok(mcp.dataset.mcp.endsWith("/mcp"));
  assert.ok(textOf(mcp).includes(mcp.dataset.mcp));
  assert.ok(buttonNamed(mcp, "Copy Endpoint"));
  assert.ok(textOf(mcp).includes("A browser session is refused."));
  assert.ok(textOf(mcp).includes('"Authorization": "Bearer YOUR_API_KEY"'));
  assert.ok(buttonNamed(mcp, "Copy MCP client settings"));
  assert.equal(buttonNamed(mcp, "Open API keys").getAttribute("href"), "#/settings/api-keys");
  assert.ok(textOf(mcp).includes("role agent"));
  assert.deepEqual(a11yProblems(document), []);
  fire(t.el.querySelectorAll('[role="tab"]')[1], "click");
  assert.ok(textOf(mcp).includes("tools/list"));
  assert.deepEqual(a11yProblems(document), []);
});

test("AI and MCP: ready, for a role that cannot open users or keys, and when the state cannot be read", async () => {
  const ready = Object.assign({}, payload("agent_status"), { configured: true, reason: null, credential: { kind: "api_key" } });
  const t = await open("ai.js", { getAgentStatus: () => Promise.resolve(ready) }, { me: ME.analyst });
  assert.ok(textOf(t.el).includes("Ready"));
  assert.equal(buttonNamed(t.el, "Open API keys"), null, "no link to a section the role cannot open");
  assert.equal(buttonNamed(t.el, "See what assistants did in the audit log"), null);
  assert.deepEqual(a11yProblems(document), []);
  const broken = await open("ai.js", { getAgentStatus: () => Promise.reject(Object.assign(new Error("The agent service is not loaded."), { status: 503, code: "unavailable" })) });
  assert.ok(textOf(broken.el.querySelector(".error-panel")).includes("Could not load the state of the AI analyst"));
  assert.ok(broken.el.querySelector("[data-mcp]"), "the MCP instructions do not depend on it");
  assert.deepEqual(a11yProblems(document), []);
});
